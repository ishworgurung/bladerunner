package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/ishworgurung/bladerunner/internal/config"
	"github.com/ishworgurung/bladerunner/internal/country"
	"github.com/ishworgurung/bladerunner/internal/feed"
	"github.com/ishworgurung/bladerunner/internal/lists"
	"github.com/ishworgurung/bladerunner/internal/metrics"
	"github.com/ishworgurung/bladerunner/internal/reconcile"
)

// countryStatus is what the daemon tells the CLI through country.StatusFile.
type countryStatus struct {
	Source    config.CountrySource `json:"source"`
	Countries []countryState       `json:"countries"`
}

type countryState struct {
	Code   string `json:"code"`
	Config bool   `json:"config"` // listed in the config file
	CLI    bool   `json:"cli"`    // blocked from the command line
	IPv4   int    `json:"ipv4"`
	IPv6   int    `json:"ipv6"`
	Ready  bool   `json:"ready"`
	Err    string `json:"error,omitempty"`
}

// feedSet keeps the blocklist feeds equal to the config file plus the countries blocked
// from the command line.
type feedSet struct {
	dir string
	mgr *lists.Manager
	log *slog.Logger

	mu      sync.Mutex
	cfg     *config.Config
	codes   []string // from the command line
	readErr string
	status  []byte // as last written
}

// newFeedSet reads the countries blocked earlier, so that they are in force from the start.
func newFeedSet(cfg *config.Config, dir string, rec *reconcile.Reconciler, log *slog.Logger) (*feedSet, error) {
	s := &feedSet{dir: dir, cfg: cfg, log: log}
	s.readCodes()
	var err error
	s.mgr, err = lists.New(cfg.Feeds(s.codes), dir, rec, log)
	return s, err
}

// readCodes reports whether the countries blocked from the command line changed. If the
// file cannot be read, the current ones stay.
func (s *feedSet) readCodes() bool {
	codes, err := country.ReadState(s.dir)
	if err != nil {
		if err.Error() != s.readErr {
			s.readErr = err.Error()
			s.log.Error("cannot read the countries blocked from the command line, keeping the current ones", "err", err)
		}
		return false
	}
	s.readErr = ""
	if slices.Equal(codes, s.codes) {
		return false
	}
	s.codes = codes
	return true
}

// reload switches to the feeds and countries of a new config.
func (s *feedSet) reload(c *config.Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mgr.SetFeeds(c.Feeds(s.codes)); err != nil {
		return err
	}
	s.cfg = c
	return nil
}

// watch applies changes made by `bladerunner country` until ctx is cancelled.
func (s *feedSet) watch(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		s.sync()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *feedSet) sync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readCodes() {
		s.log.Info("countries blocked from the command line changed", "countries", s.codes)
		if err := s.mgr.SetFeeds(s.cfg.Feeds(s.codes)); err != nil {
			s.log.Error("countries not applied", "err", err)
		}
	}
	b, err := json.Marshal(s.describe())
	if err != nil || bytes.Equal(b, s.status) {
		return
	}
	s.status = b // also if writing fails: one warning is enough
	if err := config.WriteFileAtomic(filepath.Join(s.dir, country.StatusFile), b); err != nil {
		s.log.Warn("cannot write the status for `bladerunner country`", "err", err)
	}
}

func (s *feedSet) describe() countryStatus {
	out := countryStatus{Source: s.cfg.CountrySource}
	all := s.mgr.Status()
	codes := slices.Concat(s.cfg.BlocklistCountries, s.codes)
	slices.Sort(codes)
	for _, code := range slices.Compact(codes) {
		c := countryState{Code: code, Config: slices.Contains(s.cfg.BlocklistCountries, code),
			CLI: slices.Contains(s.codes, code), Ready: true}
		for _, f := range s.cfg.CountrySource.Feeds(code) {
			l := all[f.Name]
			c.IPv4, c.IPv6, c.Ready = c.IPv4+l.IPv4, c.IPv6+l.IPv6, c.Ready && l.Ready
			if c.Err == "" {
				c.Err = l.Err
			}
		}
		out.Countries = append(out.Countries, c)
	}
	return out
}

// redisFeed runs the Redis feed and replaces it when its settings change.
type redisFeed struct {
	ctx context.Context
	rec *reconcile.Reconciler
	log *slog.Logger

	mu   sync.Mutex
	cfg  config.Redis
	cur  *feed.Feed
	stop func()
}

// prepare builds the feed for new settings without starting it. It returns nil if Redis
// is turned off or nothing changed.
func (r *redisFeed) prepare(c config.Redis) (*feed.Feed, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !c.Enabled || r.cur != nil && c == r.cfg {
		return nil, nil
	}
	return feed.NewShared(c, r.rec, r.log)
}

// use switches to settings c and to next, the result of prepare. When the server or keys
// change, the old entries stay until the new ones have been read.
func (r *redisFeed) use(c config.Redis, next *feed.Feed) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if next == nil && (c.Enabled || r.cur == nil) {
		r.cfg = c
		return
	}
	if r.cur != nil {
		r.stop()
	}
	r.cfg, r.cur = c, next
	if next == nil {
		for _, l := range feed.Lists {
			r.rec.Drop("redis", l)
		}
		r.log.Info("redis feed turned off, its entries are removed")
		return
	}
	ctx, cancel := context.WithCancel(r.ctx)
	done := make(chan struct{})
	go func() { defer close(done); next.Run(ctx) }()
	r.stop = func() {
		cancel()
		<-done
		next.Close()
	}
	r.log.Info("redis feed enabled", "addr", c.Addr, "prefix", c.KeyPrefix, "poll", c.PollInterval)
}

func (r *redisFeed) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur != nil {
		r.stop()
		r.cur = nil
	}
}

// Collect adds the metrics of the running feed, if there is one.
func (r *redisFeed) Collect(m *metrics.Set) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur != nil {
		r.cur.Collect(m)
	}
}

// needRestart names the settings that differ but only take effect at a restart.
func needRestart(old, c *config.Config) (out []string) {
	for name, same := range map[string]bool{
		"interface": old.Interface == c.Interface, "mode": old.Mode == c.Mode, "persist": old.Persist == c.Persist,
		"pin_dir": old.PinDir == c.PinDir, "metrics": old.Metrics == c.Metrics,
	} {
		if !same {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
