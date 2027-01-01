// Package lists keeps blocklists up to date and hands them to the reconciler. The design
// is in docs/design/cidr-feeds.md.
//
// Where a list comes from and how it is written are plug-ins: see the packages source and
// format. Everything else, above all the safety checks, is here and applies to all of them.
//
// Everything here runs in the daemon, never in the packet path. Whatever goes wrong with
// a source, the entries already in force stay (fail-open towards the source, not towards
// the traffic): a list is only ever replaced by a complete one that passed every check.
package lists

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/ishworgurung/bladerunner/internal/config"
	"github.com/ishworgurung/bladerunner/internal/lists/format"
	"github.com/ishworgurung/bladerunner/internal/lists/source"
	"github.com/ishworgurung/bladerunner/internal/metrics"
	"github.com/ishworgurung/bladerunner/internal/reconcile"
)

const (
	pollInterval  = 20 * time.Second // local files, this host's addresses, due downloads
	retryAfter    = 5 * time.Minute
	retryNoAnswer = 30 * time.Second // nothing was reached, as at boot before the network is up
)

// Manager runs all configured lists.
type Manager struct {
	dir string
	rec *reconcile.Reconciler
	log *slog.Logger
	// hostAddrs returns this host's own addresses; tests replace it.
	hostAddrs func() []netip.Addr

	mu    sync.Mutex // guards everything below, including the lists
	lists []*list    // in config order, which decides who gets the shared capacity
	hosts []netip.Addr
}

type list struct {
	cfg config.BlocklistFeed
	src source.Source
	fmt format.Format

	entries []netip.Prefix // accepted, before the rule about this host's own addresses
	refused int            // entries refused by the other rules

	active, ownAddr int // entries in force, and refused because they contain an own address
	active4         int
	active6         int
	over            bool // does not fit in the shared capacity

	up       bool
	lastErr  string
	rejected uint64
	lastOK   time.Time

	version string // local sources only: the version last looked at, good or bad

	// Remote sources only. Used by the list's own goroutine.
	attempt attempt
	since   time.Time // monotonic: when the current wait began
}

// New prepares the lists. dir holds the cached copies.
func New(feeds []config.BlocklistFeed, dir string, rec *reconcile.Reconciler, log *slog.Logger) (*Manager, error) {
	m := &Manager{dir: dir, rec: rec, log: log, hostAddrs: interfaceAddrs}
	for _, f := range feeds {
		src, err := source.New(f.Address())
		if err != nil {
			return nil, fmt.Errorf("blocklist feed %s: %w", f.Name, err)
		}
		dec, err := format.Get(f.Format)
		if err != nil {
			return nil, fmt.Errorf("blocklist feed %s: format %w", f.Name, err)
		}
		m.lists = append(m.lists, &list{cfg: f, src: src, fmt: dec})
	}
	return m, nil
}

// LoadLocal loads local lists and the cached copies of remote ones. Call it before XDP is
// attached, so that the lists are in force from the first packet. Problems are logged;
// they never prevent a start.
func (m *Manager) LoadLocal() {
	m.mu.Lock()
	m.hosts = m.hostAddrs()
	m.mu.Unlock()
	for _, l := range m.lists {
		if !l.src.Remote() {
			m.poll(context.Background(), l)
			continue
		}
		l.attempt, l.since = m.readAttempt(l.cfg), time.Now()
		_, data, err := m.readCache(l.cfg)
		if errors.Is(err, os.ErrNotExist) {
			m.log.Warn("blocklist feed: no cached copy, starting without this list until it is downloaded", "feed", l.cfg.Name)
			continue
		}
		if err == nil {
			err = m.accept(l, data, false)
		}
		if err != nil {
			m.log.Warn("blocklist feed: cached copy not used, starting without this list until it is downloaded",
				"feed", l.cfg.Name, "err", err)
			continue
		}
		m.succeeded(l, l.attempt.LastSuccess)
	}
}

// Run keeps the lists up to date until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, l := range m.lists {
		if !l.src.Remote() {
			continue
		}
		wg.Add(1)
		go func() { // one each, so a slow server does not delay the other lists
			defer wg.Done()
			every(ctx, pollInterval, func() {
				if m.due(l, time.Now()) {
					m.download(ctx, l)
				}
			})
		}()
	}
	every(ctx, pollInterval, func() {
		m.checkHosts()
		for _, l := range m.lists {
			if !l.src.Remote() {
				m.poll(ctx, l)
			}
		}
	})
	wg.Wait()
}

func every(ctx context.Context, d time.Duration, fn func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for ctx.Err() == nil {
		fn()
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
}

// accept checks a new version of a list and puts it in force. On an error nothing
// changes. checkShrink refuses a version less than half the size of the current one.
func (m *Manager) accept(l *list, data []byte, checkShrink bool) error {
	entries, refused, err := check(data, l.fmt, l.cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil && checkShrink && len(entries)*2 < len(l.entries) {
		err = fmt.Errorf("shrank from %d to %d entries; if that is right, delete %s to accept it at the next refresh",
			len(l.entries), len(entries), m.path(l.cfg.Name, ".cache"))
	}
	if err == nil {
		used4, used6 := 0, 0
		for _, o := range m.lists {
			if o == l {
				break
			}
			used4, used6 = used4+o.active4, used6+o.active6
		}
		n4, n6 := count(entries)
		if used4+n4 > config.MaxFeedEntriesV4 || used6+n6 > config.MaxFeedEntriesV6 {
			err = fmt.Errorf("does not fit: all lists together may hold %d IPv4 and %d IPv6 entries",
				config.MaxFeedEntriesV4, config.MaxFeedEntriesV6)
		}
	}
	if err != nil {
		l.rejected++
		return err
	}
	l.entries, l.refused = entries, refused
	m.apply()
	m.log.Info("blocklist feed loaded", "feed", l.cfg.Name, "entries", l.active, "refused", l.refused+l.ownAddr)
	return nil
}

func count(ps []netip.Prefix) (n4, n6 int) {
	for _, p := range ps {
		if p.Addr().Is4() {
			n4++
		} else {
			n6++
		}
	}
	return
}

// apply hands every list to the reconciler, in config order, leaving out entries that
// contain an address of this host and lists that no longer fit. m.mu is held.
func (m *Manager) apply() {
	used4, used6 := 0, 0
	for _, l := range m.lists {
		set := make(map[netip.Prefix]time.Duration, len(l.entries))
		n4, n6 := 0, 0
		for _, p := range l.entries {
			if slices.ContainsFunc(m.hosts, p.Contains) {
				continue
			}
			set[p] = 0
			if p.Addr().Is4() {
				n4++
			} else {
				n6++
			}
		}
		own := len(l.entries) - len(set)
		if own > l.ownAddr {
			m.log.Warn("blocklist feed: refused entries that contain an address of this host; is this list right for it?",
				"feed", l.cfg.Name, "entries", own)
		}
		l.ownAddr = own
		over := used4+n4 > config.MaxFeedEntriesV4 || used6+n6 > config.MaxFeedEntriesV6
		if over {
			if !l.over {
				m.log.Warn("blocklist feed: not in force, because the lists before it use the shared capacity", "feed", l.cfg.Name)
			}
			clear(set)
			n4, n6 = 0, 0
		}
		l.over, l.active, l.active4, l.active6 = over, len(set), n4, n6
		used4, used6 = used4+n4, used6+n6
		if failed := m.rec.Update(l.cfg.Name, "block", set); failed > 0 {
			m.log.Warn("blocklist feed: some entries could not be written", "feed", l.cfg.Name, "failed", failed)
		}
	}
}

// succeeded and failed record the state of a source. Only changes are logged, so an
// outage is one warning and not one per attempt.
func (m *Manager) succeeded(l *list, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l.lastErr != "" {
		m.log.Info("blocklist feed recovered", "feed", l.cfg.Name)
	}
	l.up, l.lastErr, l.lastOK = true, "", at
}

func (m *Manager) failed(l *list, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l.up = false
	if s := err.Error(); s != l.lastErr {
		l.lastErr = s
		m.log.Warn("blocklist feed: update failed, keeping the current entries", "feed", l.cfg.Name, "err", s, "entries", l.active)
	}
}

// poll looks at a local list and loads it if it changed.
func (m *Manager) poll(ctx context.Context, l *list) {
	res, err := l.src.Fetch(ctx, l.version)
	switch {
	case errors.Is(err, source.ErrNotReady), err == nil && res.Unchanged:
		return
	case err != nil:
		l.version = ""
		m.failed(l, err)
		return
	}
	l.version = res.Version // also when refused: do not judge the same bytes twice
	// No size comparison: an operator who shortens their own list means it.
	if err := m.accept(l, res.Data, false); err != nil {
		m.failed(l, err)
		return
	}
	m.succeeded(l, time.Now())
}

// ---- this host's own addresses

func interfaceAddrs() (out []netip.Addr) {
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return
}

// checkHosts re-applies the lists when this host's addresses change. At boot the lists
// are loaded before the network is up, when there are no addresses to check against.
func (m *Manager) checkHosts() {
	hosts := m.hostAddrs()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Equal(hosts, m.hosts) {
		m.hosts = hosts
		m.apply()
	}
}

// ---- remote lists

// due reports whether a list may be downloaded now. The recorded time is compared with
// the wall clock, which can be wrong at boot, so waiting a whole refresh period by the
// monotonic clock also counts.
func (m *Manager) due(l *list, now time.Time) bool {
	return !now.Before(l.attempt.Next) || now.Sub(l.since) > l.cfg.Refresh+l.cfg.Refresh/10
}

// backoff doubles base for each earlier failure, up to the refresh period.
func backoff(base, limit time.Duration, failures int) time.Duration {
	for ; failures > 0 && base < limit; failures-- {
		base *= 2
	}
	return min(base, limit)
}

// download fetches one list and puts it in force if it passes every check.
func (m *Manager) download(ctx context.Context, l *list) {
	a := l.attempt
	before := a.Failures
	wait := func(d time.Duration) {
		a.Next = time.Now().Add(d)
		l.attempt, l.since = a, time.Now()
	}
	// Record the attempt BEFORE making it. A daemon that keeps crashing and restarting
	// must not download on every start: that could get the host blocked by the publisher.
	a.Failures++
	wait(backoff(retryAfter, l.cfg.Refresh, before))
	if err := m.writeAttempt(l.cfg, a); err != nil {
		m.failed(l, fmt.Errorf("not downloading, because the attempt cannot be recorded: %w", err))
		return
	}
	save := func() {
		if err := m.writeAttempt(l.cfg, a); err != nil {
			m.log.Warn("blocklist feed: cannot record the download time", "feed", l.cfg.Name, "err", err)
		}
	}

	// Without a cached copy, ask for the whole list and skip the size comparison. That
	// is how an operator accepts a list that shrank: by deleting the copy.
	h, _, err := m.readCache(l.cfg)
	cached := err == nil
	if !cached || l.entries == nil {
		// Nothing in force: the copy may have been refused at start-up because the config
		// changed, so "not modified" would leave us without the list.
		h.Version = ""
	}
	res, err := l.src.Fetch(ctx, h.Version)
	if ctx.Err() != nil {
		return
	}
	refresh := l.cfg.Refresh + rand.N(l.cfg.Refresh/10) // spread out hosts that started together
	if err == nil && res.Unchanged && h.Version == "" {
		err = &source.Error{Err: errors.New("the source says nothing changed, but was asked for everything"), Wait: true}
	}
	if err != nil {
		var se *source.Error
		if errors.As(err, &se) && se.Wait {
			wait(refresh)
		} else if se != nil && se.Unreached {
			wait(backoff(retryNoAnswer, l.cfg.Refresh, before))
		}
		save()
		m.failed(l, err)
		return
	}
	if !res.Unchanged {
		if err := m.accept(l, res.Data, cached); err != nil {
			// The publisher answered, so this counts as the download for this period.
			a.Failures = 0
			wait(refresh)
			save()
			m.failed(l, err)
			return
		}
		if err := m.writeCache(l.cfg, res); err != nil {
			m.log.Warn("blocklist feed: cannot save the cached copy; the next start will be without this list",
				"feed", l.cfg.Name, "err", err)
		}
	}
	a.Failures, a.LastSuccess = 0, time.Now()
	wait(refresh)
	save()
	m.succeeded(l, a.LastSuccess)
}

// ---- metrics

// Collect adds the lists' metrics to a Prometheus snapshot.
func (m *Manager) Collect(s *metrics.Set) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.lists {
		n := l.cfg.Name
		up := 0.0
		if l.up && !l.over {
			up = 1
		}
		s.Gauge("bladerunner_list_up", "1 if the last update of the blocklist feed worked and it is in force.", up, "list", n)
		s.Gauge("bladerunner_list_entries", "Entries in force from the blocklist feed.", float64(l.active), "list", n)
		s.Gauge("bladerunner_list_refused_entries", "Entries refused by the safety rules in the current version.", float64(l.refused+l.ownAddr), "list", n)
		s.Counter("bladerunner_list_rejected_total", "Versions of the whole list that were refused.", float64(l.rejected), "list", n)
		if !l.lastOK.IsZero() {
			s.Gauge("bladerunner_list_last_success_timestamp_seconds", "Unix time of the last successful update.", float64(l.lastOK.Unix()), "list", n)
		}
	}
}
