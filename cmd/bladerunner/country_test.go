package main

import (
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ishworgurung/bladerunner/internal/config"
	"github.com/ishworgurung/bladerunner/internal/country"
	"github.com/ishworgurung/bladerunner/internal/feed"
	"github.com/ishworgurung/bladerunner/internal/reconcile"
)

func TestSSHClient(t *testing.T) {
	none := func(string) string { return "" }
	procs := map[int]struct {
		env  string
		ppid int
	}{30: {"A=b\x00", 20}, 20: {"X=1\x00SSH_CONNECTION=203.0.113.9 5 10.0.0.1 22\x00", 1}, 40: {"", 1}}
	proc := func(pid int) ([]byte, int, bool) { p, ok := procs[pid]; return []byte(p.env), p.ppid, ok }
	if a, ok := sshClient(none, 30, proc); !ok || a.String() != "203.0.113.9" {
		t.Errorf("through sudo: %v %v", a, ok)
	}
	if _, ok := sshClient(none, 40, proc); ok {
		t.Error("no ssh, but found an address")
	}
	if a, _ := sshClient(func(string) string { return "::ffff:198.51.100.7 1 x 22" }, 1, proc); a.String() != "198.51.100.7" {
		t.Errorf("mapped address: %v", a)
	}
	if _, ppid, ok := procEnv(os.Getpid()); !ok || ppid != os.Getppid() {
		t.Errorf("procEnv: ppid %d %v", ppid, ok)
	}
}

type mapSink map[netip.Prefix]bool

func (m mapSink) PutPrefix(_ string, p netip.Prefix, _ time.Duration) error { m[p] = true; return nil }
func (m mapSink) DelPrefix(_ string, p netip.Prefix) error                  { delete(m, p); return nil }

// The daemon's side of `bladerunner country`: follow the state file and report back.
func TestFeedSetFollowsTheCLI(t *testing.T) {
	dir, geo := t.TempDir(), t.TempDir()
	for name, s := range map[string]string{"kp-4": "175.45.176.0/22\n", "aq-4": "23.154.160.0/24\n", "aq-6": "2a10:fc40::/29\n"} {
		_ = os.WriteFile(filepath.Join(geo, name), []byte(s), 0o600)
	}
	cfg := config.Default()
	cfg.BlocklistCountries = []string{"kp"}
	cfg.CountrySource.IPv4, cfg.CountrySource.IPv6 = "file://"+geo+"/{cc}-4", "file://"+geo+"/{cc}-6"
	k, log := mapSink{}, slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := newFeedSet(cfg, dir, reconcile.New(k, log, nil), log)
	if err != nil {
		t.Fatal(err)
	}
	s.mgr.LoadLocal()
	cli := func(codes ...string) {
		t.Helper()
		if err := country.EditState(dir, config.WriteFileAtomic, func([]string) []string { return codes }); err != nil {
			t.Fatal(err)
		}
		s.sync()
	}
	expect := func(step string, entries int, want ...countryState) {
		t.Helper()
		st, err := readStatus(dir)
		if err != nil || len(k) != entries || !slices.Equal(st.Countries, want) {
			t.Errorf("%s: %d entries, err %v\n got %+v\nwant %+v", step, len(k), err, st.Countries, want)
		}
	}
	s.sync()
	kp := countryState{Code: "kp", Config: true, IPv4: 1, Ready: true}
	expect("config only", 1, kp)
	cli("aq")
	expect("aq added", 3, countryState{Code: "aq", CLI: true, IPv4: 1, IPv6: 1, Ready: true}, kp)
	_ = os.WriteFile(filepath.Join(dir, country.StateFile), []byte("{"), 0o600)
	s.sync()
	if len(k) != 3 {
		t.Errorf("a damaged state file changed something: %d entries", len(k))
	}
	_ = os.Remove(filepath.Join(dir, country.StateFile))
	cli()
	expect("aq removed", 1, kp)
	if err := s.reload(config.Default()); err != nil {
		t.Fatal(err)
	}
	s.sync()
	expect("config reloaded", 0)
}

func TestNeedRestart(t *testing.T) {
	a, b := config.Default(), config.Default()
	b.Mode, b.Metrics, b.DryRun = "generic", "", false
	if got := needRestart(a, b); !slices.Equal(got, []string{"metrics", "mode"}) {
		t.Errorf("%v", got)
	}
}

// Redis settings change at a reload: entries stay while switching server, and go when the
// feed is turned off. Nothing listens on the addresses, so no sync ever succeeds.
func TestRedisSettingsChangeLive(t *testing.T) {
	k, log := mapSink{}, slog.New(slog.NewTextHandler(io.Discard, nil))
	rec := reconcile.New(k, log, nil)
	r := &redisFeed{ctx: t.Context(), rec: rec, log: log}
	defer r.close()
	apply := func(c config.Redis) *feed.Feed {
		t.Helper()
		next, err := r.prepare(c)
		if err != nil {
			t.Fatal(err)
		}
		r.use(c, next)
		return r.cur
	}
	c := config.Default().Redis
	c.Addr = "127.0.0.1:1"
	if apply(c) != nil {
		t.Error("running while disabled")
	}
	c.Enabled = true
	first := apply(c)
	rec.Update("redis", "block", map[netip.Prefix]time.Duration{netip.MustParsePrefix("203.0.113.0/24"): 0})
	if first == nil || apply(c) != first {
		t.Error("not started, or restarted without a change")
	}
	c.Addr = "127.0.0.1:2"
	if apply(c) == first || len(k) != 1 {
		t.Errorf("new server: same feed, or entries lost (%d)", len(k))
	}
	bad := c
	bad.TLS, bad.CAFile = true, "/does/not/exist"
	if _, err := r.prepare(bad); err == nil || r.cur == nil {
		t.Error("bad settings must be refused and leave the feed running")
	}
	c.Enabled = false
	if apply(c) != nil || len(k) != 0 {
		t.Errorf("turned off: %d entries left", len(k))
	}
}
