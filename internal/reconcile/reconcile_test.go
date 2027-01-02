package reconcile

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ishworgurung/bladerunner/internal/bpf"
)

type kernel struct {
	m    map[netip.Prefix]time.Duration
	fail bool
	puts int
}

func (k *kernel) PutPrefix(_ string, p netip.Prefix, ttl time.Duration) error {
	if k.fail {
		return errors.New("map full")
	}
	k.puts++
	k.m[p] = ttl
	return nil
}
func (k *kernel) DelPrefix(_ string, p netip.Prefix) error {
	if k.fail {
		return errors.New("busy")
	}
	delete(k.m, p)
	return nil
}
func (k *kernel) ListPrefixes(string) (out []bpf.PrefixEntry, _ error) {
	for p, d := range k.m {
		out = append(out, bpf.PrefixEntry{Prefix: p, Expires: d})
	}
	return
}

type entries = map[netip.Prefix]time.Duration

var (
	a = netip.MustParsePrefix("198.51.100.0/24")
	b = netip.MustParsePrefix("203.0.113.0/24")
)

func setup(static ...netip.Prefix) (*Reconciler, *kernel, *bytes.Buffer) {
	k, log := &kernel{m: entries{}}, &bytes.Buffer{}
	return New(k, slog.New(slog.NewTextHandler(log, nil)), func(string) []netip.Prefix { return static }), k, log
}

func (k *kernel) want(t *testing.T, step string, p netip.Prefix, present bool, lo, hi time.Duration) {
	t.Helper()
	d, ok := k.m[p]
	if ok != present || ok && (d < lo || d > hi) {
		t.Fatalf("%s: %s present=%v ttl=%v, want %v %v..%v", step, p, ok, d, present, lo, hi)
	}
}

// The case the package exists for: one source dropping a range must not remove it while
// another still lists it. Only the last one does, and that is logged.
func TestTwoSourcesShareARange(t *testing.T) {
	r, k, log := setup()
	r.Update("redis", "block", entries{a: 0})
	r.Update("drop", "block", entries{a: 0, b: 0})
	r.Update("redis", "block", entries{})
	k.want(t, "redis dropped it", a, true, 0, 0)
	if log.Len() != 0 {
		t.Fatalf("nothing was removed, but logged: %s", log)
	}
	r.Update("drop", "block", entries{b: 0})
	k.want(t, "last source dropped it", a, false, 0, 0)
	k.want(t, "other range", b, true, 0, 0)
	if s := log.String(); !strings.Contains(s, "level=WARN") || !strings.Contains(s, "use the YAML blocklist for lasting blocks") ||
		!strings.Contains(s, "prefix=198.51.100.0/24 source=drop") {
		t.Fatalf("removal not logged as designed: %s", s)
	}
}

func TestLongestLifetimeWins(t *testing.T) {
	r, k, _ := setup()
	r.Update("x", "block", entries{a: time.Hour})
	r.Update("y", "block", entries{a: time.Minute})
	k.want(t, "longest", a, true, 59*time.Minute, time.Hour)
	r.Update("z", "block", entries{a: 0})
	k.want(t, "permanent beats all", a, true, 0, 0)
	r.Update("z", "block", entries{})
	k.want(t, "back to the longest", a, true, 59*time.Minute, time.Hour)
}

func TestYAMLEntriesAreLeftAlone(t *testing.T) {
	r, k, _ := setup(a)
	k.m[a] = 0
	r.Update("x", "block", entries{a: time.Minute})
	k.want(t, "not shortened", a, true, 0, 0)
	r.Update("x", "block", entries{})
	k.want(t, "not removed", a, true, 0, 0)
}

func TestRepair(t *testing.T) {
	r, k, _ := setup()
	r.Update("x", "block", entries{a: 0, b: 0})
	k.m[a] = time.Hour // bladerunner block --ttl 1h
	delete(k.m, b)     // bladerunner unblock
	r.Repair()
	k.want(t, "shortened by hand", a, true, 0, 0)
	k.want(t, "unblocked by hand", b, true, 0, 0)
	puts := k.puts
	r.Repair()
	if k.puts != puts {
		t.Fatal("repair rewrote entries that were fine")
	}
}

func TestFailedWritesAreRetried(t *testing.T) {
	r, k, _ := setup()
	k.fail = true
	if n := r.Update("x", "block", entries{a: 0}); n != 1 {
		t.Fatalf("failed = %d", n)
	}
	k.fail = false
	r.Repair()
	k.want(t, "put retried", a, true, 0, 0)
	k.fail = true
	r.Update("x", "block", entries{})
	k.fail = false
	r.Update("x", "block", entries{})
	k.want(t, "delete retried", a, false, 0, 0)
}

func TestRemovalLogIsCapped(t *testing.T) {
	r, _, log := setup()
	es := entries{}
	for i := 0; i < 250; i++ {
		es[netip.MustParsePrefix(fmt.Sprintf("1.2.%d.0/24", i))] = 0
	}
	r.Update("x", "block", es)
	r.Update("x", "block", nil)
	s := log.String()
	if n := strings.Count(s, "feed range removed:"); n != 100 || !strings.Contains(s, "not_shown=150") {
		t.Fatalf("%d removals named:\n%s", n, s[max(0, len(s)-300):])
	}
}

// A range leaves the YAML file: it must go, unless a feed lists it too.
func TestRelease(t *testing.T) {
	r, k, log := setup()
	k.m[a], k.m[b] = 0, 0 // put there by the engine
	r.Update("x", "block", entries{a: time.Hour})
	for _, p := range []netip.Prefix{a, b} {
		if err := r.Release("block", p); err != nil {
			t.Fatal(err)
		}
	}
	k.want(t, "the feed's entry takes over", a, true, 59*time.Minute, time.Hour)
	k.want(t, "nobody lists it", b, false, 0, 0)
	log.Reset()
	r.Drop("x", "block")
	k.want(t, "source removed", a, false, 0, 0)
	if log.Len() != 0 {
		t.Errorf("Drop named ranges: %s", log)
	}
}
