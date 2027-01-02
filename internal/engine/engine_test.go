package engine

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/ishworgurung/bladerunner/internal/bpf"
	"github.com/ishworgurung/bladerunner/internal/config"
)

type fake struct {
	t    *testing.T
	sets map[string]map[string]bool
	cfg  bpf.Config
}

func (f *fake) GetConfig() (bpf.Config, error) { return f.cfg, nil }
func (f *fake) SetConfig(c bpf.Config) error {
	if c.Flags&bpf.FProtectedOnly != 0 && len(f.sets["protect"]) == 0 {
		f.t.Error("protected-only is on with no protected destination: nothing would be filtered")
	}
	f.cfg = c
	return nil
}
func (f *fake) PutPrefix(set string, p netip.Prefix, _ time.Duration) error {
	if f.sets[set] == nil {
		f.sets[set] = map[string]bool{}
	}
	f.sets[set][p.String()] = true
	return nil
}
func (f *fake) SetAmpPorts(map[uint16]uint16) error              { return nil }
func (f *fake) SetFPRules([]bpf.FPRule, func(*bpf.Config)) error { return nil }
func (f *fake) ReadStats() (s [bpf.NStat]bpf.Counter, _ error)   { return }
func (f *fake) ReadFPCounters(int) ([]bpf.FPCounter, error)      { return nil, nil }
func (f *fake) SweepBlocklist() (int, error)                     { return 0, nil }
func (f *fake) SampleReader() (*ringbuf.Reader, error)           { return nil, errors.New("none") }

func TestReloadRemoves(t *testing.T) {
	f := &fake{t: t, sets: map[string]map[string]bool{}}
	conf := func(protect, allow, block []string) *config.Config {
		c := config.Default()
		c.Protected, c.Allowlist, c.Blocklist = protect, allow, block
		return c
	}
	check := func(step, set string, want ...string) {
		t.Helper()
		var got []string
		for p := range f.sets[set] {
			got = append(got, p)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %s = %v, want %v", step, set, got, want)
		}
	}
	del := func(set string, p netip.Prefix) error { delete(f.sets[set], p.String()); return nil }

	e := newEngine(conf(nil, []string{"1.1.1.1"}, []string{"2.2.2.0/24", "3.3.3.3"}), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	_ = f.PutPrefix("block", netip.MustParsePrefix("9.9.9.9/32"), 0) // with the CLI

	// A removal that fails is tried again by the next reload, whatever its config says.
	next := conf([]string{"7.7.7.7"}, nil, []string{"3.3.3.3", "4.4.4.4"})
	if n, err := e.Reload(next, func(string, netip.Prefix) error { return errors.New("busy") }); err == nil || n != 0 {
		t.Errorf("n=%d err=%v", n, err)
	}
	if n, err := e.Reload(next, del); err != nil || n != 2 {
		t.Errorf("n=%d err=%v", n, err)
	}
	check("reload", "block", "3.3.3.3/32", "4.4.4.4/32", "9.9.9.9/32")
	check("reload", "allow")
	check("reload", "protect", "7.7.7.7/32")
	if n, err := e.Reload(conf(nil, nil, nil), del); err != nil || n != 3 {
		t.Errorf("n=%d err=%v", n, err)
	}
	check("all gone", "block", "9.9.9.9/32")
	check("all gone", "protect")
	if f.cfg.Flags&bpf.FProtectedOnly != 0 {
		t.Error("protected-only still on")
	}
}
