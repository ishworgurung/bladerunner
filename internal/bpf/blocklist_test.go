package bpf

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// checkBits fails if any blocklist entry lacks a bit. That is the invariant that keeps
// blocked traffic from slipping past the bitmaps.
func checkBits(t *testing.T, o *Objects) {
	t.Helper()
	es, err := o.ListPrefixes("block")
	if err != nil {
		t.Fatal(err)
	}
	need := bitmaps{v4: make(bitmap, bitmapWords), v6Range: make(bitmap, bitmapWords),
		v6Net64: make(bitmap, bitmapWords), mul: o.bl.live.mul}
	for _, e := range es {
		need.mark(e.Prefix)
	}
	for name, x := range map[string][2]bitmap{"v4": {need.v4, o.bl.live.v4},
		"v6Range": {need.v6Range, o.bl.live.v6Range}, "v6Net64": {need.v6Net64, o.bl.live.v6Net64}} {
		for i := range x[0] {
			if miss := x[0][i] &^ x[1][i]; miss != 0 {
				t.Fatalf("%s word %d: bits %#x are missing", name, i, miss)
			}
		}
	}
}

func countBits(b bitmap) (n int) {
	for i := uint32(0); i < 1<<bitmapBits; i++ {
		if b.has(i) {
			n++
		}
	}
	return
}

// srcFrame builds a UDP frame from any source address.
func srcFrame(a netip.Addr) []byte {
	if a.Is4() {
		return ip4(a.String(), "203.0.113.1", 17, udp(4000, 5000, 10), 0)
	}
	return ip6(a.String(), "2001:db8::1", 17, 64, udp(4000, 5000, 10))
}

func verdict(t *testing.T, o *Objects, src string) uint32 {
	t.Helper()
	return run(t, o, srcFrame(netip.MustParseAddr(src)))
}

func put(t *testing.T, o *Objects, p string, ttl time.Duration) {
	t.Helper()
	if err := o.PutPrefix("block", netip.MustParsePrefix(p), ttl); err != nil {
		t.Fatal(err)
	}
}

// pinDir pins o in a fresh bpffs directory.
func pinDir(t *testing.T, o *Objects) string {
	t.Helper()
	const root = "/sys/fs/bpf"
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil || fs.Type != unix.BPF_FS_MAGIC {
		t.Skip("bpffs is not mounted on " + root)
	}
	dir := filepath.Join(root, fmt.Sprintf("bladerunner-test-%d", os.Getpid()))
	t.Cleanup(func() { _ = Unpin(dir) })
	if err := o.Pin(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// randPrefix picks a prefix from a small part of the address space, so that entries
// overlap and packets often land in or next to one.
func randPrefix(r *rand.Rand) netip.Prefix {
	if r.Intn(2) == 0 {
		bits := []int{8, 12, 16, 20, 23, 24, 25, 28, 31, 32, 32, 32}[r.Intn(12)]
		return netip.PrefixFrom(randAddr(r, false), bits).Masked()
	}
	bits := []int{16, 20, 29, 31, 32, 33, 48, 56, 63, 64, 64, 64, 65, 127, 128}[r.Intn(15)]
	return netip.PrefixFrom(randAddr(r, true), bits).Masked()
}

func randAddr(r *rand.Rand, v6 bool) netip.Addr {
	if !v6 {
		return netip.AddrFrom4([4]byte{byte(11 + r.Intn(40)), byte(r.Intn(8)), byte(r.Intn(4)), byte(r.Intn(8))})
	}
	var a [16]byte
	binary.BigEndian.PutUint16(a[0:], uint16(0x2400+r.Intn(24)))
	a[3], a[5], a[7], a[15] = byte(r.Intn(8)), byte(r.Intn(4)), byte(r.Intn(4)), byte(r.Intn(4))
	return netip.AddrFrom16(a)
}

// The program must agree with the definition "some live entry contains the source",
// before and after deletions and a sweep. There is one documented exception: among
// entries in the prefix maps only the longest match counts, so an expired RANGE hides a
// wider one until the sweep removes it. Single addresses and /64s never hide anything.
func TestBlocklistMatchesReference(t *testing.T) {
	o := load(t)
	_ = o.SetConfig(defaultCfg())
	r := rand.New(rand.NewSource(1))
	ref := map[netip.Prefix]bool{} // true = live, false = already expired
	blocked := func(a netip.Addr) bool {
		longest, rangeLive := -1, false
		for p, live := range ref {
			if !p.Contains(a) {
				continue
			}
			if hashed := p.Bits() == 32 && a.Is4() || p.Bits() == 64 && a.Is6(); hashed {
				if live {
					return true
				}
			} else if p.Bits() > longest {
				longest, rangeLive = p.Bits(), live
			}
		}
		return rangeLive
	}
	check := func(stage string) {
		t.Helper()
		drops := 0
		for i := 0; i < 20000; i++ {
			a := randAddr(r, i%2 == 0)
			want := uint32(xdpPass)
			if blocked(a) {
				want = xdpDrop
				drops++
			}
			if got := run(t, o, srcFrame(a)); got != want {
				t.Fatalf("%s: %s: got %d, want %d", stage, a, got, want)
			}
		}
		if drops < 1000 || drops > 19000 {
			t.Fatalf("%s: %d of 20000 dropped: the test data is one-sided", stage, drops)
		}
		checkBits(t, o)
	}
	for len(ref) < 150 {
		p := randPrefix(r)
		ttl, live := time.Duration(0), r.Intn(4) != 0
		if !live {
			ttl = time.Nanosecond
		}
		put(t, o, p.String(), ttl)
		ref[p] = live
	}
	check("expired entries still stored")
	i := 0
	for p := range ref {
		if i++; i%3 == 0 {
			if err := o.DelPrefix("block", p); err != nil {
				t.Fatal(err)
			}
			delete(ref, p)
		}
	}
	check("after deletes")
	if _, err := o.SweepBlocklist(); err != nil {
		t.Fatal(err)
	}
	for p, l := range ref {
		if !l {
			delete(ref, p) // with these gone, any live entry that matches must block
		}
	}
	check("after sweep")
	live := len(ref)
	if es, _ := o.ListPrefixes("block"); len(es) != live {
		t.Fatalf("%d entries left, want %d", len(es), live)
	}
}

// An expired single address or /64 must not hide the range around it.
func TestExpiredEntryDoesNotHideRange(t *testing.T) {
	o := load(t)
	_ = o.SetConfig(defaultCfg())
	put(t, o, "198.51.100.0/24", 0)
	put(t, o, "198.51.100.7/32", time.Nanosecond)
	put(t, o, "2001:db8:bad::/48", 0)
	put(t, o, "2001:db8:bad:1::/64", time.Nanosecond)
	for _, a := range []string{"198.51.100.7", "2001:db8:bad:1::5"} {
		if v := verdict(t, o, a); v != xdpDrop {
			t.Errorf("%s: got %d, want drop", a, v)
		}
	}
}

// The widest ranges, which only the YAML and the CLI can add, and the smallest.
func TestBlocklistExtremes(t *testing.T) {
	for _, c := range []struct{ prefix, in, out string }{
		{"0.0.0.0/0", "9.9.9.9", "2001:db8::9"},
		{"::/0", "2a00::1", "9.9.9.9"},
		{"2000::/3", "2a00::1", "fd00::1"},
		{"255.255.255.255/32", "255.255.255.255", "255.255.255.254"},
		{"2001:db8::1/128", "2001:db8::1", "2001:db8::2"},
	} {
		o := load(t)
		_ = o.SetConfig(defaultCfg())
		put(t, o, c.prefix, 0)
		if v := verdict(t, o, c.in); v != xdpDrop {
			t.Errorf("%s must block %s: got %d", c.prefix, c.in, v)
		}
		if v := verdict(t, o, c.out); v != xdpPass {
			t.Errorf("%s must not block %s: got %d", c.prefix, c.out, v)
		}
		checkBits(t, o)
		o.Close()
	}
}

// A sweep clears leftover bits and keeps the ones still needed.
func TestSweepClearsLeftoverBits(t *testing.T) {
	o := load(t)
	put(t, o, "198.51.100.1/32", 0)
	put(t, o, "198.51.100.2/32", time.Nanosecond)
	put(t, o, "192.0.2.1/32", time.Nanosecond)
	put(t, o, "2001:db8::/29", 0)
	put(t, o, "2001:db8:1:1::/64", 0)
	if err := o.DelPrefix("block", netip.MustParsePrefix("2001:db8::/29")); err != nil {
		t.Fatal(err)
	}
	if n, err := o.SweepBlocklist(); n != 2 || err != nil {
		t.Fatalf("sweep: %d, %v", n, err)
	}
	checkBits(t, o)
	b := o.bl.live
	if v4, rng, n64 := countBits(b.v4), countBits(b.v6Range), countBits(b.v6Net64); v4 != 1 || rng != 0 || n64 != 1 {
		t.Fatalf("bits left: v4=%d v6Range=%d v6Net64=%d, want 1 0 1", v4, rng, n64)
	}
}

// Two processes' worth of writers plus the sweeper, as with the daemon and the CLI. An
// entry that nobody touches must be enforced throughout, and no bit may go missing.
func TestConcurrentWriters(t *testing.T) {
	o := load(t)
	_ = o.SetConfig(defaultCfg())
	dir := pinDir(t, o)
	// One entry per table. The two ranges lie where randPrefix never puts anything
	// narrower, because an expired range inside them would hide them until the sweep.
	guards := map[netip.Prefix][]byte{}
	for p, src := range map[string]string{
		"11.0.0.1/32":    "11.0.0.1",
		"11.200.0.0/16":  "11.200.0.1",
		"2400:1::/64":    "2400:1::5",
		"2400:ff00::/32": "2400:ff00::5",
	} {
		put(t, o, p, 0)
		guards[netip.MustParsePrefix(p)] = srcFrame(netip.MustParseAddr(src))
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	work := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := fn(); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	for i := int64(0); i < 2; i++ {
		w, err := OpenPinned(dir) // its own file descriptors, like another process
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		r := rand.New(rand.NewSource(i))
		work(func() error {
			p := randPrefix(r)
			if guards[p] != nil {
				return nil
			}
			if r.Intn(2) == 0 {
				return w.DelPrefix("block", p)
			}
			return w.PutPrefix("block", p, time.Duration(r.Intn(3))*time.Millisecond)
		})
	}
	work(func() error { _, err := o.SweepBlocklist(); return err })

	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && !t.Failed(); {
		for p, frame := range guards {
			if run(t, o, frame) != xdpDrop {
				t.Errorf("%s was not enforced during concurrent updates", p)
			}
		}
	}
	close(stop)
	wg.Wait()
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
	checkBits(t, o)
}

// A writer killed at any moment must not leave a missing bit or a stuck lock.
func TestKilledWriter(t *testing.T) {
	if dir := os.Getenv("BLADERUNNER_TEST_WRITER"); dir != "" { // the child process
		w, err := OpenPinned(dir)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("ready")
		r := rand.New(rand.NewSource(int64(os.Getpid())))
		for {
			_ = w.PutPrefix("block", randPrefix(r), 0)
			_ = w.DelPrefix("block", randPrefix(r))
			if r.Intn(20) == 0 {
				_, _ = w.SweepBlocklist()
			}
		}
	}
	o := load(t)
	dir := pinDir(t, o)
	for i := 0; i < 20; i++ {
		c := exec.Command(os.Args[0], "-test.run=^TestKilledWriter$")
		c.Env = append(os.Environ(), "BLADERUNNER_TEST_WRITER="+dir)
		out, err := c.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		if _, err := out.Read(make([]byte, 16)); err != nil {
			t.Fatalf("writer did not start: %v", err)
		}
		time.Sleep(time.Duration(5+i*3) * time.Millisecond)
		_ = c.Process.Kill()
		_ = c.Wait()
		checkBits(t, o)
		put(t, o, "192.0.2.1/32", 0) // hangs here if the lock were stuck
	}
}

// BenchmarkBlocklist times the whole program on packets from many different sources,
// with a full set of automatic blocks loaded.
func BenchmarkBlocklist(b *testing.B) {
	const ranges, hosts = 1768, 200000
	for _, v6 := range []bool{false, true} {
		o, err := Load()
		if err != nil {
			b.Skip(err)
		}
		_ = o.SetConfig(defaultCfg())
		r := rand.New(rand.NewSource(3))
		addr := func() netip.Addr {
			if !v6 {
				return netip.AddrFrom4([4]byte{byte(1 + r.Intn(222)), byte(r.Int()), byte(r.Int()), byte(r.Int())})
			}
			var a [16]byte
			r.Read(a[:])
			a[0], a[1] = 0x24+byte(r.Intn(8)), byte(r.Intn(16))
			return netip.AddrFrom16(a)
		}
		width, host, name := 16, 32, "v4"
		if v6 {
			width, host, name = 29, 64, "v6"
		}
		for i := 0; i < ranges; i++ {
			_ = o.PutPrefix("block", netip.PrefixFrom(addr(), width+r.Intn(9)).Masked(), 0)
		}
		n := hosts
		if v6 {
			n = 60000 // fits the 65,536 entries that IPv6 had before the hash table
		}
		listed := make([]netip.Addr, n)
		for i := range listed {
			listed[i] = addr()
			if err := o.PutPrefix("block", netip.PrefixFrom(listed[i], host).Masked(), 0); err != nil {
				b.Fatal(err)
			}
		}
		for _, kind := range []string{"unlisted", "listed"} {
			frames := make([][]byte, 1<<15)
			for i := range frames {
				a := addr()
				if kind == "listed" {
					a = listed[r.Intn(len(listed))]
				}
				frames[i] = srcFrame(a)
			}
			b.Run(name+"/"+kind, func(b *testing.B) {
				var total time.Duration
				for i := 0; i < b.N; i++ {
					_, d, err := o.Prog.Benchmark(frames[i%len(frames)], 1, nil)
					if err != nil {
						b.Fatal(err)
					}
					total += d
				}
				b.ReportMetric(float64(total.Nanoseconds())/float64(b.N), "ns/pkt")
			})
		}
		o.Close()
	}
}
