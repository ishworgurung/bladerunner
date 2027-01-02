package lists

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ishworgurung/bladerunner/internal/config"
	"github.com/ishworgurung/bladerunner/internal/lists/format"
	"github.com/ishworgurung/bladerunner/internal/lists/source"
	"github.com/ishworgurung/bladerunner/internal/metrics"
	"github.com/ishworgurung/bladerunner/internal/reconcile"
)

// These tests only ever talk to a server in this process, never to a real publisher.

// TestMain makes the test server's certificate trusted, as an operator would with their
// own CA. It must happen before the first TLS connection.
func TestMain(m *testing.M) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	srv.Close()
	f, err := os.CreateTemp("", "lists-test-ca")
	if err != nil {
		panic(err)
	}
	if _, err := f.Write(cert); err != nil {
		panic(err)
	}
	f.Close()
	os.Setenv("SSL_CERT_FILE", f.Name())
	code := m.Run()
	os.Remove(f.Name())
	os.Exit(code)
}

type kernel map[netip.Prefix]time.Duration

func (k kernel) PutPrefix(_ string, p netip.Prefix, d time.Duration) error { k[p] = d; return nil }
func (k kernel) DelPrefix(_ string, p netip.Prefix) error                  { delete(k, p); return nil }

type env struct {
	*Manager
	k   kernel
	log *bytes.Buffer
}

// start does what the daemon does at start-up, up to attaching.
func start(t *testing.T, dir string, feeds ...config.BlocklistFeed) *env {
	t.Helper()
	for i := range feeds {
		f := &feeds[i]
		if f.Name == "" {
			f.Name = fmt.Sprintf("list-%d", i)
		}
		if f.Format == "" {
			f.Format = "text"
		}
		if f.MaxEntries == 0 {
			f.MaxEntries = 25000
		}
		if f.Refresh == 0 {
			f.Refresh = 24 * time.Hour
		}
	}
	e := &env{k: kernel{}, log: &bytes.Buffer{}}
	log := slog.New(slog.NewTextHandler(e.log, nil))
	m, err := New(feeds, dir, reconcile.New(e.k, log, nil), log)
	if err != nil {
		t.Fatal(err)
	}
	m.hostAddrs = func() []netip.Addr { return nil }
	e.Manager = m
	m.LoadLocal()
	return e
}

func (e *env) get(i int) *list {
	l := e.lists[i]
	e.download(context.Background(), l)
	return l
}

func (e *env) has(p string) bool { _, ok := e.k[netip.MustParsePrefix(p)]; return ok }

// nets returns n different /24s, one per line.
func nets(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "20.%d.%d.0/24\n", i/256, i%256)
	}
	return b.String()
}

// publisher is a test server whose handler can be swapped.
type publisher struct {
	*httptest.Server
	h    atomic.Value
	hits atomic.Int32
}

func publish(t *testing.T, h http.HandlerFunc) *publisher {
	p := &publisher{}
	p.h.Store(h)
	p.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		p.h.Load().(http.HandlerFunc)(w, r)
	}))
	p.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
	p.StartTLS()
	t.Cleanup(p.Close)
	return p
}

func (p *publisher) serve(h http.HandlerFunc) { p.h.Store(h) }

func body(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, s) }
}

// ---- checks that every format and source share

func TestCheck(t *testing.T) {
	drop := `{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}` + "\n" + `{"cidr":"1.19.0.0/16","sblid":"SBL2"}` + "\n"
	for _, c := range []struct {
		name, format, data string
		allowReserved      bool
		ok, refused        int
		err                string
	}{
		{name: "text with comments", data: "\xef\xbb\xbf# head\r\n1.2.3.0/24 ; why\r\n\r\n5.6.7.8 extra\n  2a00:1::/32#x\n1.2.3.9/24\n", ok: 3},
		{name: "drop", format: "ndjson", data: drop + `{"type":"metadata","records":2}`, ok: 2},
		{name: "drop cut short", format: "ndjson", data: drop + `{"type":"metadata","records":3}`, err: "incomplete"},
		{name: "wrong json", format: "ndjson", data: `{"a":1}`, err: "not address ranges"},
		{name: "the thirteen reserved ranges in FireHOL level 1", data: "0.0.0.0/8\n10.0.0.0/8\n100.64.0.0/10\n127.0.0.0/8\n169.254.0.0/16\n" +
			"172.16.0.0/12\n192.0.0.0/24\n192.0.2.0/24\n192.168.0.0/16\n198.18.0.0/15\n198.51.100.0/24\n203.0.112.0/23\n224.0.0.0/3\n1.10.16.0/20\n", ok: 1, refused: 13},
		{name: "allow_reserved still refuses /3", data: "10.0.0.0/8\n224.0.0.0/3\n", allowReserved: true, ok: 1, refused: 1},
		{name: "html error page", data: "<html>\n<body>\nSorry\n</body>\n</html>\n", err: "not address ranges"},
		{name: "empty", data: "", err: "no valid entries"},
		{name: "only reserved", data: "10.0.0.0/8\n", err: "no valid entries"},
		{name: "5% bad", data: nets(95) + strings.Repeat("x\n", 5), ok: 95},
		{name: "over 5% bad", data: nets(94) + strings.Repeat("x\n", 6), err: "6 of 100"},
		{name: "too many", data: nets(1001), err: "max_entries"},
	} {
		if c.format == "" {
			c.format = "text"
		}
		f, err := format.Get(c.format)
		if err != nil {
			t.Fatal(err)
		}
		ok, refused, err := check([]byte(c.data), f, config.BlocklistFeed{MaxEntries: 1000, AllowReserved: c.allowReserved})
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err = %v, want %q", c.name, err, c.err)
			}
		} else if err != nil || len(ok) != c.ok || refused != c.refused {
			t.Errorf("%s: ok=%d refused=%d err=%v, want %d %d", c.name, len(ok), refused, err, c.ok, c.refused)
		}
	}
}

// No input may crash a format or get a dangerous range past the checks.
func FuzzCheck(f *testing.F) {
	f.Add([]byte("1.2.3.0/24 # x\n::ffff:1.2.3.4/97\n"), true)
	f.Add([]byte(`{"cidr":"1.10.16.0/20"}`+"\n"+`{"type":"metadata","records":1}`), false)
	f.Fuzz(func(t *testing.T, data []byte, text bool) {
		name := "ndjson"
		if text {
			name = "text"
		}
		dec, _ := format.Get(name)
		ok, _, err := check(data, dec, config.BlocklistFeed{MaxEntries: 100})
		if err == nil && (len(ok) == 0 || len(ok) > 100) {
			t.Fatalf("accepted %d entries", len(ok))
		}
		for _, p := range ok {
			if p != p.Masked() || p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 ||
				p.Overlaps(netip.MustParsePrefix("10.0.0.0/8")) || p.Overlaps(netip.MustParsePrefix("fe80::/10")) {
				t.Fatalf("accepted %s", p)
			}
		}
	})
}

// ---- adding a source and a format

// memSource and the two formats below are all it takes to support a new place and new
// ways of writing a list. They get scheduling, caching and every safety check for free.
type memSource struct{ data *string }

func (memSource) Remote() bool { return true }
func (s memSource) Fetch(_ context.Context, have string) (source.Result, error) {
	if have == *s.data {
		return source.Result{Unchanged: true}, nil
	}
	return source.Result{Data: []byte(*s.data), Version: *s.data}, nil
}

// jsonDoc is not line-based, like the address lists that cloud providers publish.
type jsonDoc struct{}

func (jsonDoc) Decode(data []byte, emit func(string)) int {
	n := 0
	for _, p := range strings.Split(strings.Trim(string(data), "[]"), ",") {
		emit(strings.Trim(p, `"`))
		n++
	}
	return n
}

var pluginData string

func init() {
	source.Register("mem", func(*url.URL) (source.Source, error) { return memSource{&pluginData}, nil })
	format.Register("csv-2nd", format.Lines(func(l []byte) format.Line {
		_, rest, _ := bytes.Cut(l, []byte(","))
		return format.Line{Entry: string(rest)}
	}))
	format.Register("json-doc", jsonDoc{})
}

func TestNewSourceAndFormatPlugIn(t *testing.T) {
	pluginData = ""
	yaml := "interface: eth0\nblocklist_feeds:\n- {name: a, url: 'mem://x', format: csv-2nd}\n- {name: b, url: 'mem://y', format: json-doc}\n"
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatalf("the config must accept them without changes: %v", err)
	}
	e := start(t, t.TempDir(), c.BlocklistFeeds...)
	pluginData = "scanner,1.2.3.0/24\nlan,10.0.0.0/8\n"
	if l := e.get(0); !e.has("1.2.3.0/24") || e.has("10.0.0.0/8") || l.refused != 1 {
		t.Errorf("csv: %v\n%s", e.k, e.log)
	}
	pluginData = `["5.6.7.0/24","2a00:1::/32"]`
	if e.get(1); !e.has("5.6.7.0/24") || !e.has("2a00:1::/32") {
		t.Errorf("json: %v\n%s", e.k, e.log)
	}
}

// ---- https source, cache and scheduling

func TestBadDownloadsKeepTheOldEntries(t *testing.T) {
	p := publish(t, body(nets(100)))
	plain := httptest.NewServer(body("9.9.9.0/24\n"))
	defer plain.Close()
	e := start(t, t.TempDir(), config.BlocklistFeed{URL: p.URL})
	e.get(0)
	if len(e.k) != 100 {
		t.Fatalf("%d entries\n%s", len(e.k), e.log)
	}
	day, soon := 24*time.Hour, 5*time.Minute
	for _, c := range []struct {
		name string
		h    http.HandlerFunc
		next time.Duration // earliest next try
	}{
		{"error page with status 200", body("<html>\nmaintenance\n</html>"), day},
		{"cut short", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "99999")
			io.WriteString(w, nets(90))
		}, soon},
		{"oversized", func(w http.ResponseWriter, _ *http.Request) {
			b := bytes.Repeat([]byte("# padding\n"), 1<<16)
			for i := 0; i <= source.MaxBytes/len(b); i++ {
				if _, err := w.Write(b); err != nil {
					return
				}
			}
		}, day},
		{"too many requests", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) }, soon},
		{"gone", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, day},
		{"server error", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, soon},
		{"forbidden", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }, day},
		{"redirect to http", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) }, soon},
		{"shrank", body(nets(49)), day},
		{"surprise 304", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(304) }, 0},
	} {
		if c.name == "surprise 304" { // asked for everything, because nothing is in force
			e.lists[0].entries = nil
			c.next = day
		}
		p.serve(c.h)
		e.lists[0].attempt.Failures = 0
		l := e.get(0)
		if len(e.k) != 100 || l.up {
			t.Errorf("%s: %d entries, up=%v", c.name, len(e.k), l.up)
		}
		if in := time.Until(l.attempt.Next); in < c.next-time.Minute || in > c.next*11/10+time.Minute {
			t.Errorf("%s: next try in %v, want about %v", c.name, in, c.next)
		}
	}
	if strings.Contains(e.log.String(), p.URL) {
		t.Errorf("the log contains the url:\n%s", e.log)
	}
}

func TestUnchangedListIsNotSentAgain(t *testing.T) {
	sent := 0
	p := publish(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(304)
			return
		}
		sent++
		w.Header().Set("ETag", `"v1"`)
		io.WriteString(w, nets(3))
	})
	dir := t.TempDir()
	e := start(t, dir, config.BlocklistFeed{URL: p.URL})
	e.get(0)
	if l := e.get(0); sent != 1 || !l.up || len(e.k) != 3 {
		t.Errorf("sent=%d up=%v entries=%d", sent, l.up, len(e.k))
	}
	// The copy does not fit the new config, so it must be fetched in full again.
	e = start(t, dir, config.BlocklistFeed{URL: p.URL, MaxEntries: 2})
	if e.get(0); sent != 2 || len(e.k) != 0 {
		t.Errorf("after a stricter config: sent=%d entries=%d", sent, len(e.k))
	}
}

func TestRestarts(t *testing.T) {
	p := publish(t, body(nets(5)))
	dir, feed := t.TempDir(), config.BlocklistFeed{URL: p.URL}
	e := start(t, dir, feed)
	if !e.due(e.lists[0], time.Now()) {
		t.Fatal("the first download must be due at once")
	}
	e.get(0)
	p.Close() // the source is offline from now on
	for i := 0; i < 5; i++ {
		e = start(t, dir, feed)
		if len(e.k) != 5 || !e.lists[0].up || e.lists[0].lastOK.IsZero() {
			t.Fatalf("restart %d: %d entries\n%s", i, len(e.k), e.log)
		}
		if e.due(e.lists[0], time.Now()) {
			t.Fatal("a restart must not download again")
		}
	}
	if !e.due(e.lists[0], time.Now().Add(27*time.Hour)) {
		t.Error("not due after the refresh period")
	}
	e.lists[0].attempt.Next = time.Now().Add(1000 * time.Hour) // written with a wrong clock
	if !e.due(e.lists[0], time.Now().Add(27*time.Hour)) {
		t.Error("a wrong recorded time must not stop downloads for good")
	}
}

// A daemon killed during every download must still back off.
func TestCrashLoopBacksOff(t *testing.T) {
	p := publish(t, body(nets(5)))
	dir, feed := t.TempDir(), config.BlocklistFeed{URL: p.URL}
	e := start(t, dir, feed)
	ctx, cancel := context.WithCancel(context.Background())
	p.serve(func(http.ResponseWriter, *http.Request) { cancel() })
	e.download(ctx, e.lists[0])
	e = start(t, dir, feed)
	if e.due(e.lists[0], time.Now()) || !e.due(e.lists[0], time.Now().Add(6*time.Minute)) {
		t.Errorf("next try: %v", time.Until(e.lists[0].attempt.Next))
	}
}

func TestNoDownloadIfItCannotBeRecorded(t *testing.T) {
	p := publish(t, body(nets(5)))
	file := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(file, nil, 0o600)
	e := start(t, filepath.Join(file, "sub"), config.BlocklistFeed{URL: p.URL})
	if e.get(0); p.hits.Load() != 0 {
		t.Error("downloaded without recording the attempt")
	}
}

func TestDamagedCache(t *testing.T) {
	p := publish(t, body(nets(5)))
	dir, feed := t.TempDir(), config.BlocklistFeed{URL: p.URL}
	start(t, dir, feed).get(0)
	path := filepath.Join(dir, "list-0.cache")
	b, _ := os.ReadFile(path)
	_ = os.WriteFile(path, b[:len(b)-3], 0o600)
	e := start(t, dir, feed)
	if len(e.k) != 0 || !strings.Contains(e.log.String(), "damaged") {
		t.Errorf("%d entries\n%s", len(e.k), e.log)
	}
	if e.get(0); len(e.k) != 5 {
		t.Error("did not recover")
	}
}

func TestDeletingTheCopyAcceptsAShrunkenList(t *testing.T) {
	p := publish(t, body(nets(100)))
	dir := t.TempDir()
	e := start(t, dir, config.BlocklistFeed{URL: p.URL})
	e.get(0)
	p.serve(body(nets(10)))
	if e.get(0); len(e.k) != 100 || !strings.Contains(e.log.String(), "shrank from 100 to 10") {
		t.Fatalf("%d entries\n%s", len(e.k), e.log)
	}
	_ = os.Remove(filepath.Join(dir, "list-0.cache"))
	if e.due(e.lists[0], time.Now()) {
		t.Error("deleting the copy must not cause an early download")
	}
	if e.get(0); len(e.k) != 10 {
		t.Errorf("%d entries", len(e.k))
	}
}

func TestRequestRevealsNothing(t *testing.T) {
	var ref, ua []string
	p := publish(t, func(w http.ResponseWriter, r *http.Request) {
		ref, ua = append(ref, r.Referer()), append(ua, r.UserAgent())
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		io.WriteString(w, nets(1))
	})
	start(t, t.TempDir(), config.BlocklistFeed{URL: p.URL + "/a?token=secret"}).get(0)
	if strings.Join(ref, "") != "" || strings.Join(ua, ",") != "blocklist-fetch,blocklist-fetch" {
		t.Errorf("referer=%q user-agent=%q", ref, ua)
	}
}

// ---- local files

func TestLocalFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "block.txt")
	write := func(s string, age time.Duration) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		_ = os.Chtimes(path, at, at)
	}
	write(nets(100), 0) // freshly written, but at start-up there is no time to wait
	e := start(t, t.TempDir(), config.BlocklistFeed{File: path})
	poll := func(step string, want int, up bool) {
		t.Helper()
		e.poll(context.Background(), e.lists[0])
		if len(e.k) != want || e.lists[0].up != up {
			t.Fatalf("%s: %d entries up=%v, want %d %v\n%s", step, len(e.k), e.lists[0].up, want, up, e.log)
		}
	}
	poll("start", 100, true)
	write(nets(2), 0)
	poll("still being written", 100, true)
	write(nets(2), time.Minute)
	poll("an own list may shrink", 2, true)
	write("rubbish\n", 2*time.Minute)
	poll("broken", 2, false)
	poll("broken, again", 2, false)
	if e.lists[0].rejected != 1 {
		t.Errorf("judged the same bytes %d times", e.lists[0].rejected)
	}
	_ = os.Remove(path)
	poll("deleted", 2, false)
	write(nets(3), time.Minute)
	poll("back", 3, true)
}

// ---- this host's addresses and the shared capacity

func TestOwnAddressIsNeverBlocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l")
	_ = os.WriteFile(path, []byte("20.0.0.0/16\n20.1.0.0/16\n2a00:1::/32\n"), 0o600)
	e := start(t, t.TempDir(), config.BlocklistFeed{File: path})
	if len(e.k) != 3 {
		t.Fatalf("%d entries", len(e.k))
	}
	// The network comes up after the list was loaded, as at boot.
	e.hostAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("20.1.2.3")} }
	e.checkHosts()
	if e.has("20.1.0.0/16") || len(e.k) != 2 || e.lists[0].ownAddr != 1 {
		t.Errorf("own address still blocked: %v", e.k)
	}
}

func TestSharedCapacityGoesInConfigOrder(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, from, n int) config.BlocklistFeed {
		var b strings.Builder
		for i := from; i < from+n; i++ {
			fmt.Fprintf(&b, "%d.%d.%d.0/24\n", 20+i>>16, i>>8&255, i&255)
		}
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(b.String()), 0o600)
		return config.BlocklistFeed{Name: name, File: p, MaxEntries: config.MaxFeedEntriesV4}
	}
	e := start(t, t.TempDir(), file("a", 0, 90000), file("b", 90000, 70000), file("c", 160000, 1000))
	if a, b, c := e.lists[0].active, e.lists[1].active, e.lists[2].active; a != 90000 || b != 0 || c != 1000 {
		t.Errorf("a=%d b=%d c=%d", a, b, c)
	}
}

func TestMetrics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l")
	_ = os.WriteFile(path, []byte("20.0.0.0/16\n10.0.0.0/8\n"), 0o600)
	e := start(t, t.TempDir(), config.BlocklistFeed{Name: "mine", File: path})
	var s metrics.Set
	e.Collect(&s)
	var b strings.Builder
	s.Write(&b)
	for _, want := range []string{`bladerunner_list_up{list="mine"} 1`, `bladerunner_list_entries{list="mine"} 1`,
		`bladerunner_list_refused_entries{list="mine"} 1`, `bladerunner_list_rejected_total{list="mine"} 0`,
		`bladerunner_list_last_success_timestamp_seconds{list="mine"} `} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %s in\n%s", want, b.String())
		}
	}
}

func TestRunStops(t *testing.T) {
	p := publish(t, body(nets(5)))
	e := start(t, t.TempDir(), config.BlocklistFeed{URL: p.URL})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	for i := 0; i < 100 && p.hits.Load() == 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	if p.hits.Load() != 1 {
		t.Errorf("%d downloads", p.hits.Load())
	}
}

func TestErrorText(t *testing.T) {
	_, err := source.New("ftp://example.net/secret")
	if err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), "https") {
		t.Errorf("err = %v", err)
	}
	var se *source.Error
	if errors.As(err, &se) {
		t.Error("a bad address is not a fetch error")
	}
}

// ---- changing the lists while running

func (e *env) set(t *testing.T, feeds ...config.BlocklistFeed) {
	t.Helper()
	for i := range feeds {
		f := &feeds[i]
		f.Format, f.MaxEntries, f.Refresh = "text", max(f.MaxEntries, 1000), 24*time.Hour
	}
	if err := e.SetFeeds(feeds); err != nil {
		t.Fatal(err)
	}
}

func (e *env) entries() int { e.mu.Lock(); defer e.mu.Unlock(); return len(e.k) }

func (e *env) wait(t *testing.T, what string, n int) {
	t.Helper()
	for i := 0; i < 250 && e.entries() != n; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if e.entries() != n {
		t.Fatalf("%s: %d entries, want %d\n%s", what, e.entries(), n, e.log)
	}
}

func TestSetFeedsWhileRunning(t *testing.T) {
	p, q := publish(t, body(nets(100))), publish(t, body("30.0.0.0/24\n"))
	e := start(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()

	a, b := config.BlocklistFeed{Name: "a", URL: p.URL}, config.BlocklistFeed{Name: "b", URL: q.URL}
	e.set(t, a)
	e.wait(t, "added", 100)
	e.set(t, b, a)
	e.wait(t, "second one added", 101)
	if p.hits.Load() != 1 {
		t.Errorf("an unchanged list was downloaded %d times", p.hits.Load())
	}
	e.set(t, b)
	if e.entries() != 1 {
		t.Errorf("%d entries right after removing a list", e.entries())
	}
	if s := e.log.String(); strings.Contains(s, "feed range removed") || !strings.Contains(s, `msg="blocklist feed removed" feed=a entries=100`) {
		t.Errorf("removal should be one line:\n%s", s)
	}
	// Back again: from the cached copy, at once, without asking the publisher.
	e.set(t, b, a)
	if e.entries() != 101 || p.hits.Load() != 1 {
		t.Errorf("re-added: %d entries, %d downloads", e.entries(), p.hits.Load())
	}
	// A new address keeps the old entries until the new list is there.
	release := make(chan struct{})
	q.serve(func(w http.ResponseWriter, _ *http.Request) { <-release; io.WriteString(w, nets(7)) })
	e.set(t, config.BlocklistFeed{Name: "a", URL: q.URL})
	if e.entries() != 100 {
		t.Errorf("new address: %d entries while downloading", e.entries())
	}
	close(release)
	e.wait(t, "new address", 7)
	// Settings that refuse the current version take effect too.
	e.lists[0].stop()
	c := e.lists[0].cfg
	c.MaxEntries = 5
	if err := e.SetFeeds([]config.BlocklistFeed{c}); err != nil || e.entries() != 0 {
		t.Errorf("max_entries: err %v, %d entries", err, e.entries())
	}
	if err := e.SetFeeds([]config.BlocklistFeed{{Name: "x", URL: "ftp://x"}}); err == nil || len(e.lists) != 1 {
		t.Error("a bad feed must change nothing")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}

// A list left out for lack of room comes in as soon as there is room.
func TestRoomIsReused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big")
	var big strings.Builder
	for i := 0; i < config.MaxFeedEntriesV4; i++ {
		fmt.Fprintf(&big, "%d.%d.%d.0/24\n", 40+i>>16, i>>8&255, i&255)
	}
	_ = os.WriteFile(path, []byte(big.String()), 0o600)
	p := publish(t, body(nets(10)))
	feeds := []config.BlocklistFeed{{Name: "big", File: path, MaxEntries: config.MaxFeedEntriesV4}, {Name: "small", URL: p.URL}}
	if _, err := Prefetch(context.Background(), dir, []config.BlocklistFeed{{Name: "small", URL: p.URL, Format: "text", MaxEntries: 100, Refresh: 24 * time.Hour}}); err != nil {
		t.Fatal(err)
	}
	e := start(t, dir, feeds...)
	if s := e.Status()["small"]; s.IPv4 != 0 || !strings.Contains(s.Err, "does not fit") {
		t.Errorf("%+v", s)
	}
	e.set(t, config.BlocklistFeed{Name: "small", URL: p.URL})
	if s := e.Status()["small"]; s.IPv4 != 10 || s.Err != "" || p.hits.Load() != 1 {
		t.Errorf("%+v after %d downloads", s, p.hits.Load())
	}
}

func TestPrefetchAndOptional(t *testing.T) {
	p := publish(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v4" {
			io.WriteString(w, "175.45.176.0/22\n")
			return
		}
		w.WriteHeader(404)
	})
	dir := t.TempDir()
	feeds := []config.BlocklistFeed{{Name: "v4", URL: p.URL + "/v4"}, {Name: "v6", URL: p.URL + "/v6", Optional: true}}
	for i := range feeds {
		feeds[i].Format, feeds[i].MaxEntries, feeds[i].Refresh = "text", 10, 24*time.Hour
	}
	for range 2 { // the second time everything comes from disk
		got, err := Prefetch(context.Background(), dir, feeds)
		if err != nil || len(got["v4"]) != 1 || len(got["v6"]) != 0 {
			t.Fatalf("%v %v", got, err)
		}
	}
	e := start(t, dir, feeds...)
	if !e.has("175.45.176.0/22") || !e.Status()["v6"].Ready || p.hits.Load() != 2 || strings.Contains(e.log.String(), "WARN") {
		t.Errorf("entries %v, %d downloads\n%s", e.k, p.hits.Load(), e.log)
	}
	// Not optional: a missing list is an error, and is not asked for again at once.
	must := config.BlocklistFeed{Name: "must", URL: p.URL + "/x", Format: "text", MaxEntries: 10, Refresh: 24 * time.Hour}
	for _, want := range []string{"404", "next try"} {
		if _, err := Prefetch(context.Background(), dir, []config.BlocklistFeed{must}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
}
