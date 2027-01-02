package country

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestParse(t *testing.T) {
	if len(names) != 249 {
		t.Errorf("%d countries, ISO 3166-1 has 249", len(names))
	}
	if c, err := Parse(" KP "); c != "kp" || err != nil || Name(c) != "North Korea" {
		t.Errorf("%q %v %q", c, err, Name(c))
	}
	if _, err := Parse("uk"); err == nil || !strings.Contains(err.Error(), "gb") {
		t.Errorf("uk: %v", err)
	}
	for _, s := range []string{"", "zz", "../x", "korea"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func replace(path string, b []byte) error {
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func TestState(t *testing.T) {
	dir := t.TempDir()
	if c, err := ReadState(dir); c != nil || err != nil {
		t.Fatalf("no file: %v %v", c, err)
	}
	// Edits at the same moment must not lose each other.
	var wg sync.WaitGroup
	for _, c := range []string{"kp", "aq", "bv", "hm", "kp"} {
		wg.Go(func() {
			if err := EditState(dir, replace, func(cs []string) []string { return append(cs, c) }); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if c, err := ReadState(dir); err != nil || !slices.Equal(c, []string{"aq", "bv", "hm", "kp"}) {
		t.Errorf("%v %v", c, err)
	}
	for _, bad := range []string{"{", `{"block":["../x"]}`} {
		_ = os.WriteFile(filepath.Join(dir, StateFile), []byte(bad), 0o600)
		if _, err := ReadState(dir); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
