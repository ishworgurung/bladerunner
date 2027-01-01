package cidr

import (
	"net/netip"
	"testing"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3.4":            "1.2.3.4/32",
		"1.2.3.4/24":         "1.2.3.0/24",
		"::ffff:1.2.3.4":     "1.2.3.4/32",
		"::ffff:1.2.3.4/120": "1.2.3.0/24",
		"2a00::1":            "2a00::1/128",
		"2a00:1::5/32":       "2a00:1::/32",
		"::ffff:0:0/95":      "",
		"fe80::1%eth0":       "",
		"1.2.3":              "",
		"1.2.3.4/33":         "",
		"<html>":             "",
		"":                   "",
	} {
		p, ok := Parse(in)
		if ok != (want != "") || ok && p.String() != want {
			t.Errorf("Parse(%q) = %v, %v; want %q", in, p, ok, want)
		}
	}
}

func TestSafetyRules(t *testing.T) {
	for _, c := range []struct {
		p               string
		broad, reserved bool
	}{
		{"224.0.0.0/3", true, true}, {"2.0.0.0/7", true, false}, {"1.0.0.0/8", false, false},
		{"2a00::/15", true, false}, {"2a00::/16", false, false}, {"::/0", true, true},
		{"10.0.0.0/8", false, true}, {"10.1.2.3/32", false, true}, {"172.0.0.0/8", false, true},
		{"172.32.0.0/16", false, false}, {"100.64.0.0/10", false, true}, {"100.128.0.0/16", false, false},
		{"169.254.169.254/32", false, true}, {"255.255.255.255/32", false, true}, {"8.8.8.8/32", false, false},
		{"fe80::/16", false, true}, {"fd00::/16", false, true}, {"ff02::/16", false, true}, {"::1/128", false, true},
		{"2001:db8:1::/48", false, true}, {"2001:db9::/32", false, false}, {"3fff::/16", false, false},
	} {
		p := netip.MustParsePrefix(c.p)
		if TooBroad(p) != c.broad || Reserved(p) != c.reserved {
			t.Errorf("%s: broad=%v reserved=%v, want %v %v", p, TooBroad(p), Reserved(p), c.broad, c.reserved)
		}
	}
}
