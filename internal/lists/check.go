package lists

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/ishworgurung/bladerunner/internal/cidr"
	"github.com/ishworgurung/bladerunner/internal/config"
	"github.com/ishworgurung/bladerunner/internal/lists/format"
)

// check decodes a list and applies the rules for single entries and for the whole list.
// It is the same for every source and format. It returns the usable entries and how many
// were refused, or an error if the list must not be used at all.
func check(data []byte, f format.Format, c config.BlocklistFeed) (ok []netip.Prefix, refused int, err error) {
	total, bad := 0, 0
	seen := map[netip.Prefix]bool{}
	var all []netip.Prefix
	declared := f.Decode(data, func(entry string) {
		total++
		p, valid := cidr.Parse(entry)
		switch {
		case !valid:
			bad++
		case !seen[p]:
			seen[p] = true
			all = append(all, p)
		}
	})
	if bad*20 > total { // more than 5%
		return nil, 0, fmt.Errorf("%d of %d entries are not address ranges", bad, total)
	}
	if declared != format.Unknown && declared != total {
		return nil, 0, fmt.Errorf("incomplete: the list says it has %d entries but %d arrived", declared, total)
	}
	if len(all) > c.MaxEntries {
		return nil, 0, fmt.Errorf("%d entries is over max_entries (%d)", len(all), c.MaxEntries)
	}
	for _, p := range all {
		if cidr.TooBroad(p) || !c.AllowReserved && cidr.Reserved(p) {
			refused++
			continue
		}
		ok = append(ok, p)
	}
	if len(ok) == 0 {
		return nil, 0, errors.New("no valid entries")
	}
	return ok, refused, nil
}
