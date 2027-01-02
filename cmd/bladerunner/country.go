package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/ishworgurung/bladerunner/internal/bpf"
	"github.com/ishworgurung/bladerunner/internal/config"
	"github.com/ishworgurung/bladerunner/internal/country"
	"github.com/ishworgurung/bladerunner/internal/lists"
)

const defaultListsDir = "/var/lib/bladerunner/lists"

const countryUsage = `usage: bladerunner country block CODE... [--force]
       bladerunner country unblock CODE...
       bladerunner country list
CODE is a two-letter country code, such as kp for North Korea`

// cmdCountry blocks and unblocks whole countries. Unlike a blocked prefix, this outlives a
// restart of the daemon.
func cmdCountry(args []string) error {
	fs := flag.NewFlagSet("country", flag.ExitOnError)
	pin := pinFlag(fs)
	dir := fs.String("lists-dir", defaultListsDir, "must match --lists-dir of the running daemon")
	force := fs.Bool("force", false, "block even if it covers the address of your SSH session")
	var pos []string
	for len(args) > 0 { // flags may come after the codes
		fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) == 0 || (pos[0] == "list") != (len(pos) == 1) {
		return errors.New(countryUsage)
	}
	var codes []string
	for _, a := range pos[1:] {
		c, err := country.Parse(a)
		if err != nil {
			return err
		}
		if !slices.Contains(codes, c) {
			codes = append(codes, c)
		}
	}
	switch pos[0] {
	case "list":
		return countryList(*dir, *pin)
	case "block":
		return countryBlock(*dir, *pin, codes, *force)
	case "unblock":
		return countryUnblock(*dir, *pin, codes)
	}
	return errors.New(countryUsage)
}

func readStatus(dir string) (s countryStatus, err error) {
	b, err := os.ReadFile(filepath.Join(dir, country.StatusFile))
	if err != nil {
		return s, fmt.Errorf("no status from the daemon (is it running, and with this --lists-dir?): %w", err)
	}
	return s, json.Unmarshal(b, &s)
}

func (s countryStatus) get(code string) (countryState, bool) {
	i := slices.IndexFunc(s.Countries, func(c countryState) bool { return c.Code == code })
	if i < 0 {
		return countryState{}, false
	}
	return s.Countries[i], true
}

func label(code string) string { return fmt.Sprintf("%s (%s)", code, country.Name(code)) }

func countryBlock(dir, pin string, codes []string, force bool) error {
	o, err := bpf.OpenPinned(pin)
	if err != nil {
		return err
	}
	defer o.Close()
	st, err := readStatus(dir)
	if err != nil {
		return err
	}
	current, err := country.ReadState(dir)
	if err != nil {
		return err
	}
	var add []string
	for _, c := range codes {
		if slices.Contains(current, c) {
			fmt.Printf("%s is already blocked\n", label(c))
			continue
		}
		add = append(add, c)
	}
	if len(add) == 0 {
		return nil
	}

	// Download here rather than in the daemon, so that problems are reported to the person
	// who can fix them and the ranges can be checked before they are in force.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ssh, fromSSH := sshClient(os.Getenv, os.Getppid(), procEnv)
	if fromSSH && !force {
		if allowed, err := isAllowed(o, ssh); err != nil {
			return err
		} else if allowed {
			fromSSH = false
		}
	}
	for _, c := range add {
		got, err := lists.Prefetch(ctx, dir, st.Source.Feeds(c))
		if err != nil {
			return fmt.Errorf("%s not blocked: %w", label(c), err)
		}
		for _, ranges := range got {
			if fromSSH && !force && slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(ssh) }) {
				return fmt.Errorf("nothing changed: blocking %s would cut off your SSH session from %s; "+
					"run `bladerunner allow %s` first and add it to the allowlist in the config, or use --force", label(c), ssh, ssh)
			}
		}
	}
	err = country.EditState(dir, config.WriteFileAtomic, func(cs []string) []string { return append(cs, add...) })
	if err != nil {
		return err
	}
	st, err = waitFor(ctx, dir, func(s countryStatus) bool {
		return !slices.ContainsFunc(add, func(c string) bool {
			x, ok := s.get(c)
			return !ok || !x.CLI || !x.Ready && x.Err == ""
		})
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range add {
		x, _ := st.get(c)
		if x.Err != "" {
			errs = append(errs, fmt.Errorf("%s is not fully in force: %s", label(c), x.Err))
			continue
		}
		fmt.Printf("%s blocked: %d IPv4 and %d IPv6 ranges\n", label(c), x.IPv4, x.IPv6)
	}
	if c, err := o.GetConfig(); err == nil && c.Flags&bpf.FDryRun != 0 {
		fmt.Fprintln(os.Stderr, "note: dry-run is on, so matching packets are counted but not dropped")
	}
	return errors.Join(errs...)
}

func countryUnblock(dir, pin string, codes []string) error {
	var missing []string
	err := country.EditState(dir, config.WriteFileAtomic, func(cs []string) []string {
		for _, c := range codes {
			if !slices.Contains(cs, c) {
				missing = append(missing, c)
			}
		}
		return slices.DeleteFunc(cs, func(c string) bool { return slices.Contains(codes, c) })
	})
	if err != nil {
		return err
	}
	o, err := bpf.OpenPinned(pin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "note: bladerunner is not running; this applies when it starts")
		return nil
	}
	o.Close()
	st, err := waitFor(context.Background(), dir, func(s countryStatus) bool {
		return !slices.ContainsFunc(codes, func(c string) bool { x, _ := s.get(c); return x.CLI })
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range codes {
		switch x, _ := st.get(c); {
		case x.Config:
			errs = append(errs, fmt.Errorf("%s is still blocked by blocklist_countries in the config: remove it there and reload", label(c)))
		case slices.Contains(missing, c):
			fmt.Printf("%s was not blocked\n", label(c))
		default:
			fmt.Printf("%s unblocked\n", label(c))
		}
	}
	return errors.Join(errs...)
}

// waitFor waits until the daemon's status satisfies done.
func waitFor(ctx context.Context, dir string, done func(countryStatus) bool) (countryStatus, error) {
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if s, err := readStatus(dir); err == nil && done(s) {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return countryStatus{}, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return countryStatus{}, errors.New("saved, but the daemon has not applied it after 15 seconds: " +
		"check its log, and that it runs with the same --lists-dir")
}

func countryList(dir, pin string) error {
	o, err := bpf.OpenPinned(pin)
	if err != nil {
		return err
	}
	o.Close()
	s, err := readStatus(dir)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "CODE\tCOUNTRY\tFROM\tIPV4\tIPV6\tSTATE")
	for _, c := range s.Countries {
		from, state := "cli", "blocked"
		if c.Config && c.CLI {
			from = "config, cli"
		} else if c.Config {
			from = "config"
		}
		if c.Err != "" {
			state = c.Err
		} else if !c.Ready {
			state = "downloading"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\n", c.Code, country.Name(c.Code), from, c.IPv4, c.IPv6, state)
	}
	return tw.Flush()
}

func isAllowed(o *bpf.Objects, a netip.Addr) (bool, error) {
	es, err := o.ListPrefixes("allow")
	return slices.ContainsFunc(es, func(e bpf.PrefixEntry) bool { return !e.Expired && e.Prefix.Contains(a) }), err
}

// sshClient returns the address this SSH session comes from. sudo drops SSH_CONNECTION
// from the environment, so the parent processes are searched for it too.
func sshClient(getenv func(string) string, ppid int, proc func(pid int) (env []byte, ppid int, ok bool)) (netip.Addr, bool) {
	parse := func(v string) (netip.Addr, bool) {
		ip, _, _ := strings.Cut(v, " ")
		a, err := netip.ParseAddr(ip)
		return a.Unmap().WithZone(""), err == nil
	}
	if a, ok := parse(getenv("SSH_CONNECTION")); ok {
		return a, true
	}
	for range 64 {
		if ppid <= 1 {
			break
		}
		env, next, ok := proc(ppid)
		if !ok {
			break
		}
		for kv := range bytes.SplitSeq(env, []byte{0}) {
			if v, found := strings.CutPrefix(string(kv), "SSH_CONNECTION="); found {
				if a, ok := parse(v); ok {
					return a, true
				}
			}
		}
		ppid = next
	}
	return netip.Addr{}, false
}

// procEnv reads a process's environment and its parent from /proc.
func procEnv(pid int) (env []byte, ppid int, ok bool) {
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return nil, 0, false
	}
	// "pid (name) state ppid ...": the name may hold spaces and brackets.
	f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	if len(f) < 2 {
		return nil, 0, false
	}
	ppid, err = strconv.Atoi(f[1])
	env, _ = os.ReadFile(filepath.Join(dir, "environ")) // not readable: go on to its parent
	return env, ppid, err == nil
}
