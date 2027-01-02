// Package reconcile owns every allow and block entry that comes from a feed.
//
// Several sources (Redis, blocklist feeds) can list the same range, but the kernel map
// holds one value per range and does not record who added it. So sources never write to
// the map themselves. Each hands its complete set to the Reconciler, which works out one
// result per range: permanent if any source says so, otherwise the longest lifetime, and
// removed when no source lists it any more. Ranges from the YAML file are never touched.
package reconcile

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/ishworgurung/bladerunner/internal/bpf"
)

const (
	repairInterval = 5 * time.Minute
	// maxRemovalLogs caps the removals named in the log per update.
	maxRemovalLogs = 100
)

// Sink is where entries go. *bpf.Objects implements it; tests use a fake.
type Sink interface {
	PutPrefix(set string, p netip.Prefix, ttl time.Duration) error
	DelPrefix(set string, p netip.Prefix) error
}

// lister is the optional part of a Sink that Repair needs.
type lister interface {
	ListPrefixes(set string) ([]bpf.PrefixEntry, error)
}

// expiry is when an entry ends; the zero time means never.
type expiry = time.Time

// Reconciler merges the sources. Its methods may be called from any goroutine.
type Reconciler struct {
	sink   Sink
	log    *slog.Logger
	static func(set string) []netip.Prefix

	mu   sync.Mutex
	sets map[string]*set // by set name, "allow" or "block"
}

type set struct {
	sources   map[string]map[netip.Prefix]expiry
	installed map[netip.Prefix]expiry // what we put in the kernel
}

// New returns an empty Reconciler. static returns the ranges the YAML file owns; it is
// called on every change, so a config reload takes effect.
func New(sink Sink, log *slog.Logger, static func(set string) []netip.Prefix) *Reconciler {
	if static == nil {
		static = func(string) []netip.Prefix { return nil }
	}
	return &Reconciler{sink: sink, log: log, static: static, sets: map[string]*set{}}
}

func (r *Reconciler) set(name string) *set {
	s := r.sets[name]
	if s == nil {
		s = &set{sources: map[string]map[netip.Prefix]expiry{}, installed: map[netip.Prefix]expiry{}}
		r.sets[name] = s
	}
	return s
}

func (r *Reconciler) staticSet(name string) map[netip.Prefix]bool {
	m := map[netip.Prefix]bool{}
	for _, p := range r.static(name) {
		m[p] = true
	}
	return m
}

// want returns the merged result for p, and false if no source lists it.
func (s *set) want(p netip.Prefix, now time.Time) (best expiry, ok bool) {
	for _, src := range s.sources {
		e, listed := src[p]
		if !listed || !e.IsZero() && !e.After(now) {
			continue
		}
		if e.IsZero() {
			return e, true
		}
		if !ok || e.After(best) {
			best, ok = e, true
		}
	}
	return best, ok
}

// Update replaces everything that source lists in one set. A lifetime of 0 means
// permanent. It returns how many kernel writes failed; those are retried by the next
// update of the same range, or by Repair.
func (r *Reconciler) Update(source, name string, entries map[netip.Prefix]time.Duration) (failed int) {
	return r.update(source, name, entries, true)
}

// Drop withdraws everything a source lists in one set, because the operator removed the
// source. The caller logs that once, so the ranges are not named one by one.
func (r *Reconciler) Drop(source, name string) (failed int) {
	return r.update(source, name, nil, false)
}

// Release handles a range that is no longer in the YAML file. If a source lists it, the
// entry becomes that source's; otherwise it is removed.
func (r *Reconciler) Release(name string, p netip.Prefix) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, now := r.set(name), time.Now()
	e, ok := s.want(p, now)
	if !ok {
		if err := r.sink.DelPrefix(name, p); err != nil {
			return err
		}
		delete(s.installed, p)
		return nil
	}
	var ttl time.Duration
	if !e.IsZero() {
		ttl = e.Sub(now)
	}
	if err := r.sink.PutPrefix(name, p, ttl); err != nil {
		return err
	}
	s.installed[p] = e
	return nil
}

func (r *Reconciler) update(source, name string, entries map[netip.Prefix]time.Duration, logEach bool) (failed int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	s, static := r.set(name), r.staticSet(name)

	next := make(map[netip.Prefix]expiry, len(entries))
	for p, ttl := range entries {
		var e expiry
		if ttl > 0 {
			e = now.Add(ttl)
		}
		next[p] = e
	}
	prev := s.sources[source]
	s.sources[source] = next

	for p := range next {
		failed += r.install(name, s, p, static, now)
	}
	removed := 0
	for p := range prev {
		if _, still := next[p]; still {
			continue
		}
		if _, other := s.want(p, now); other {
			failed += r.install(name, s, p, static, now)
			continue
		}
		was, ours := s.installed[p]
		if !ours {
			continue
		}
		if !static[p] {
			if err := r.sink.DelPrefix(name, p); err != nil {
				failed++
				next[p] = now // keep an already expired claim, so the next update retries
				r.log.Warn("feed: delete failed", "list", name, "prefix", p, "source", source, "err", err)
				continue
			}
			if removed++; logEach && removed <= maxRemovalLogs {
				r.logRemoval(name, p, source, !was.IsZero() && was.Before(now.Add(time.Second)))
			}
		}
		delete(s.installed, p)
	}
	if logEach && removed > maxRemovalLogs {
		r.log.Warn("feed ranges removed: more than can be logged one by one",
			"list", name, "source", source, "not_shown", removed-maxRemovalLogs)
	}
	return failed
}

// logRemoval names a range that no source lists any more. The map does not record who
// added an entry, so we cannot tell whether an operator had also blocked it by hand.
func (r *Reconciler) logRemoval(name string, p netip.Prefix, source string, ranOut bool) {
	switch {
	case ranOut: // its own lifetime ended: routine
		r.log.Info("feed range expired", "list", name, "prefix", p, "source", source)
	case name == "block":
		r.log.Warn("feed range removed: no source lists it any more; a manual block on it is removed too, "+
			"use the YAML blocklist for lasting blocks", "prefix", p, "source", source)
	default:
		r.log.Info("feed range removed: no source lists it any more", "list", name, "prefix", p, "source", source)
	}
}

// install writes the merged result for p if the kernel may not have it yet.
func (r *Reconciler) install(name string, s *set, p netip.Prefix, static map[netip.Prefix]bool, now time.Time) (failed int) {
	e, ok := s.want(p, now)
	if !ok || static[p] { // the YAML entry is permanent: a feed must not shorten it
		return 0
	}
	if have, ours := s.installed[p]; ours && have.IsZero() && e.IsZero() {
		return 0 // permanent and already there
	}
	var ttl time.Duration
	if !e.IsZero() {
		ttl = e.Sub(now)
	}
	if err := r.sink.PutPrefix(name, p, ttl); err != nil {
		r.log.Warn("feed: put failed", "list", name, "prefix", p, "err", err)
		return 1
	}
	s.installed[p] = e
	return 0
}

// Repair compares the kernel with the merged result and rewrites entries that another
// writer removed or shortened, such as `bladerunner block --ttl` on a listed range.
func (r *Reconciler) Repair() {
	l, ok := r.sink.(lister)
	if !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, s := range r.sets {
		es, err := l.ListPrefixes(name)
		if err != nil {
			r.log.Warn("feed: cannot check entries", "list", name, "err", err)
			continue
		}
		now := time.Now()
		ends := make(map[netip.Prefix]expiry, len(es))
		for _, e := range es {
			switch {
			case e.Expired:
			case e.Expires == 0:
				ends[e.Prefix] = expiry{}
			default:
				ends[e.Prefix] = now.Add(e.Expires)
			}
		}
		static := r.staticSet(name)
		fixed, failed := 0, 0
		seen := map[netip.Prefix]bool{}
		for _, src := range s.sources {
			for p := range src {
				if seen[p] || static[p] {
					continue
				}
				seen[p] = true
				want, ok := s.want(p, now)
				if !ok {
					continue
				}
				have, present := ends[p]
				if present && (have.IsZero() || !want.IsZero() && have.After(want.Add(-time.Second))) {
					s.installed[p] = want
					continue
				}
				delete(s.installed, p)
				if n := r.install(name, s, p, static, now); n > 0 {
					failed += n
				} else {
					fixed++
				}
			}
		}
		if fixed+failed > 0 {
			r.log.Info("feed entries repaired", "list", name, "fixed", fixed, "failed", failed)
		}
	}
}

// Run repairs differences every five minutes until ctx is cancelled.
func (r *Reconciler) Run(ctx context.Context) {
	t := time.NewTicker(repairInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.Repair()
		}
	}
}
