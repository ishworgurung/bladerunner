// Package source reads the bytes of a blocklist from where it is published.
//
// To add a source, implement Source and register a constructor for its URL scheme in an
// init function. Nothing else changes: the config accepts `url: <scheme>://...`, and
// scheduling, back-off, the disk cache, the safety checks and the metrics are shared.
package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"

	"github.com/ishworgurung/bladerunner/internal/registry"
)

// Source is one place a list comes from.
type Source interface {
	// Fetch returns the current contents. have is the Version of the copy we already
	// hold, or "" for none; if that is still current, return Unchanged without data.
	// Return an *Error to say how soon a failed fetch may be repeated. Errors must not
	// contain the address, which may hold an access token.
	Fetch(ctx context.Context, have string) (Result, error)
	// Remote reports whether fetching costs a publisher something. Remote lists are
	// fetched once per refresh period, kept on disk for the next boot and compared with
	// their previous size. Other lists are simply looked at every few seconds.
	Remote() bool
}

// Result is the outcome of a successful Fetch.
type Result struct {
	Unchanged bool
	Data      []byte
	// Version identifies this copy to the source's own later Fetch calls. It is opaque to
	// everyone else, and is stored on disk for remote sources.
	Version string
}

// Error is a failed Fetch.
type Error struct {
	Err error
	// Unreached: nothing was contacted, so trying again soon bothers nobody.
	Unreached bool
	// Wait: the publisher answered. Asking again soon would not help and could get the
	// host blocked, so wait for the next refresh.
	Wait bool
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// ErrNotReady means the list is being changed right now. It is not a failure.
var ErrNotReady = errors.New("not ready")

// Constructor checks an address and builds its Source, without contacting anything.
type Constructor func(u *url.URL) (Source, error)

var schemes registry.Registry[Constructor]

// Register makes a source available for URLs with the given scheme.
func Register(scheme string, c Constructor) { schemes.Register(scheme, c) }

// New builds the Source for an address such as https://example.net/list.txt. Its errors
// do not repeat the address.
func New(address string) (Source, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, errors.New("not a valid url")
	}
	c, err := schemes.Get(u.Scheme)
	if err != nil {
		return nil, fmt.Errorf("url scheme %w", err)
	}
	return c(u)
}

// MaxBytes is the largest list that is read.
const MaxBytes = 16 << 20

// ReadLimited reads all of r, for use in Fetch. It fails if there is more than MaxBytes.
func ReadLimited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cut short: %w", err)
	}
	if len(b) > MaxBytes {
		return nil, &Error{Err: fmt.Errorf("larger than %d MiB", MaxBytes>>20), Wait: true}
	}
	return b, nil
}
