// Package registry maps names to implementations of an interface.
package registry

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Registry holds named values of one type. Fill it from init functions or variable
// initialisers only: it has no lock.
type Registry[T any] struct{ m map[string]T }

// Register adds v. A duplicate name is a programming error, so it panics at start-up.
func (r *Registry[T]) Register(name string, v T) {
	if _, dup := r.m[name]; dup {
		panic(fmt.Sprintf("registry: %q is registered twice", name))
	}
	if r.m == nil {
		r.m = map[string]T{}
	}
	r.m[name] = v
}

// Get finds a value by name. The error lists the names that exist.
func (r *Registry[T]) Get(name string) (T, error) {
	v, ok := r.m[name]
	if !ok {
		return v, fmt.Errorf("%q is not supported (use %s)", name, strings.Join(slices.Sorted(maps.Keys(r.m)), ", "))
	}
	return v, nil
}
