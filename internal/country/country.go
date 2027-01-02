// Package country knows the country codes, and keeps the list of countries blocked from
// the command line.
//
// The CLI and the daemon do not talk to each other directly. The CLI edits StateFile; the
// daemon notices within a second, applies it, and describes the result in StatusFile.
package country

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// codesFile has one "code name" line for each ISO 3166-1 entry.
//
//go:embed codes.txt
var codesFile string

var names = func() map[string]string {
	m := map[string]string{}
	for line := range strings.Lines(codesFile) {
		if code, name, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			m[code] = name
		}
	}
	return m
}()

// Parse checks a two-letter country code and returns it in lower case.
func Parse(s string) (string, error) {
	code := strings.ToLower(strings.TrimSpace(s))
	if names[code] != "" {
		return code, nil
	}
	if code == "uk" {
		return "", errors.New(`"uk" is not a country code: use gb`)
	}
	return "", fmt.Errorf("%q is not a country code: use two letters, such as kp for North Korea", s)
}

// Name returns the country's name for a code from Parse.
func Name(code string) string { return names[code] }

const (
	// StateFile holds the countries blocked from the command line.
	StateFile = "countries.json"
	// StatusFile is written by the daemon.
	StatusFile = "countries-status.json"
)

// State is the content of StateFile.
type State struct {
	Block []string `json:"block"`
}

// ReadState returns the codes in dir's StateFile; a missing file means none.
func ReadState(dir string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, StateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", StateFile, err)
	}
	for i, c := range s.Block {
		if s.Block[i], err = Parse(c); err != nil {
			return nil, fmt.Errorf("%s: %w", StateFile, err)
		}
	}
	return s.Block, nil
}

// EditState changes StateFile while no other process can. write must replace the file
// atomically.
func EditState(dir string, write func(path string, data []byte) error, edit func(codes []string) []string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer unix.Close(fd) // also releases the lock
	for {
		if err = unix.Flock(fd, unix.LOCK_EX); !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("lock %s: %w", dir, err)
	}
	codes, err := ReadState(dir)
	if err != nil {
		return err
	}
	codes = edit(codes)
	slices.Sort(codes)
	b, err := json.Marshal(State{Block: slices.Compact(codes)})
	if err != nil {
		return err
	}
	return write(filepath.Join(dir, StateFile), append(b, '\n'))
}
