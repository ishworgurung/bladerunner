package lists

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ishworgurung/bladerunner/internal/config"
	"github.com/ishworgurung/bladerunner/internal/lists/source"
)

// Each remote list has two files in the state directory:
//
//	<name>.cache    the last accepted copy: one JSON line (cacheHeader), then the list
//	<name>.attempt  when the next download is allowed
//
// They are separate so that deleting the cached copy, which is how an operator accepts
// a list that shrank, does not also reset the download limit.

type cacheHeader struct {
	URLHash  string `json:"url_sha256"` // hashed, because the URL may hold a token
	DataHash string `json:"data_sha256"`
	Version  string `json:"version"` // opaque, from the source
}

type attempt struct {
	URLHash     string    `json:"url_sha256"`
	Next        time.Time `json:"next"`
	Failures    int       `json:"failures"`
	LastSuccess time.Time `json:"last_success"`
}

func hash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (m *Manager) path(name, ext string) string { return filepath.Join(m.dir, name+ext) }

// readCache returns an error wrapping os.ErrNotExist if there is no usable copy for this
// URL, and another error if the file is damaged.
func (m *Manager) readCache(c config.BlocklistFeed) (cacheHeader, []byte, error) {
	var h cacheHeader
	path := m.path(c.Name, ".cache")
	if st, err := os.Stat(path); err != nil {
		return h, nil, err
	} else if st.Size() > source.MaxBytes+4096 {
		return h, nil, errors.New("damaged: too large")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return h, nil, err
	}
	head, data, _ := bytes.Cut(b, []byte("\n"))
	if err := json.Unmarshal(head, &h); err != nil || h.DataHash != hash(data) {
		return h, nil, errors.New("damaged: checksum does not match")
	}
	if h.URLHash != hash([]byte(c.Address())) {
		return h, nil, fmt.Errorf("the url changed: %w", os.ErrNotExist)
	}
	return h, data, nil
}

func (m *Manager) writeCache(c config.BlocklistFeed, r source.Result) error {
	head, err := json.Marshal(cacheHeader{URLHash: hash([]byte(c.Address())), DataHash: hash(r.Data), Version: r.Version})
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(m.path(c.Name, ".cache"), append(append(head, '\n'), r.Data...))
}

// readAttempt returns the zero value, meaning "download now", if nothing is recorded.
func (m *Manager) readAttempt(c config.BlocklistFeed) attempt {
	var a attempt
	b, err := os.ReadFile(m.path(c.Name, ".attempt"))
	if err != nil || json.Unmarshal(b, &a) != nil || a.URLHash != hash([]byte(c.Address())) {
		return attempt{URLHash: hash([]byte(c.Address()))}
	}
	return a
}

func (m *Manager) writeAttempt(c config.BlocklistFeed, a attempt) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(m.path(c.Name, ".attempt"), b)
}
