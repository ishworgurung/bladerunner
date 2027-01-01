package source

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// settleTime: a file changed more recently than this may still be being written.
const settleTime = 2 * time.Second

func init() { Register("file", newFile) }

type fileSource struct{ path string }

func newFile(u *url.URL) (Source, error) {
	if u.Host != "" || u.RawQuery != "" || u.Fragment != "" || !filepath.IsAbs(u.Path) {
		return nil, errors.New("a file must be given as an absolute path")
	}
	return &fileSource{path: u.Path}, nil
}

// FileURL returns the address of a local file.
func FileURL(path string) string { return (&url.URL{Scheme: "file", Path: path}).String() }

func (*fileSource) Remote() bool { return false }

func (s *fileSource) Fetch(_ context.Context, have string) (Result, error) {
	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // a FIFO must not hang the daemon
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Result{}, err
	}
	if !st.Mode().IsRegular() {
		return Result{}, errors.New("not a regular file")
	}
	version := fmt.Sprintf("%d %d", st.Size(), st.ModTime().UnixNano())
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		version += fmt.Sprintf(" %d", sys.Ino)
	}
	if version == have {
		return Result{Unchanged: true}, nil
	}
	if age := time.Since(st.ModTime()); have != "" && age >= 0 && age < settleTime {
		return Result{}, ErrNotReady
	}
	data, err := ReadLimited(f)
	return Result{Data: data, Version: version}, err
}
