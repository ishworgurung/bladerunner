package source

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"time"
)

const (
	fetchTimeout = 2 * time.Minute
	userAgent    = "blocklist-fetch" // generic on purpose: nothing about the host or user
)

func init() { Register("https", newHTTPS) }

type httpsSource struct {
	url    string
	client *http.Client
}

// httpsVersion is what the server gave us for conditional requests.
type httpsVersion struct {
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

func newHTTPS(u *url.URL) (Source, error) {
	if u.Hostname() == "" {
		return nil, errors.New("url has no host")
	}
	if u.User != nil {
		return nil, errors.New("url must not contain a user name or password")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	t.DisableKeepAlives = true // one request a day: do not hold a connection open
	return &httpsSource{url: u.String(), client: &http.Client{
		Transport: t, Timeout: fetchTimeout, CheckRedirect: checkRedirect}}, nil
}

func (*httpsSource) Remote() bool { return true }

func checkRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return errors.New("refused a redirect to a non-https address")
	}
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	req.Header.Del("Referer") // the original URL may hold an access token
	return nil
}

func (s *httpsSource) Fetch(ctx context.Context, have string) (Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return Result{}, &Error{Err: errors.New("bad url"), Wait: true}
	}
	req.Header.Set("User-Agent", userAgent)
	var v httpsVersion
	if have != "" {
		_ = json.Unmarshal([]byte(have), &v) // if unreadable, ask for everything
	}
	if v.ETag != "" {
		req.Header.Set("If-None-Match", v.ETag)
	}
	if v.LastModified != "" {
		req.Header.Set("If-Modified-Since", v.LastModified)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // its text includes the URL
			err = ue.Err
		}
		var oe *net.OpError
		var de *net.DNSError
		return Result{}, &Error{Err: err, Unreached: errors.As(err, &de) || errors.As(err, &oe) && oe.Op == "dial"}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && v != (httpsVersion{}) {
		return Result{Unchanged: true}, nil
	}
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("server answered %d", resp.StatusCode)
		if resp.StatusCode == http.StatusNotFound {
			err = fmt.Errorf("server answered 404: %w", fs.ErrNotExist)
		}
		// "Too many requests" is about the last minutes, not about this list, so it is
		// retried with back-off like a server error.
		return Result{}, &Error{Err: err, Wait: resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests}
	}
	body, err := ReadLimited(resp.Body)
	if err != nil {
		return Result{}, err
	}
	ver, err := json.Marshal(httpsVersion{resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")})
	return Result{Data: body, Version: string(ver)}, err
}
