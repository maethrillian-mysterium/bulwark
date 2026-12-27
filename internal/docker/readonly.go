package docker

import (
	"errors"
	"fmt"
	"net/http"
)

// ErrReadOnly is returned by a ReadOnly client for any request that is not a
// GET or HEAD.
var ErrReadOnly = errors.New("docker: read-only client")

// ReadOnly returns a copy of c that refuses, before anything reaches the
// daemon, every request that is not a GET or HEAD. All of the Docker API's
// create, start, stop, rename, pull and remove calls are POST or DELETE, so a
// caller holding this client cannot change a container or an image whatever
// method it calls. c itself is unchanged.
func (c *Client) ReadOnly() *Client {
	ro := *c
	hc := *c.HTTPClient
	base := hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	hc.Transport = readOnlyTransport{base: base}
	ro.HTTPClient = &hc
	return &ro
}

type readOnlyTransport struct{ base http.RoundTripper }

func (t readOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("%w: refused %s", ErrReadOnly, req.Method)
	}
	return t.base.RoundTrip(req)
}
