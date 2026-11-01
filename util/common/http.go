package common

import (
	"net/http"
	"net/url"
	"strings"
)

// RequestHost returns the server hostname and host:port advertised by the
// request. Forwarded client IP headers identify the visitor, never the server.
func RequestHost(r *http.Request) (host, authority string) {
	authority = strings.TrimSpace(strings.SplitN(r.Header.Get("X-Forwarded-Host"), ",", 2)[0])
	if authority == "" {
		authority = r.Host
	}
	u := url.URL{Host: authority}
	return u.Hostname(), authority
}
