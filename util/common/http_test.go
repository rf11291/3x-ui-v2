package common

import (
	"net/http/httptest"
	"testing"
)

func TestRequestHost(t *testing.T) {
	for _, tt := range []struct{ requestURL, forwarded, host, authority string }{
		{"http://node.example:2096/", "", "node.example", "node.example:2096"},
		{"http://127.0.0.1/", " public.example:443, internal.example ", "public.example", "public.example:443"},
		{"http://[2001:db8::1]:2096/", "", "2001:db8::1", "[2001:db8::1]:2096"},
		{"http://127.0.0.1/", "[2001:db8::2]", "2001:db8::2", "[2001:db8::2]"},
	} {
		req := httptest.NewRequest("GET", tt.requestURL, nil)
		req.Header.Set("X-Real-IP", "198.51.100.25")
		req.Header.Set("X-Forwarded-Host", tt.forwarded)
		host, authority := RequestHost(req)
		if host != tt.host || authority != tt.authority {
			t.Errorf("RequestHost(%s, %s) = (%s, %s), want (%s, %s)", tt.requestURL, tt.forwarded, host, authority, tt.host, tt.authority)
		}
	}
}
