package middleware

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// Accept direct requests and reverse proxies preserving the browser's Host.
// Only a loopback proxy may assert the external scheme.
func SameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && peer.Addr().IsLoopback() && r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return u.Scheme == scheme
}

func PanelAccess(allowed []netip.Prefix) gin.HandlerFunc {
	protection := http.NewCrossOriginProtection()
	return func(c *gin.Context) {
		if len(allowed) > 0 {
			ip, err := netip.ParseAddr(c.RemoteIP())
			ok := false
			for _, block := range allowed {
				if err == nil && block.Contains(ip.Unmap()) {
					ok = true
					break
				}
			}
			if !ok {
				c.AbortWithStatus(http.StatusNotFound)
				return
			}
		}
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			if !SameOrigin(c.Request) || protection.Check(c.Request) != nil {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<20)
		}
		c.Next()
	}
}
