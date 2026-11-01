package service

import (
	"net"
	"net/url"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

// SubscriptionLinkOptions only changes public links; listeners and node
// connection addresses continue to use their own settings.
type SubscriptionLinkOptions struct {
	Domain     string
	KeepScheme bool
	KeepPort   bool
	KeepPath   bool
}

// SubscriptionURLWithFormat keeps format selection independent of the public
// path, which may be shared by all formats after a domain/path override.
func SubscriptionURLWithFormat(link, format string) string {
	u, err := url.Parse(link)
	if err != nil || link == "" {
		return link
	}
	query := u.Query()
	query.Set("format", format)
	u.RawQuery = query.Encode()
	return u.String()
}

func (s *SettingService) GetSubscriptionLinkOptions() (SubscriptionLinkOptions, error) {
	var options SubscriptionLinkOptions
	var err error
	if options.Domain, err = s.getString("subLinkDomain"); err != nil {
		return options, err
	}
	if options.KeepScheme, err = s.getBool("subLinkKeepScheme"); err != nil {
		return options, err
	}
	if options.KeepPort, err = s.getBool("subLinkKeepPort"); err != nil {
		return options, err
	}
	options.KeepPath, err = s.getBool("subLinkKeepPath")
	return options, err
}

// Apply rewrites a subscription base URL before the caller appends its ID.
// Empty overrides and malformed existing URLs retain their previous behavior.
func (o SubscriptionLinkOptions) Apply(baseURL string) string {
	target, err := entity.ParseSubscriptionLinkAddress(o.Domain)
	if err != nil || target == nil || baseURL == "" {
		return baseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return baseURL
	}
	port := target.Port()
	if o.KeepPort {
		port = u.Port()
	}
	u.Host = target.Hostname()
	if port != "" {
		u.Host = net.JoinHostPort(target.Hostname(), port)
	} else if strings.Contains(u.Host, ":") {
		u.Host = "[" + u.Host + "]"
	}
	if !o.KeepScheme {
		u.Scheme = target.Scheme
	}
	if !o.KeepPath {
		u.Path, u.RawPath = target.Path, target.RawPath
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
		if u.RawPath != "" {
			u.RawPath += "/"
		}
	}
	return u.String()
}
