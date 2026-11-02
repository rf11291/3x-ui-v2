package sub

import (
	"net"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/goccy/go-yaml"
)

func TestClashSubscriptionIsStandaloneProfile(t *testing.T) {
	router, _ := subscriptionTestRouter(t)
	for _, path := range []string{"/sub/test-id?format=clash", "/clash/test-id"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest("GET", "https://node.example"+path, nil))
		if response.Code != 200 {
			t.Fatalf("%s: HTTP %d", path, response.Code)
		}
		var config map[string]any
		if err := yaml.Unmarshal(response.Body.Bytes(), &config); err != nil {
			t.Fatal(err)
		}
		var listener struct {
			MixedPort int `yaml:"mixed-port"`
		}
		if err := yaml.Unmarshal(response.Body.Bytes(), &listener); err != nil || listener.MixedPort < 1 || listener.MixedPort > 65535 {
			t.Fatal("standalone subscription has no local HTTP/SOCKS proxy listener")
		}
		if config["bind-address"] != "127.0.0.1" || config["allow-lan"] != false || config["mode"] != "rule" {
			t.Fatal("standalone subscription must use a loopback listener and rule mode")
		}
		dns, ok := config["dns"].(map[string]any)
		if !ok || dns["enable"] != true || dns["enhanced-mode"] != "redir-host" {
			t.Fatal("standalone subscription is missing its DNS configuration")
		}
		host, port, err := net.SplitHostPort(dns["listen"].(string))
		if err != nil || host != "127.0.0.1" || port == "0" {
			t.Fatal("DNS must listen on a nonzero loopback port")
		}
		bootstrap, ok := dns["default-nameserver"].([]any)
		if !ok || len(bootstrap) == 0 {
			t.Fatal("DNS resolver bootstrap is missing")
		}
		for _, resolver := range bootstrap {
			if net.ParseIP(resolver.(string)) == nil {
				t.Fatal("bootstrap resolvers must not require DNS themselves")
			}
		}
		for _, key := range []string{"nameserver", "proxy-server-nameserver"} {
			resolvers, ok := dns[key].([]any)
			if !ok || len(resolvers) == 0 {
				t.Fatalf("%s is missing", key)
			}
			for _, resolver := range resolvers {
				u, err := url.Parse(resolver.(string))
				if err != nil || u.Scheme != "https" || u.Hostname() == "" {
					t.Fatalf("%s must use HTTPS resolvers", key)
				}
				if (key == "nameserver" && u.Fragment != "PROXY") || (key == "proxy-server-nameserver" && u.Fragment != "") {
					t.Fatal("normal DNS must use the proxy while node DNS bootstraps directly")
				}
			}
		}
		var profile ClashConfig
		if err := yaml.Unmarshal(response.Body.Bytes(), &profile); err != nil {
			t.Fatal(err)
		}
		if len(profile.Proxies) != 1 || profile.Proxies[0]["server"] != "node.example" {
			t.Fatal("profile defaults changed the subscribed node")
		}
		if len(profile.Rules) == 0 || profile.Rules[len(profile.Rules)-1] != "MATCH,PROXY" {
			t.Fatal("nonlocal traffic must reach the subscription's proxy group")
		}
		if config["rule-providers"] != nil || config["external-controller"] != nil || config["tun"] != nil {
			t.Fatal("minimal profile must not need external rule downloads or privileged setup")
		}
	}
}
