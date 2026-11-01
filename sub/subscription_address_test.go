package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestSubscriptionAddressesIgnoreVisitorIP(t *testing.T) {
	router, _ := subscriptionTestRouter(t)
	for _, tt := range []struct{ name, forwardedHost, want string }{
		{"request host", "", "node.example"},
		{"forwarded host", "public.example:8443", "public.example"},
		{"proxy chain", " public.example:443, internal.example:2096 ", "public.example"},
	} {
		for _, format := range []string{"", "json", "clash"} {
			t.Run(tt.name+"/"+format, func(t *testing.T) {
				req := httptest.NewRequest("GET", "https://node.example:2096/sub/test-id", nil)
				if format != "" {
					req.URL.RawQuery = "format=" + format
				}
				req.Header.Set("X-Real-IP", "198.51.100.25")
				req.Header.Set("X-Forwarded-For", "198.51.100.25")
				req.Header.Set("X-Forwarded-Host", tt.forwardedHost)
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				if response.Code != 200 {
					t.Fatalf("HTTP %d", response.Code)
				}
				var host string
				switch format {
				case "":
					data, err := base64.StdEncoding.DecodeString(response.Body.String())
					if err != nil {
						t.Fatal(err)
					}
					link, err := url.Parse(strings.TrimSpace(string(data)))
					if err != nil {
						t.Fatal(err)
					}
					host = link.Hostname()
					if link.Port() != "36888" {
						t.Errorf("node port = %q, want 36888", link.Port())
					}
				case "json":
					var config struct {
						Outbounds []struct {
							Settings struct {
								Vnext []struct{ Address string }
							}
						}
					}
					if err := json.Unmarshal(response.Body.Bytes(), &config); err != nil {
						t.Fatal(err)
					}
					host = config.Outbounds[0].Settings.Vnext[0].Address
				case "clash":
					var config ClashConfig
					if err := yaml.Unmarshal(response.Body.Bytes(), &config); err != nil {
						t.Fatal(err)
					}
					host = config.Proxies[0]["server"].(string)
				}
				if host != tt.want {
					t.Errorf("node address = %q, want server hostname %q", host, tt.want)
				}
			})
		}
	}
}

func TestClashVLESSEncryption(t *testing.T) {
	router, _ := subscriptionTestRouter(t)
	for _, encryption := range []string{"none", "mlkem768x25519plus.native.1rtt.synthetic-key"} {
		var inbound model.Inbound
		if err := database.GetDB().First(&inbound).Error; err != nil {
			t.Fatal(err)
		}
		var settings map[string]any
		if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
			t.Fatal(err)
		}
		settings["encryption"] = encryption
		data, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		if err := database.GetDB().Model(&inbound).Update("settings", string(data)).Error; err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest("GET", "https://node.example/sub/test-id?format=clash", nil))
		var config ClashConfig
		if err := yaml.Unmarshal(response.Body.Bytes(), &config); err != nil || len(config.Proxies) != 1 {
			t.Fatalf("invalid Clash subscription: %v", err)
		}
		proxy := config.Proxies[0]
		if proxy["encryption"] != encryption {
			t.Errorf("VLESS encryption = %v, want %q", proxy["encryption"], encryption)
		}
		if packetEncoding, ok := proxy["packet-encoding"]; ok && packetEncoding != "xudp" && packetEncoding != "packetaddr" && packetEncoding != "packet" {
			t.Errorf("invalid UDP packet encoding: %v", packetEncoding)
		}
	}
}

func TestConcurrentSubscriptionAddresses(t *testing.T) {
	router, _ := subscriptionTestRouter(t)
	var group sync.WaitGroup
	start := make(chan struct{})
	for i := range 32 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			host := fmt.Sprintf("node-%d.example", i)
			req := httptest.NewRequest("GET", "https://"+host+"/sub/test-id", nil)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			data, err := base64.StdEncoding.DecodeString(response.Body.String())
			if err != nil {
				t.Error(err)
				return
			}
			link, err := url.Parse(strings.TrimSpace(string(data)))
			if err != nil {
				t.Error(err)
				return
			}
			if link.Hostname() != host {
				t.Errorf("request for %s received node address %s", host, link.Hostname())
			}
		}()
	}
	close(start)
	group.Wait()
}

func TestClashRealitySupportsCurrentXrayKeyExchange(t *testing.T) {
	router, _ := subscriptionTestRouter(t)
	const publicKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ"
	stream := `{"network":"tcp","security":"reality","realitySettings":{"serverNames":["target.example"],"shortIds":["abcd"],"settings":{"publicKey":"` + publicKey + `","fingerprint":"chrome"}}}`
	if err := database.GetDB().Model(&model.Inbound{}).Where("tag = ?", "subscription-test").Update("stream_settings", stream).Error; err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest("GET", "https://node.example/sub/test-id?format=clash", nil))
	var config ClashConfig
	if err := yaml.Unmarshal(response.Body.Bytes(), &config); err != nil || len(config.Proxies) != 1 {
		t.Fatalf("invalid Clash subscription: %v", err)
	}
	proxy := config.Proxies[0]
	options := proxy["reality-opts"].(map[string]any)
	if options["support-x25519mlkem768"] != true {
		t.Error("current Xray REALITY subscriptions must preserve hybrid key exchange in Mihomo")
	}
	if options["public-key"] != publicKey || options["short-id"] != "abcd" || proxy["servername"] != "target.example" || proxy["client-fingerprint"] != "chrome" {
		t.Error("REALITY peer and authentication parameters changed")
	}
}
