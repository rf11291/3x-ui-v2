package sub

import (
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/goccy/go-yaml"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

func subscriptionTestRouter(t *testing.T) (*gin.Engine, *SUBController) {
	t.Helper()
	binDir := t.TempDir()
	t.Setenv("XUI_BIN_FOLDER", binDir)
	if err := os.WriteFile(filepath.Join(binDir, "config.json"), []byte(`{"log":{"access":"none"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := database.InitDB(filepath.Join(t.TempDir(), "subscription.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })
	s := service.SettingService{}
	settings, err := s.GetAllSetting()
	if err != nil {
		t.Fatal(err)
	}
	settings.SubEnable, settings.SubJsonEnable, settings.SubClashEnable = true, true, true
	settings.SubLinkDomain = "https://public.example"
	settings.SubLinkKeepScheme, settings.SubLinkKeepPort, settings.SubLinkKeepPath = false, false, false
	if err := s.UpdateAllSetting(settings); err != nil {
		t.Fatal(err)
	}
	inbound := model.Inbound{
		Enable: true, Protocol: model.VLESS, Port: 36888, Tag: "subscription-test",
		Settings:       `{"decryption":"none","clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"test@example.test","subId":"test-id","enable":true}]}`,
		StreamSettings: `{"network":"tcp","security":"none","tcpSettings":{"header":{"type":"none"}}}`,
	}
	if err := database.GetDB().Create(&inbound).Error; err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.SetHTMLTemplate(template.Must(template.New("subpage.html").Parse("<html>subscription info</html>")))
	controller := NewSUBController(router.Group(""), "/sub/", "/json/", "/clash/",
		true, true, true, false, "|ie", "12", "", "", "", "", "", "", "", "", false, "")
	return router, controller
}

func TestSubscriptionFormatsAfterPathRewrite(t *testing.T) {
	router, controller := subscriptionTestRouter(t)
	standard, jsonLink, clashLink := controller.subService.BuildURLs("http", "origin.example:2096", "/sub/", "/json/", "/clash/", "test-id")
	for _, tt := range []struct{ name, link, want string }{
		{"standard", standard, "https://public.example/test-id"},
		{"json", jsonLink, "https://public.example/test-id?format=json"},
		{"clash", clashLink, "https://public.example/test-id?format=clash"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.link != tt.want {
				t.Errorf("generated URL = %q, want %q", tt.link, tt.want)
			}
			// The public reverse proxy maps the shared root path to /sub/.
			u, err := url.Parse(tt.link)
			if err != nil {
				t.Fatal(err)
			}
			u.Path = "/sub" + u.Path
			req := httptest.NewRequest("GET", u.String(), nil)
			if tt.name != "standard" {
				// An explicit format must also win over a browser's Accept header.
				req.Header.Set("Accept", "text/html")
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			if response.Code != 200 {
				t.Fatalf("HTTP status = %d", response.Code)
			}
			if response.Header().Get("Subscription-Userinfo") == "" {
				t.Error("subscription metadata header missing")
			}
			switch tt.name {
			case "standard":
				decoded, err := base64.StdEncoding.DecodeString(response.Body.String())
				if err != nil || !strings.HasPrefix(string(decoded), "vless://") {
					t.Error("standard subscription must retain base64 node links")
				}
			case "json":
				var config map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &config); err != nil || config["outbounds"] == nil {
					t.Fatalf("expected one JSON configuration: %v", err)
				}
			case "clash":
				var config ClashConfig
				if err := yaml.Unmarshal(response.Body.Bytes(), &config); err != nil || len(config.Proxies) != 1 {
					t.Fatalf("expected one Clash proxy: %v", err)
				}
				if !strings.HasPrefix(response.Header().Get("Content-Type"), "application/yaml") {
					t.Error("Clash subscription must have YAML content type")
				}
			}
		})
	}
	for _, path := range []string{"/json/test-id", "/clash/test-id"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest("GET", path, nil))
		if response.Code != 200 {
			t.Errorf("legacy path %s: HTTP %d", path, response.Code)
		}
	}
	controller.jsonEnabled, controller.clashEnabled = false, false
	for _, path := range []string{"/sub/test-id?format=json", "/sub/test-id?format=clash", "/json/test-id", "/clash/test-id"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest("GET", path, nil))
		if response.Code != 404 {
			t.Errorf("disabled format %s: HTTP %d, want 404", path, response.Code)
		}
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest("GET", "/sub/test-id?format=unsupported", nil))
	if response.Code != 400 {
		t.Errorf("unknown format: HTTP %d, want 400", response.Code)
	}
}
