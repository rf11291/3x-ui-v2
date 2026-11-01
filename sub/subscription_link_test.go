package sub

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

func TestSubscriptionLinkSettingsRoundTrip(t *testing.T) {
	binDir := t.TempDir()
	t.Setenv("XUI_BIN_FOLDER", binDir)
	if err := os.WriteFile(filepath.Join(binDir, "config.json"), []byte(`{"log":{"access":"none"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := database.InitDB(filepath.Join(t.TempDir(), "settings.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })
	settingsService := service.SettingService{}
	settings, err := settingsService.GetAllSetting()
	if err != nil {
		t.Fatal(err)
	}
	if settings.SubLinkDomain != "" || !settings.SubLinkKeepScheme || !settings.SubLinkKeepPort || !settings.SubLinkKeepPath {
		t.Fatal("existing installations must default to an empty override and preserve all components")
	}
	settings.SubEnable, settings.SubJsonEnable, settings.SubClashEnable = true, true, true
	settings.SubDomain = "listen.example"
	settings.SubURI = "http://origin.example:9090/custom/"
	settings.SubLinkDomain = " Public.Example "
	if err := settingsService.UpdateAllSetting(settings); err != nil {
		t.Fatal(err)
	}

	checkLinks := func(want [3]string) {
		t.Helper()
		defaults, err := settingsService.GetDefaultSettings("panel.example:2053")
		if err != nil {
			t.Fatal(err)
		}
		for i, key := range []string{"subURI", "subJsonURI", "subClashURI"} {
			if got := defaults.(map[string]any)[key]; got != want[i] {
				t.Errorf("panel %s = %q, want %q", key, got, want[i])
			}
		}
		subService := SubService{}
		a, b, c := subService.BuildURLs("http", "127.0.0.1:2096", "/sub/", "/json/", "/clash/", "synthetic-id")
		for i, got := range []string{a, b, c} {
			wantURL := want[i] + "synthetic-id" + [3]string{"", "?format=json", "?format=clash"}[i]
			if got != wantURL {
				t.Errorf("subscription format %d = %q, want %q", i, got, wantURL)
			}
		}
		if a, b, c := subService.BuildURLs("http", "localhost", "/sub/", "/json/", "/clash/", ""); a != "" || b != "" || c != "" {
			t.Error("empty subscription IDs must not produce links")
		}
	}
	checkLinks([3]string{"http://public.example:9090/custom/", "http://public.example:2096/json/", "http://public.example:2096/clash/"})
	saved, err := settingsService.GetAllSetting()
	if err != nil {
		t.Fatal(err)
	}
	if saved.SubLinkDomain != "https://public.example" || saved.SubDomain != "listen.example" || saved.SubURI != settings.SubURI || saved.SubPort != 2096 {
		t.Fatal("override must persist independently from listeners and original URIs")
	}

	settings.SubLinkDomain = "https://edge.example:8443/links"
	settings.SubLinkKeepScheme, settings.SubLinkKeepPort, settings.SubLinkKeepPath = false, false, false
	if err := settingsService.UpdateAllSetting(settings); err != nil {
		t.Fatal(err)
	}
	checkLinks([3]string{"https://edge.example:8443/links/", "https://edge.example:8443/links/", "https://edge.example:8443/links/"})
	saved, err = settingsService.GetAllSetting()
	if err != nil || saved.SubLinkKeepScheme || saved.SubLinkKeepPort || saved.SubLinkKeepPath {
		t.Fatalf("disabled preservation options did not survive reload: %v", err)
	}

	settings.SubLinkDomain = ""
	if err := settingsService.UpdateAllSetting(settings); err != nil {
		t.Fatal(err)
	}
	checkLinks([3]string{"http://origin.example:9090/custom/", "http://listen.example:2096/json/", "http://listen.example:2096/clash/"})

	settings.SubLinkDomain = "https://user:password@invalid.example/"
	settings.WebPort = 12345
	if err := settingsService.UpdateAllSetting(settings); err == nil {
		t.Fatal("invalid override was accepted")
	}
	saved, err = settingsService.GetAllSetting()
	if err != nil || saved.SubLinkDomain != "" || saved.WebPort != 2053 {
		t.Fatalf("rejected settings must not be partially persisted: %v", err)
	}
}
