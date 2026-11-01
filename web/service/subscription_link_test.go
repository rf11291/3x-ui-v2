package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestSubscriptionLinkOptions(t *testing.T) {
	for _, tt := range []struct {
		name                           string
		keepScheme, keepPort, keepPath bool
		want                           string
	}{
		{"keep all", true, true, true, "http://new.example:2096/sub/"},
		{"replace scheme", false, true, true, "https://new.example:2096/sub/"},
		{"replace port", true, false, true, "http://new.example:8443/sub/"},
		{"replace path", true, true, false, "http://new.example:2096/public/"},
		{"keep scheme", true, false, false, "http://new.example:8443/public/"},
		{"keep port", false, true, false, "https://new.example:2096/public/"},
		{"keep path", false, false, true, "https://new.example:8443/sub/"},
		{"replace all", false, false, false, "https://new.example:8443/public/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			options := SubscriptionLinkOptions{"https://new.example:8443/public", tt.keepScheme, tt.keepPort, tt.keepPath}
			if got := options.Apply("http://old.example:2096/sub/"); got != tt.want {
				t.Fatalf("URL = %q, want %q", got, tt.want)
			}
		})
	}
	for _, tt := range []struct {
		name, base, domain string
		keep               bool
		want               string
	}{
		{"blank override", "http://old.example:2096/sub/", "", false, "http://old.example:2096/sub/"},
		{"bare domain defaults", "http://old.example:2096/sub/", "new.example", false, "https://new.example/"},
		{"preserve implicit port", "https://old.example/sub/", "new.example:8443", true, "https://new.example/sub/"},
		{"replace IPv6 host", "http://[::1]:2096/sub/", "new.example", true, "http://new.example:2096/sub/"},
		{"IPv6 target", "http://old.example:2096/sub/", "https://[2001:db8::1]/new/", false, "https://[2001:db8::1]/new/"},
		{"escaped path", "https://old.example/a%2Fb/?key=one#fragment", "new.example", true, "https://new.example/a%2Fb/?key=one#fragment"},
		{"escaped replacement path", "http://old.example/sub/", "new.example/a%2Fb", false, "https://new.example/a%2Fb/"},
		{"empty base", "", "new.example", true, ""},
		{"relative base", "/sub/", "new.example", true, "/sub/"},
		{"invalid base", "https://%zz/sub/", "new.example", true, "https://%zz/sub/"},
		{"invalid stored override", "https://old.example/sub/", "https://", false, "https://old.example/sub/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			options := SubscriptionLinkOptions{tt.domain, tt.keep, tt.keep, tt.keep}
			if got := options.Apply(tt.base); got != tt.want {
				t.Fatalf("URL = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBotSubscriptionLinksUsePublicAddress(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "settings.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })
	inbound := model.Inbound{
		Protocol: model.VLESS,
		Tag:      "synthetic-subscription",
		Settings: `{"clients":[{"email":"test@example.test","subId":"test-id","enable":true}]}`,
	}
	if err := database.GetDB().Create(&inbound).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.GetDB().Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: "test@example.test"}).Error; err != nil {
		t.Fatal(err)
	}
	s := SettingService{}
	settings, err := s.GetAllSetting()
	if err != nil {
		t.Fatal(err)
	}
	settings.SubDomain = "listen.example"
	settings.SubJsonEnable = true
	settings.SubLinkDomain = "https://public.example/links"
	settings.SubLinkKeepScheme = false
	settings.SubLinkKeepPort = false
	if err := s.UpdateAllSetting(settings); err != nil {
		t.Fatal(err)
	}
	bot := Tgbot{}
	a, b, err := bot.buildSubscriptionURLs("test@example.test")
	if err != nil || a != "https://public.example/sub/test-id" || b != "https://public.example/json/test-id?format=json" {
		t.Fatalf("unexpected bot links: %q, %q, %v", a, b, err)
	}
	settings.SubURI = "http://origin.example:2096/custom//"
	settings.SubJsonURI = "http://origin.example:2096/json//"
	if err := s.UpdateAllSetting(settings); err != nil {
		t.Fatal(err)
	}
	a, b, err = bot.buildSubscriptionURLs("test@example.test")
	if err != nil || a != "https://public.example/custom//test-id" || b != "https://public.example/json//test-id?format=json" {
		t.Fatalf("preserving paths must retain trailing slashes: %q, %q, %v", a, b, err)
	}
	settings.SubLinkKeepPath = false
	if err := s.UpdateAllSetting(settings); err != nil {
		t.Fatal(err)
	}
	a, b, err = bot.buildSubscriptionURLs("test@example.test")
	if err != nil || a != "https://public.example/links/test-id" || b != "https://public.example/links/test-id?format=json" {
		t.Fatalf("bot formats must remain distinct on a shared path: %q, %q, %v", a, b, err)
	}
	settings.SubJsonEnable = false
	if err := s.UpdateAllSetting(settings); err != nil {
		t.Fatal(err)
	}
	a, b, err = bot.buildSubscriptionURLs("test@example.test")
	if err != nil || a != "https://public.example/links/test-id" || b != "" {
		t.Fatalf("unexpected bot links with replacement path and JSON disabled: %q, %q, %v", a, b, err)
	}
}
