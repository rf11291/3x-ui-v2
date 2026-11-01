package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

func TestShadowsocksSubscriptionsPreserveLegacyEffectiveKey(t *testing.T) {
	const original = "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tr"
	const normalized = "k+B+Ic3qTbEsMAY56qyzZP5p8FrjwOyex5HRgoaslvU="
	const method = "2022-blake3-aes-256-gcm"
	inbound := &model.Inbound{Listen: "127.0.0.1", Port: 443, Protocol: model.Shadowsocks,
		Settings:       `{"method":"` + method + `","password":"` + original + `","clients":[{"email":"test@example.invalid","password":"` + original + `"}]}`,
		StreamSettings: `{"network":"tcp","security":"none"}`,
	}
	stored := inbound.Settings
	client := model.Client{Email: "test@example.invalid", Password: original}
	service := &SubService{address: "127.0.0.1", remarkModel: "|ie"}
	link, err := url.Parse(service.genShadowsocksLink(inbound, client.Email))
	if err != nil {
		t.Fatal(err)
	}
	auth, err := base64.StdEncoding.DecodeString(link.User.Username())
	if err != nil || string(auth) != method+":"+normalized+":"+normalized {
		t.Fatalf("share link has an incompatible key: %v", err)
	}
	js := &SubJsonService{}
	var outbound map[string]any
	if err := json.Unmarshal(js.genServer(inbound, json_util.RawMessage(inbound.StreamSettings), client), &outbound); err != nil {
		t.Fatal(err)
	}
	password := outbound["settings"].(map[string]any)["servers"].([]any)[0].(map[string]any)["password"]
	if password != normalized+":"+normalized {
		t.Fatal("JSON subscription has an incompatible key")
	}
	clash := &SubClashService{SubService: service}
	proxy := clash.buildProxy(inbound, client, map[string]any{"network": "tcp", "security": "none"}, "")
	if proxy["password"] != normalized+":"+normalized {
		t.Fatal("Clash subscription has an incompatible key")
	}
	if inbound.Settings != stored || !strings.Contains(inbound.Settings, original) {
		t.Fatal("subscription generation mutated stored settings")
	}
}
