package sub

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"go.yaml.in/yaml/v3"
)

func readSingle(t *testing.T, text string) map[string]any {
	t.Helper()
	var doc map[string][]map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil || len(doc) != 1 || len(doc["proxies"]) != 1 {
		t.Fatalf("expected only one proxy: %v", err)
	}
	if mi := os.Getenv("MIHOMO_TEST_BINARY"); mi != "" {
		dir := t.TempDir()
		file := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(mi, "-t", "-d", dir, "-f", file).CombinedOutput(); err != nil {
			t.Fatalf("Mihomo refused %v: %s", doc["proxies"][0]["type"], out)
		}
	}
	return doc["proxies"][0]
}

func TestClashSelectionAndEscaping(t *testing.T) {
	s := NewSubClashService(NewSubService(false, "-ieo"))
	ib := &model.Inbound{Protocol: model.Trojan, Port: 443, Remark: "name\n  - name: second", Settings: `{"clients":[{"email":"picked","password":"000123","subId":"same"},{"email":"other","password":"hidden","subId":"same"}]}`, StreamSettings: `{"network":"ws","security":"tls","wsSettings":{"path":"/chat","host":"host.test","headers":{"X-App":"client"}},"tlsSettings":{"serverName":"tls.test","alpn":["http/1.1"],"settings":{"fingerprint":"chrome"}},"externalProxy":[{"dest":"bad","port":0},{"dest":"[2001:db8::2]","port":"8443","forceTls":"same"}]}`}
	if _, err := s.single(ib, "picked", "panel.test", 0); err == nil {
		t.Fatal("invalid endpoint silently replaced")
	}
	if _, err := s.single(ib, "other-missing", "panel.test", 1); err == nil {
		t.Fatal("invalid user silently replaced")
	}
	text, err := s.single(ib, "picked", "panel.test", 1)
	if err != nil {
		t.Fatal(err)
	}
	p := readSingle(t, text)
	if strings.Contains(text, "hidden") || p["password"] != "000123" || p["server"] != "2001:db8::2" || p["port"] != 8443 || p["sni"] != "tls.test" || p["client-fingerprint"] != "chrome" {
		t.Fatal("wrong user, server or TLS metadata")
	}
	ws := p["ws-opts"].(map[string]any)
	if ws["path"] != "/chat" || ws["headers"].(map[string]any)["Host"] != "host.test" {
		t.Fatal("WS headers missing")
	}
	ib.StreamSettings = `{"network":"unsupported"}`
	if _, err := s.single(ib, "picked", "panel.test", 0); err == nil {
		t.Fatal("unsupported transport exported")
	}
}

func TestClashHysteriaAndWireGuard(t *testing.T) {
	s := NewSubClashService(NewSubService(false, "-ieo"))
	ib := &model.Inbound{Protocol: model.Hysteria2, Port: 443, Remark: "HY", Settings: `{"clients":[{"email":"picked","auth":"only-hy"}]}`, StreamSettings: `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"hy.test","alpn":["h3"]},"finalmask":{"udp":[{"type":"salamander","settings":{"password":"obfs-key"}}]}}`}
	text, err := s.single(ib, "picked", "node.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	p := readSingle(t, text)
	if p["type"] != "hysteria2" || p["sni"] != "hy.test" || p["password"] != "only-hy" || p["obfs-password"] != "obfs-key" {
		t.Fatal("Hysteria2 parameters missing")
	}
	key := func() (string, string) {
		secret, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return base64.StdEncoding.EncodeToString(secret.Bytes()), base64.StdEncoding.EncodeToString(secret.PublicKey().Bytes())
	}
	server, pub := key()
	first, fp := key()
	second, sp := key()
	b, _ := json.Marshal(map[string]any{"secretKey": server, "peers": []any{map[string]any{"privateKey": first, "publicKey": fp, "allowedIPs": []string{"10.0.0.2/32"}}, map[string]any{"privateKey": second, "publicKey": sp, "allowedIPs": []string{"10.0.0.3/32"}}}})
	ib.Protocol = model.WireGuard
	ib.Settings = string(b)
	text, err = s.single(ib, "2", "node.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	p = readSingle(t, text)
	if p["private-key"] != second || p["public-key"] != pub || p["ip"] != "10.0.0.3" || strings.Contains(text, first) || strings.Contains(text, server) {
		t.Fatal("wrong peer or disclosure of server credentials")
	}
}
