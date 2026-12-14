package sub

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"go.yaml.in/yaml/v3"
)

func localPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func testProcess(t *testing.T, dir string, port int, binary string, argv ...string) {
	t.Helper()
	cmd := exec.Command(binary, argv...)
	cmd.Dir = dir
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for range 150 {
		if conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("listener unavailable")
}

// Run actual traffic through the exact one-node YAML. All listeners, TLS
// destinations and HTTP resources are local and all credentials synthetic.
func TestSingleClashWithMihomo(t *testing.T) {
	core, mi := os.Getenv("XRAY_TEST_BINARY"), os.Getenv("MIHOMO_TEST_BINARY")
	if core == "" || mi == "" {
		t.Skip("set XRAY_TEST_BINARY and MIHOMO_TEST_BINARY")
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "only-local-target") }))
	defer origin.Close()
	decoy := httptest.NewUnstartedServer(http.NotFoundHandler())
	decoy.Config.ErrorLog = log.New(io.Discard, "", 0)
	decoy.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	decoy.EnableHTTP2 = true
	decoy.StartTLS()
	defer decoy.Close()
	pair := decoy.TLS.Certificates[0]
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	xkey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type M = map[string]any
	const id = "1f42a4a0-368d-403f-a87e-694fe0091aac"
	const email = "selected"
	for _, tc := range []struct {
		protocol                  model.Protocol
		network, security, method string
	}{
		{model.Shadowsocks, "tcp", "none", "2022-blake3-aes-256-gcm"},
		{model.Shadowsocks, "tcp", "none", "2022-blake3-aes-128-gcm"},
		{model.VMESS, "ws", "none", ""},
		{model.VLESS, "tcp", "none", ""},
		{model.VLESS, "httpupgrade", "none", ""},
		{model.VLESS, "xhttp", "none", ""},
		{model.VLESS, "grpc", "tls", ""},
		{model.Trojan, "tcp", "tls", ""},
		{model.VLESS, "tcp", "reality", ""},
	} {
		t.Run(string(tc.protocol)+"-"+tc.network+"-"+tc.security+tc.method, func(t *testing.T) {
			dir := t.TempDir()
			port := localPort(t)
			user := M{"email": email}
			settings := M{"clients": []any{user}}
			switch tc.protocol {
			case model.Shadowsocks:
				n := 32
				if strings.Contains(tc.method, "128") {
					n = 16
				}
				settings["method"] = tc.method
				settings["password"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xfc}, n))
				user["password"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, n))
			case model.Trojan:
				user["password"] = "1234567890123"
			case model.VMESS:
				user["id"] = id
			case model.VLESS:
				user["id"] = id
				settings["decryption"] = "none"
			}
			stream := M{"network": tc.network, "security": tc.security}
			switch tc.network {
			case "ws", "httpupgrade", "xhttp":
				stream[tc.network+"Settings"] = M{"path": "/test", "host": "example.test"}
			case "grpc":
				stream["grpcSettings"] = M{"serviceName": "test"}
			}
			switch tc.security {
			case "tls":
				stream["tlsSettings"] = M{"serverName": "example.test", "certificates": []any{M{"certificate": strings.Split(certPEM, "\n"), "key": strings.Split(keyPEM, "\n")}}, "settings": M{"allowInsecure": true}}
			case "reality":
				stream["realitySettings"] = M{"target": decoy.Listener.Addr().String(), "serverNames": []string{"example.invalid"}, "privateKey": base64.RawURLEncoding.EncodeToString(xkey.Bytes()), "shortIds": []string{"0012"}, "settings": M{"fingerprint": "chrome", "publicKey": base64.RawURLEncoding.EncodeToString(xkey.PublicKey().Bytes())}}
			}
			encode := func(v any) string {
				b, e := json.Marshal(v)
				if e != nil {
					t.Fatal(e)
				}
				return string(b)
			}
			ib := &model.Inbound{Protocol: tc.protocol, Port: port, Listen: "127.0.0.1", Remark: "测试 #1", Settings: encode(settings), StreamSettings: encode(stream)}
			for _, k := range []string{"tlsSettings", "realitySettings"} {
				if security, ok := stream[k].(M); ok {
					delete(security, "settings")
				}
			}
			config := M{"inbounds": []any{M{"listen": ib.Listen, "protocol": ib.Protocol, "port": port, "settings": settings, "streamSettings": stream}}, "outbounds": []any{M{"protocol": "freedom", "settings": M{"finalRules": []M{{"action": "allow", "network": "tcp", "ip": []string{"127.0.0.1"}}}}}}}
			if err := os.WriteFile(filepath.Join(dir, "xray.json"), []byte(encode(config)), 0600); err != nil {
				t.Fatal(err)
			}
			testProcess(t, dir, port, core, "run", "-c", "xray.json")
			node, err := NewSubClashService(NewSubService(false, "-ieo")).single(ib, email, "unrelated.invalid", 0)
			if err != nil {
				t.Fatal(err)
			}
			var tree struct {
				Proxies []M `yaml:"proxies"`
			}
			if err := yaml.Unmarshal([]byte(node), &tree); err != nil || len(tree.Proxies) != 1 {
				t.Fatal("invalid single proxy")
			}
			if strings.Contains(node, "PRIVATE KEY") || strings.Contains(node, "privateKey") {
				t.Fatal("server key exposed")
			}
			mixed := localPort(t)
			name := tree.Proxies[0]["name"].(string)
			profile := node + fmt.Sprintf("mixed-port: %d\nallow-lan: false\nmode: rule\nrules:\n  - %q\n", mixed, "MATCH,"+name)
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(profile), 0600); err != nil {
				t.Fatal(err)
			}
			testProcess(t, dir, mixed, mi, "-d", dir, "-f", filepath.Join(dir, "config.yaml"))
			local, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixed))
			tr := &http.Transport{Proxy: http.ProxyURL(local)}
			defer tr.CloseIdleConnections()
			cli := &http.Client{Transport: tr, Timeout: 6 * time.Second}
			resp, err := cli.Get(origin.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if string(body) != "only-local-target" {
				t.Fatalf("proxy failed: %d", resp.StatusCode)
			}
		})
	}
}
