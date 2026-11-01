package xray

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	stats "github.com/xtls/xray-core/app/stats/command"
)

func coreBinary(t *testing.T) string {
	t.Helper()
	binary := os.Getenv("XRAY_TEST_BINARY")
	if binary == "" {
		t.Skip("set XRAY_TEST_BINARY to run real-core integration tests")
	}
	abs, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func loopbackPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func startCore(t *testing.T, binary string, cfg any) {
	t.Helper()
	dir := t.TempDir()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "run", "-c", path)
	cmd.Dir = dir
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(output.String())
		}
	})
}

func waitTCP(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("isolated core did not listen")
}

func TestCoreLegacyKeyPreflight(t *testing.T) {
	binary := coreBinary(t)
	t.Setenv("XUI_BIN_FOLDER", t.TempDir())
	raw := `{"outbounds":[{"protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":1,"method":"2022-blake3-chacha20-poly1305","password":"` + legacyKey + `"}}]}`
	path := filepath.Join(t.TempDir(), "legacy.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(binary, "run", "-test", "-c", path).Run(); err == nil {
		t.Fatal("raw overlong key unexpectedly passed the latest core")
	}
	var cfg Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := TestConfig(binary, &cfg); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(os.Getenv("XUI_BIN_FOLDER"), ".xray-check-*"))
	if len(files) != 0 {
		t.Fatal("preflight left temporary credentials behind")
	}
	const secret = "invalid-secret-must-not-appear"
	cfg.OutboundConfigs = json_util.RawMessage(strings.ReplaceAll(string(cfg.OutboundConfigs), legacyKey, secret))
	if err := os.WriteFile(GetConfigPath(), []byte("live-config-sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	err := TestConfig(binary, &cfg)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatal("invalid preflight succeeded or exposed credentials")
	}
	data, _ := os.ReadFile(GetConfigPath())
	if string(data) != "live-config-sentinel" {
		t.Fatal("preflight overwrote the live config")
	}
}

func TestCoreAPIAndProxy(t *testing.T) {
	binary := coreBinary(t)
	apiPort := loopbackPort(t)
	cfg := &Config{
		LogConfig:       json_util.RawMessage(`{"loglevel":"none","access":"none","error":"none"}`),
		API:             json_util.RawMessage(`{"tag":"api","services":["HandlerService","StatsService"]}`),
		InboundConfigs:  []InboundConfig{{Tag: "api", Listen: json_util.RawMessage(`"127.0.0.1"`), Port: apiPort, Protocol: "tunnel", Settings: json_util.RawMessage(`{"address":"127.0.0.1"}`)}},
		OutboundConfigs: json_util.RawMessage(`[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1"]}]}}]`),
		RouterConfig:    json_util.RawMessage(`{"rules":[{"type":"field","inboundTag":["api"],"outboundTag":"api"}]}`),
		Policy:          json_util.RawMessage(`{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}},"system":{"statsInboundUplink":true,"statsInboundDownlink":true}}`),
		Stats:           json_util.RawMessage(`{}`),
	}
	startCore(t, binary, cfg)
	waitTCP(t, apiPort)
	api := &XrayAPI{}
	if err := api.Init(apiPort); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := (*api.StatsServiceClient).QueryStats(ctx, &stats.QueryStatsRequest{}); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "xray-compat-ok") }))
	t.Cleanup(origin.Close)
	const id = "559fa5aa-f9a6-4a3a-9877-1353ddfb11e4"
	const email = "compat@example.invalid"
	vlessPort := loopbackPort(t)
	inbound := map[string]any{"tag": "test-vless", "listen": "127.0.0.1", "port": vlessPort, "protocol": "vless", "settings": map[string]any{"decryption": "none", "clients": []any{}}, "streamSettings": map[string]any{"network": "tcp", "security": "none"}}
	addInbound := func(in map[string]any) {
		t.Helper()
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		if err := api.AddInbound(data); err != nil {
			t.Fatal(err)
		}
	}
	addInbound(inbound)
	if err := api.AddUser("vless", "test-vless", map[string]any{"id": id, "email": email, "flow": ""}); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", vlessPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, portText, _ := net.SplitHostPort(strings.TrimPrefix(origin.URL, "http://"))
	port, _ := strconv.Atoi(portText)
	uuid, _ := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	header := append([]byte{0}, uuid...)
	header = append(header, 0, 1, byte(port>>8), byte(port), 1, 127, 0, 0, 1)
	header = append(header, []byte("GET / HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n")...)
	if _, err := conn.Write(header); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	conn.Close()
	if err != nil || len(reply) < 2 || 2+int(reply[1]) > len(reply) {
		t.Fatalf("VLESS response: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(reply[2+int(reply[1]):])), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "xray-compat-ok" {
		t.Fatal("VLESS transfer failed")
	}
	_, users, err := api.GetTraffic(false)
	if err != nil {
		t.Fatal(err)
	}
	counted := false
	for _, user := range users {
		if user.Email == email && user.Up > 0 && user.Down > 0 {
			counted = true
		}
	}
	if !counted {
		t.Fatal("VLESS traffic counters are empty")
	}
	if err := api.RemoveUser("test-vless", email); err != nil {
		t.Fatal(err)
	}
	if err := api.DelInbound("test-vless"); err != nil {
		t.Fatal(err)
	}

	t.Run("shadowsocks2022", func(t *testing.T) {
		port := loopbackPort(t)
		addInbound(map[string]any{"tag": "test-ss", "listen": "127.0.0.1", "port": port, "protocol": "shadowsocks", "settings": map[string]any{"method": "2022-blake3-aes-256-gcm", "password": legacyKey, "clients": []any{map[string]any{"email": "initial@example.invalid", "password": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}}}})
		if err := api.AddUser("shadowsocks", "test-ss", map[string]any{"cipher": "2022-blake3-aes-256-gcm", "email": email, "password": legacyKey}); err != nil {
			t.Fatal(err)
		}
		outbound := map[string]any{"protocol": "shadowsocks", "settings": map[string]any{"address": "127.0.0.1", "port": port, "method": "2022-blake3-aes-256-gcm", "password": effectiveKey + ":" + effectiveKey}}
		checkProxy(t, binary, outbound, origin.URL)
		if old := os.Getenv("XRAY_LEGACY_TEST_BINARY"); old != "" {
			outbound["settings"].(map[string]any)["password"] = legacyKey + ":" + legacyKey
			checkProxy(t, old, outbound, origin.URL)
		}
		if err := api.RemoveUser("test-ss", email); err != nil {
			t.Fatal(err)
		}
		if err := api.DelInbound("test-ss"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("reality", func(t *testing.T) {
		target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "xray-compat-ok")
		}))
		target.Config.ErrorLog = log.New(io.Discard, "", 0)
		target.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
		target.EnableHTTP2 = true
		target.StartTLS()
		t.Cleanup(target.Close)
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		port := loopbackPort(t)
		inbound["tag"], inbound["port"] = "test-reality", port
		inbound["settings"] = map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": id, "email": email}}}
		inbound["streamSettings"] = map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{"target": target.Listener.Addr().String(), "serverNames": []string{"example.invalid"}, "privateKey": base64.RawURLEncoding.EncodeToString(key.Bytes()), "shortIds": []string{"abcd"}}}
		addInbound(inbound)
		outbound := map[string]any{"protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"address": "127.0.0.1", "port": port, "users": []any{map[string]any{"id": id, "encryption": "none"}}}}}, "streamSettings": map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{"serverName": "example.invalid", "fingerprint": "chrome", "publicKey": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), "shortId": "abcd"}}}
		checkProxy(t, binary, outbound, origin.URL)
		t.Run("vision-padding", func(t *testing.T) {
			if err := api.DelInbound("test-reality"); err != nil {
				t.Fatal(err)
			}
			// A legacy seed that produces negative padding for every nonempty
			// TLS record. AddInbound must repair it before sending it to Xray.
			inbound["settings"] = map[string]any{"decryption": "none", "testseed": []int{8000, 1, 0, 256},
				"clients": []any{map[string]any{"id": id, "email": email, "flow": "xtls-rprx-vision"}}}
			addInbound(inbound)
			outbound["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["users"].([]any)[0].(map[string]any)["flow"] = "xtls-rprx-vision"
			proxyPort := loopbackPort(t)
			startCore(t, binary, map[string]any{"log": map[string]any{"loglevel": "warning"},
				"inbounds":  []any{map[string]any{"listen": "127.0.0.1", "port": proxyPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}},
				"outbounds": []any{outbound}})
			waitTCP(t, proxyPort)
			proxyURL, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", proxyPort))
			transport := target.Client().Transport.(*http.Transport).Clone()
			transport.Proxy = http.ProxyURL(proxyURL)
			transport.DisableKeepAlives = true
			transport.ForceAttemptHTTP2 = true
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			for range 12 {
				resp, err := client.Get(target.URL)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.ProtoMajor != 2 || string(body) != "xray-compat-ok" {
					t.Fatalf("Vision HTTPS transfer failed: %v", err)
				}
			}
		})
		if err := api.DelInbound("test-reality"); err != nil {
			t.Fatal(err)
		}
	})
}

func checkProxy(t *testing.T, binary string, outbound map[string]any, target string) {
	t.Helper()
	port := loopbackPort(t)
	startCore(t, binary, map[string]any{"log": map[string]any{"loglevel": "warning"}, "inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}}, "outbounds": []any{outbound}})
	waitTCP(t, port)
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "xray-compat-ok" {
		t.Fatalf("proxy transfer failed: %v", err)
	}
}
