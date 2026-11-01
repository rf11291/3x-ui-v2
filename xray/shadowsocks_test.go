package xray

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"google.golang.org/grpc"
)

const legacyKey = "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tr" // 33 bytes
const effectiveKey = "k+B+Ic3qTbEsMAY56qyzZP5p8FrjwOyex5HRgoaslvU="

func TestNormalizeShadowsocksPassword(t *testing.T) {
	key16 := "7dqD9LxdQuAUm7SgU0u3EA=="
	for _, tt := range []struct{ name, method, password, want string }{
		{"chacha", "2022-blake3-chacha20-poly1305", legacyKey, effectiveKey},
		{"aes256", "2022-blake3-aes-256-gcm", legacyKey, effectiveKey},
		{"aes128", "2022-blake3-aes-128-gcm", "a2tra2tra2tra2tra2tra2s=", key16},
		{"chain", "2022-blake3-aes-256-gcm", legacyKey + ":" + effectiveKey, effectiveKey + ":" + effectiveKey},
		{"exact", "2022-blake3-aes-256-gcm", effectiveKey, effectiveKey},
		{"classic", "aes-256-gcm", legacyKey, legacyKey},
		{"short", "2022-blake3-aes-256-gcm", key16, key16},
		{"invalid", "2022-blake3-aes-256-gcm", "invalid!", "invalid!"},
		{"invalid-chain", "2022-blake3-aes-256-gcm", legacyKey + ":!", legacyKey + ":!"},
		{"chacha-chain", "2022-blake3-chacha20-poly1305", legacyKey + ":" + legacyKey, legacyKey + ":" + legacyKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeShadowsocksPassword(tt.method, tt.password); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
			if got := NormalizeShadowsocksPassword(tt.method, tt.want); got != tt.want {
				t.Fatal("normalization is not idempotent")
			}
		})
	}
}

func TestNormalizeShadowsocksConfigShapes(t *testing.T) {
	for _, settings := range []string{
		`{"method":"2022-blake3-aes-256-gcm","password":"KEY"}`,
		`{"method":"2022-blake3-aes-256-gcm","password":"KEY","clients":[{"password":"KEY"}]}`,
		`{"method":"2022-blake3-aes-256-gcm","users":[{"password":"KEY"}]}`,
		`{"servers":[{"method":"2022-blake3-aes-256-gcm","password":"KEY:KEY"}]}`,
	} {
		raw := `{"protocol":"shadowsocks","settings":` + strings.ReplaceAll(settings, "KEY", legacyKey) + `}`
		for _, input := range []string{raw, `{"inbounds":[` + raw + `],"outbounds":[` + raw + `]}`} {
			data, err := normalizeShadowsocksJSON([]byte(input))
			if err != nil || strings.Contains(string(data), legacyKey) || !strings.Contains(string(data), effectiveKey) {
				t.Fatalf("normalization failed: %v", err)
			}
		}
	}
	other := `{"protocol":"trojan","settings":{"method":"2022-blake3-aes-256-gcm","password":"` + legacyKey + `"}}`
	data, err := normalizeShadowsocksJSON([]byte(other))
	if err != nil || string(data) != other {
		t.Fatal("non-Shadowsocks configuration changed")
	}
}

func TestConfigNormalizesLegacyShadowsocksKeyWithoutMutatingSource(t *testing.T) {
	raw := `[{"protocol":"shadowsocks","settings":{"servers":[{"address":"example.invalid","port":443,"method":"2022-blake3-chacha20-poly1305","password":"` + legacyKey + `"}]},"custom":{"large":9007199254740993}}]`
	cfg := &Config{OutboundConfigs: json_util.RawMessage(raw)}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), effectiveKey) || strings.Contains(string(data), legacyKey) {
		t.Fatal("runtime config did not preserve the legacy effective key")
	}
	if !strings.Contains(string(data), "9007199254740993") {
		t.Fatal("unrelated numeric data lost precision")
	}
	if string(cfg.OutboundConfigs) != raw {
		t.Fatal("source configuration was mutated")
	}
}

type captureUserClient struct {
	command.HandlerServiceClient
	request *command.AlterInboundRequest
}

func (c *captureUserClient) AlterInbound(_ context.Context, req *command.AlterInboundRequest, _ ...grpc.CallOption) (*command.AlterInboundResponse, error) {
	c.request = req
	return &command.AlterInboundResponse{}, nil
}

func TestAddShadowsocks2022UserAccount(t *testing.T) {
	capture := &captureUserClient{}
	var client command.HandlerServiceClient = capture
	api := &XrayAPI{HandlerServiceClient: &client}
	if err := api.AddUser("shadowsocks", "ss", map[string]any{
		"email": "test@example.invalid", "cipher": "2022-blake3-aes-256-gcm", "password": legacyKey,
	}); err != nil {
		t.Fatal(err)
	}
	operation, err := capture.request.Operation.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	user := operation.(*command.AddUserOperation).User
	account, err := user.Account.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	ss, ok := account.(*shadowsocks_2022.Account)
	if !ok {
		t.Fatalf("AddUser sent %T, want shadowsocks_2022.Account", account)
	}
	if ss.Key != effectiveKey || user.Email != "test@example.invalid" {
		t.Fatal("AddUser lost the effective key or email")
	}
}
