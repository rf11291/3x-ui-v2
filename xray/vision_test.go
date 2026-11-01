package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
)

func TestConfigVisionSeedPreventsCorePaddingPanic(t *testing.T) {
	// The old Rand button could generate a base below the long-padding
	// threshold. A random range of one makes the negative padding reproducible.
	const settings = `{"decryption":"none","testseed":[800,1,200,256],"clients":[]}`
	cfg := Config{InboundConfigs: []InboundConfig{{Protocol: "vless", Settings: json_util.RawMessage(settings)}}}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var runtime struct {
		Inbounds []struct {
			Settings struct{ Testseed []uint32 }
		}
	}
	if err := json.Unmarshal(data, &runtime); err != nil {
		t.Fatal(err)
	}
	if string(cfg.InboundConfigs[0].Settings) != settings {
		t.Fatal("runtime compatibility changed the editable source settings")
	}
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("generated Vision seed crashes Xray padding: %v", r)
		}
	}()
	payload := bytes.Repeat([]byte{42}, 648)
	b := buf.New()
	_, _ = b.Write(payload)
	padded := proxy.XtlsPadding(b, 0, nil, true, context.Background(), runtime.Inbounds[0].Settings.Testseed)
	defer padded.Release()
	if padded.Len() < int32(5+len(payload)) || !bytes.Equal(padded.BytesRange(5, int32(5+len(payload))), payload) {
		t.Fatal("Vision padding corrupted the payload")
	}
}

func TestConfigVisionSeedCompatibility(t *testing.T) {
	const defaults = `[900,500,900,256]`
	for _, tt := range []struct{ name, seed, want string }{
		{"negative padding", `[800,1,200,256]`, defaults},
		{"zero long random range", `[900,0,900,256]`, defaults},
		{"zero short random range", `[900,500,900,0]`, defaults},
		{"signed overflow", `[900,500,2147483647,256]`, defaults},
		{"unsigned overflow", `[900,500,4294967296,256]`, defaults},
		{"negative input", `[900,500,-1,256]`, defaults},
		{"fractional input", `[900,500,900,1.5]`, defaults},
		{"safe custom", `[200,500,900,1000]`, `[200,500,900,1000]`},
		{"zero padding boundary", `[901,1,900,1]`, `[901,1,900,1]`},
		{"inherited", `[900]`, `[900]`},
		{"unset", `null`, `null`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, settings := range []string{
				`{"testseed":` + tt.seed + `}`,
				`{"clients":[{"testseed":` + tt.seed + `}]}`,
				`{"users":[{"testseed":` + tt.seed + `}]}`,
				`{"vnext":[{"users":[{"testseed":` + tt.seed + `}]}]}`,
			} {
				raw := `[{"protocol":"vless","settings":` + settings + `}]`
				cfg := Config{OutboundConfigs: json_util.RawMessage(raw)}
				data, err := json.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				var result Config
				if err := json.Unmarshal(data, &result); err != nil {
					t.Fatal(err)
				}
				want := bytes.ReplaceAll([]byte(raw), []byte(tt.seed), []byte(tt.want))
				var gotJSON, wantJSON any
				_ = json.Unmarshal(result.OutboundConfigs, &gotJSON)
				_ = json.Unmarshal(want, &wantJSON)
				if !reflect.DeepEqual(gotJSON, wantJSON) || string(cfg.OutboundConfigs) != raw {
					t.Fatal("runtime seed or preserved source settings differ")
				}
				again, err := json.Marshal(result)
				var firstJSON, againJSON any
				_ = json.Unmarshal(data, &firstJSON)
				_ = json.Unmarshal(again, &againJSON)
				if err != nil || !reflect.DeepEqual(firstJSON, againJSON) {
					t.Fatal("runtime normalization is not idempotent")
				}
			}
		})
	}
}

func TestAddVLESSUserNormalizesVisionSeed(t *testing.T) {
	for _, value := range []any{[]uint32{800, 1, 200, 256}, []any{float64(900), float64(500), float64(900), 0.5}} {
		capture := &captureUserClient{}
		var client command.HandlerServiceClient = capture
		api := &XrayAPI{HandlerServiceClient: &client}
		if err := api.AddUser("vless", "vision", map[string]any{
			"id": "559fa5aa-f9a6-4a3a-9877-1353ddfb11e4", "email": "vision@example.invalid",
			"flow": "xtls-rprx-vision", "testseed": value,
		}); err != nil {
			t.Fatal(err)
		}
		operation, err := capture.request.Operation.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		account, err := operation.(*command.AddUserOperation).User.Account.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(account.(*vless.Account).Testseed, []uint32{900, 500, 900, 256}) {
			t.Fatal("dynamic user update sent an unsafe Vision seed")
		}
	}
}
