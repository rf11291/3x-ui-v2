package service

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"net"
	"testing"
)

func TestCopyUsesDestinationMethod(t *testing.T) {
	var svc InboundService
	for method, n := range map[string]int{"2022-blake3-aes-256-gcm": 32, "2022-blake3-aes-128-gcm": 16} {
		seen := map[string]bool{}
		for range 64 {
			copy, err := svc.buildTargetClientFromSource(model.Client{Password: "source", SubID: "group"}, model.Shadowsocks, method, "copy", "")
			key, e := base64.StdEncoding.DecodeString(copy.Password)
			if err != nil || e != nil || len(key) != n || seen[copy.Password] || copy.SubID != "group" {
				t.Fatal("incorrect copy")
			}
			seen[copy.Password] = true
		}
		ib := &model.Inbound{Protocol: model.Shadowsocks}
		keys := ssKeys{Method: method, Password: newSSKey(method), Clients: []model.Client{{Email: "copy", Password: "0123456789abcdef0123456789abcdef"}}}
		b, _ := json.Marshal(keys)
		ib.Settings = string(b)
		if validateSS(ib, nil, nil) == nil {
			t.Fatal("accepted UUID as an SS key")
		}
		describeSS(ib)
		if n == 32 && (len(ib.SSInvalid) != 1 || ib.SSInvalid[0] != "copy") {
			t.Fatal("invalid key not flagged")
		}
		keys.Clients[0].Password = base64.StdEncoding.EncodeToString(make([]byte, n+1))
		b, _ = json.Marshal(keys)
		ib.Settings = string(b)
		if validateSS(ib, ib, nil) != nil || validateSS(ib, nil, nil) == nil {
			t.Fatal("legacy/new distinction lost")
		}
		describeSS(ib)
		if !xray.ValidSSKey(method, ib.SSKeys["copy"]) || ib.Settings != string(b) {
			t.Fatal("legacy key mismatch")
		}
	}
}

func TestRestartPreflightAndRecovery(t *testing.T) {
	old, next := &xray.Config{}, &xray.Config{}
	for _, failure := range []string{"check", "stop", "start", "none"} {
		var events string
		step := func(name string) error {
			events += name + " "
			if name == failure {
				return errors.New(name)
			}
			return nil
		}
		err := applyCoreConfig(old, next, func() error { return step("check") }, func() error { return step("stop") }, func(c *xray.Config) error {
			if c == old {
				return step("restore")
			}
			return step("start")
		})
		want := map[string]string{"check": "check ", "stop": "check stop ", "start": "check stop start restore ", "none": "check stop start "}[failure]
		if (err == nil) != (failure == "none") || events != want {
			t.Fatalf("%s: %s %v", failure, events, err)
		}
	}
}

func TestBindValidation(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ib := &model.Inbound{Enable: true, Listen: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Protocol: model.VLESS}
	if checkNewListener(ib, nil) == nil || checkNewListener(ib, ib) != nil {
		t.Fatal("listener probe confused new and active sockets")
	}
}

func TestLegacyTelegramInput(t *testing.T) {
	for _, v := range []string{`""`, `"73"`, "73"} {
		var c model.Client
		if err := json.Unmarshal([]byte(`{"tgId":`+v+`,"group":"a","subId":"test","email":"ok"}`), &c); err != nil || c.Group != "a" || c.SubID != "test" || c.Email != "ok" {
			t.Fatalf("legacy form failed %v", err)
		}
	}
}
