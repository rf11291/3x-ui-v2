package service

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

type ssKeys struct {
	Method   string         `json:"method"`
	Password string         `json:"password"`
	Clients  []model.Client `json:"clients"`
}

func readSS(ib *model.Inbound) ssKeys {
	var keys ssKeys
	if ib != nil && ib.Protocol == model.Shadowsocks {
		_ = json.Unmarshal([]byte(ib.Settings), &keys)
	}
	return keys
}

func newSSKey(method string) string {
	n := xray.SSKeySize(method)
	if n == 0 {
		n = 32
	}
	key := make([]byte, n)
	_, _ = rand.Read(key)
	return base64.StdEncoding.EncodeToString(key)
}

// Only unchanged credentials may use the old core's long-key derivation.
func checkSSKey(method, key, previous string) error {
	n := xray.SSKeySize(method)
	if n == 0 {
		return nil
	}
	if previous == key {
		key = xray.NormalizeShadowsocksPassword(method, key)
	}
	if !xray.ValidSSKey(method, key) {
		return fmt.Errorf("%s requires a standard Base64 key of %d bytes", method, n)
	}
	return nil
}

func validateSS(ib, old *model.Inbound, clients []model.Client) error {
	if ib.Protocol != model.Shadowsocks {
		return nil
	}
	keys := readSS(ib)
	if keys.Method == "" || (strings.HasPrefix(keys.Method, "2022-") && xray.SSKeySize(keys.Method) == 0) {
		return fmt.Errorf("invalid Shadowsocks method")
	}
	if xray.SSKeySize(keys.Method) == 0 {
		return nil
	}
	prev := keys
	if old != ib {
		prev = readSS(old)
	}
	if prev.Method != keys.Method {
		prev = ssKeys{}
	}
	if err := checkSSKey(keys.Method, keys.Password, prev.Password); err != nil {
		return fmt.Errorf("server key: %w", err)
	}
	if clients == nil {
		clients = keys.Clients
	}
	if strings.Contains(keys.Method, "chacha20") && len(clients) > 0 {
		return fmt.Errorf("SS2022 ChaCha20 does not support multiple users")
	}
	existing := make(map[string]string, len(prev.Clients))
	for _, c := range prev.Clients {
		existing[c.Email] = c.Password
	}
	for i, c := range clients {
		if err := checkSSKey(keys.Method, c.Password, existing[c.Email]); err != nil {
			return fmt.Errorf("client %d: %w", i+1, err)
		}
	}
	return nil
}

// Export derived keys separately so a visit to the editor never migrates stored credentials.
func describeSS(ib *model.Inbound) {
	keys := readSS(ib)
	if xray.SSKeySize(keys.Method) == 0 {
		return
	}
	ib.SSInvalid = nil
	ib.SSKeys = map[string]string{}
	inspect := func(id, key string) {
		effective := xray.NormalizeShadowsocksPassword(keys.Method, key)
		if !xray.ValidSSKey(keys.Method, effective) {
			ib.SSInvalid = append(ib.SSInvalid, id)
		} else if key != effective {
			ib.SSKeys[id] = effective
		}
	}
	inspect("", keys.Password)
	for _, c := range keys.Clients {
		inspect(c.Email, c.Password)
	}
}
