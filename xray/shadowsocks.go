package xray

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
)

// NormalizeShadowsocksPassword preserves the effective key used by the legacy
// sing-shadowsocks implementation for overlong SS2022 keys. Invalid keys are
// left for Xray to reject; ordinary Shadowsocks passwords are never changed.
func NormalizeShadowsocksPassword(method, password string) string {
	var size int
	switch strings.ToLower(method) {
	case "2022-blake3-aes-128-gcm":
		size = 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		size = 32
	default:
		return password
	}
	keys := strings.Split(password, ":")
	if strings.EqualFold(method, "2022-blake3-chacha20-poly1305") && len(keys) != 1 {
		return password
	}
	for i, key := range keys {
		decoded, err := base64.StdEncoding.DecodeString(key)
		if err != nil || len(decoded) < size {
			return password
		}
		if len(decoded) > size {
			hash := sha256.Sum256(decoded)
			keys[i] = base64.StdEncoding.EncodeToString(hash[:size])
		}
	}
	return strings.Join(keys, ":")
}

func normalizeShadowsocksDetour(detour map[string]any) bool {
	if detour["protocol"] != "shadowsocks" {
		return false
	}
	settings, _ := detour["settings"].(map[string]any)
	method, _ := settings["method"].(string)
	changed := normalizeShadowsocksKey(settings, method)
	for _, field := range []string{"servers", "clients", "users"} {
		entries, _ := settings[field].([]any)
		for _, item := range entries {
			entry, _ := item.(map[string]any)
			cipher, _ := entry["method"].(string)
			if cipher == "" && field != "servers" {
				cipher = method
			}
			changed = normalizeShadowsocksKey(entry, cipher) || changed
		}
	}
	return changed
}

func normalizeShadowsocksKey(settings map[string]any, method string) bool {
	password, ok := settings["password"].(string)
	if !ok {
		return false
	}
	normalized := NormalizeShadowsocksPassword(method, password)
	if normalized == password {
		return false
	}
	settings["password"] = normalized
	return true
}

func SSKeySize(method string) int {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return 32
	}
	return 0
}

func ValidSSKey(method, key string) bool {
	n := SSKeySize(method)
	raw, err := base64.StdEncoding.Strict().DecodeString(key)
	return n > 0 && err == nil && len(raw) == n && base64.StdEncoding.EncodeToString(raw) == key
}

// A multitenant AES inbound must never become a single-user server when
// the last user is disabled. This random identity is runtime-only.
var lockedSSKey = sync.OnceValue(func() []byte {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return key
})

func LockEmptySS(settings map[string]any) {
	method, _ := settings["method"].(string)
	n := SSKeySize(method)
	if n == 0 || !strings.Contains(method, "-aes-") {
		return
	}
	clients, exists := settings["clients"]
	if !exists {
		clients = settings["users"]
	}
	if list, _ := clients.([]any); len(list) > 0 {
		return
	}
	settings["clients"] = []any{map[string]any{"email": "/locked", "password": base64.StdEncoding.EncodeToString(lockedSSKey()[:n])}}
}
