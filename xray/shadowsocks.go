package xray

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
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

// normalizeShadowsocksJSON accepts either a full config or a single inbound.
// Decode into a fresh tree so runtime compatibility never rewrites stored data.
func normalizeShadowsocksJSON(data []byte) ([]byte, error) {
	var root map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}
	changed := normalizeShadowsocksDetour(root)
	for _, field := range []string{"inbounds", "outbounds"} {
		detours, _ := root[field].([]any)
		for _, item := range detours {
			detour, _ := item.(map[string]any)
			changed = normalizeShadowsocksDetour(detour) || changed
		}
	}
	if !changed {
		return data, nil
	}
	return json.Marshal(root)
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
