package xray

import (
	"bytes"
	"encoding/json"
)

// normalizeConfigJSON accepts either a full config or a single inbound.
// Decode into a fresh tree so runtime compatibility never rewrites stored data.
func normalizeConfigJSON(data []byte) ([]byte, error) {
	var root map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}
	changed := normalizeDetour(root)
	for _, field := range []string{"inbounds", "outbounds"} {
		detours, _ := root[field].([]any)
		for _, item := range detours {
			detour, _ := item.(map[string]any)
			changed = normalizeDetour(detour) || changed
		}
	}
	if !changed {
		return data, nil
	}
	return json.Marshal(root)
}

func normalizeDetour(detour map[string]any) bool {
	switch detour["protocol"] {
	case "shadowsocks":
		return normalizeShadowsocksDetour(detour)
	case "vless":
		settings, _ := detour["settings"].(map[string]any)
		return normalizeVisionSettings(settings)
	default:
		return false
	}
}
