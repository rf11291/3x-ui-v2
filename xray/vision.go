package xray

import (
	"encoding/json"
	"math"
)

// visionSeed preserves valid custom padding and the core's inheritance rules.
// Invalid legacy seeds use the core defaults: negative padding or a zero
// random range can panic Xray while handling an otherwise valid connection.
func visionSeed(value any) (seed []uint32, changed bool) {
	data, err := json.Marshal(value)
	if err == nil {
		err = json.Unmarshal(data, &seed)
	}
	if err == nil && (len(seed) < 4 || validVisionSeed(seed)) {
		return seed, false
	}
	return []uint32{900, 500, 900, 256}, true
}

func validVisionSeed(seed []uint32) bool {
	for _, n := range seed[:4] {
		if n > math.MaxInt32 {
			return false
		}
	}
	// Long padding = rand(seed[1]) + seed[2] - contentLen, where
	// contentLen < seed[0]. Xray uses signed 32-bit arithmetic here.
	return seed[1] > 0 && seed[3] > 0 &&
		uint64(seed[2])+1 >= uint64(seed[0]) &&
		uint64(seed[2])+uint64(seed[1])-1 <= math.MaxInt32
}

func normalizeVisionSettings(settings map[string]any) bool {
	changed := false
	if value, ok := settings["testseed"]; ok {
		if seed, unsafe := visionSeed(value); unsafe {
			settings["testseed"] = seed
			changed = true
		}
	}
	for _, field := range []string{"clients", "users", "vnext"} {
		entries, _ := settings[field].([]any)
		for _, item := range entries {
			entry, _ := item.(map[string]any)
			changed = normalizeVisionSettings(entry) || changed
		}
	}
	return changed
}
