package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
)

// TestConfig checks a candidate binary without binding listeners or replacing
// config.json. Assets must come from the active bin directory, not staging.
func TestConfig(binary string, cfg *Config) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	assets, err := filepath.Abs(config.GetBinFolderPath())
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(assets, ".xray-check-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-test", "-c", file.Name())
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assets)
	if err := cmd.Run(); err != nil {
		// Xray errors can contain passwords/private keys. Never surface its raw
		// output in the update API or panel logs.
		return fmt.Errorf("xray configuration preflight failed: %w", err)
	}
	return nil
}
