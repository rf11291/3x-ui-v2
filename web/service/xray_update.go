package service

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/xray"
	stats "github.com/xtls/xray-core/app/stats/command"
)

var xrayUpdateLock sync.Mutex

func xrayArchiveName() string {
	osName, arch := runtime.GOOS, runtime.GOARCH
	if osName == "darwin" {
		osName = "macos"
	}
	switch arch {
	case "amd64":
		arch = "64"
	case "386":
		arch = "32"
	case "arm64":
		arch = "arm64-v8a"
	case "arm":
		arch = "arm32-v7a"
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range info.Settings {
				if setting.Key == "GOARM" && len(setting.Value) > 0 {
					switch setting.Value[0] {
					case '5':
						arch = "arm32-v5"
					case '6':
						arch = "arm32-v6"
					}
				}
			}
		}
	}
	return fmt.Sprintf("Xray-%s-%s.zip", osName, arch)
}

func downloadXrayCandidate(version, dir string) (string, error) {
	url := fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/%s/%s", version, xrayArchiveName())
	client := &http.Client{Timeout: 3 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("xray download returned HTTP %d", resp.StatusCode)
	}
	archive := filepath.Join(dir, "xray.zip")
	file, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	_, copyErr := io.Copy(file, resp.Body)
	err = file.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if err != nil {
		return "", err
	}
	reader, err := zip.OpenReader(archive)
	if err != nil {
		return "", err
	}
	defer reader.Close()
	name := "xray"
	if runtime.GOOS == "windows" {
		name = "xray.exe"
	}
	src, err := reader.Open(name)
	if err != nil {
		return "", err
	}
	defer src.Close()
	candidate := filepath.Join(dir, name)
	dst, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		return "", err
	}
	_, copyErr = io.Copy(dst, src)
	err = dst.Close()
	if copyErr != nil {
		return "", copyErr
	}
	return candidate, err
}

// installXrayCandidate owns the file transaction. Preflight runs while the old
// core is alive; the backup stays available until the new core is ready.
func installXrayCandidate(binary, candidate string, preflight, stop, start, restore func() error) error {
	if err := preflight(); err != nil {
		return err
	}
	if err := stop(); err != nil {
		return err
	}
	backup := candidate + ".previous"
	hadBinary := true
	if err := os.Rename(binary, backup); err != nil {
		if !os.IsNotExist(err) {
			return errors.Join(err, restore())
		}
		hadBinary = false
	}
	rollback := func(cause error) error {
		if hadBinary {
			if err := os.Remove(binary); err != nil && !os.IsNotExist(err) {
				return errors.Join(cause, fmt.Errorf("cannot restore Xray; previous binary retained at %s: %w", backup, err))
			}
			if err := os.Rename(backup, binary); err != nil {
				return errors.Join(cause, fmt.Errorf("cannot restore Xray; previous binary retained at %s: %w", backup, err))
			}
			if err := restore(); err != nil {
				return errors.Join(cause, fmt.Errorf("previous Xray failed to restart: %w", err))
			}
		}
		return cause
	}
	if err := os.Rename(candidate, binary); err != nil {
		return rollback(err)
	}
	if err := start(); err != nil {
		return rollback(err)
	}
	if hadBinary {
		_ = os.Remove(backup)
	}
	return nil
}

func (s *ServerService) UpdateXray(version string) error {
	if !regexp.MustCompile(`^v\d+\.\d+\.\d+$`).MatchString(version) {
		return errors.New("invalid Xray version")
	}
	xrayUpdateLock.Lock()
	defer xrayUpdateLock.Unlock()
	if err := os.MkdirAll(config.GetBinFolderPath(), 0755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(config.GetBinFolderPath(), ".xray-update-")
	if err != nil {
		return err
	}
	// Keep a backup only when filesystem rollback failed, with the path in the
	// returned error. All ordinary failures and successes clean staging.
	defer func() {
		backups, _ := filepath.Glob(filepath.Join(dir, "*.previous"))
		if len(backups) == 0 {
			_ = os.RemoveAll(dir)
		}
	}()
	candidate, err := downloadXrayCandidate(version, dir)
	if err != nil {
		return err
	}

	lock.Lock()
	defer lock.Unlock()
	cfg, err := s.xrayService.GetXrayConfig()
	if err != nil {
		return err
	}
	previous := cfg
	if p != nil {
		previous = p.GetConfig()
	}
	wasRunning := s.xrayService.IsXrayRunning()
	wasStopped := isManuallyStopped.Load()
	start := func(cfg *xray.Config) error {
		if wasStopped && !wasRunning {
			return nil
		}
		p = xray.NewProcess(cfg)
		result = ""
		if err := p.Start(); err != nil {
			return err
		}
		if err := waitXrayReady(p); err != nil {
			if p.IsRunning() {
				if stopErr := p.Stop(); stopErr != nil {
					return errors.Join(err, stopErr)
				}
			}
			return err
		}
		return nil
	}
	return installXrayCandidate(xray.GetBinaryPath(), candidate,
		func() error { return xray.TestConfig(candidate, cfg) },
		func() error {
			if p != nil && p.IsRunning() {
				return p.Stop()
			}
			return nil
		},
		func() error { return start(cfg) },
		func() error { return start(previous) },
	)
}

func waitXrayReady(process *xray.Process) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	api := &xray.XrayAPI{}
	if process.GetAPIPort() > 0 {
		if err := api.Init(process.GetAPIPort()); err != nil {
			return err
		}
		defer api.Close()
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	started := time.Now()
	for {
		if !process.IsRunning() {
			return fmt.Errorf("candidate Xray exited: %v", process.GetErr())
		}
		if api.StatsServiceClient != nil {
			attempt, done := context.WithTimeout(ctx, 300*time.Millisecond)
			_, err := (*api.StatsServiceClient).QueryStats(attempt, &stats.QueryStatsRequest{})
			done()
			if err == nil {
				return nil
			}
		} else if time.Since(started) >= time.Second {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("candidate Xray did not become ready")
		case <-ticker.C:
		}
	}
}
