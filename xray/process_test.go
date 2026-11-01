package xray

import (
	"os"
	"runtime"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
)

func TestStartReportsExecFailure(t *testing.T) {
	t.Setenv("XUI_BIN_FOLDER", t.TempDir())
	t.Setenv("XUI_LOG_FOLDER", t.TempDir())
	logger.InitLogger(logging.CRITICAL)
	t.Cleanup(logger.CloseLogger)
	process := NewProcess(&Config{})
	if err := process.Start(); err == nil {
		t.Fatal("Start succeeded with a missing executable")
	}
	if process.IsRunning() {
		t.Fatal("failed process is marked running")
	}
}

func TestStopWaitsForProcessExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX helper")
	}
	t.Setenv("XUI_BIN_FOLDER", t.TempDir())
	t.Setenv("XUI_LOG_FOLDER", t.TempDir())
	logger.InitLogger(logging.CRITICAL)
	t.Cleanup(logger.CloseLogger)
	helper := "#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then echo 'Xray test'; exit 0; fi\nexec sleep 60\n"
	if err := os.WriteFile(GetBinaryPath(), []byte(helper), 0700); err != nil {
		t.Fatal(err)
	}
	process := NewProcess(&Config{})
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if process.IsRunning() {
			_ = process.Stop()
		}
	})
	if !process.IsRunning() {
		t.Fatal("process was not started synchronously")
	}
	if err := process.Stop(); err != nil {
		t.Fatal(err)
	}
	if process.IsRunning() {
		t.Fatal("Stop returned before process exit")
	}
	if err := os.Rename(GetBinaryPath(), GetBinaryPath()+".previous"); err != nil {
		t.Fatal(err)
	}
}
