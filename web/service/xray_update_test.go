package service

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestInstallXrayCandidate(t *testing.T) {
	for _, fail := range []string{"", "preflight", "stop", "start"} {
		t.Run("failure-"+fail, func(t *testing.T) {
			dir := t.TempDir()
			binary, candidate := filepath.Join(dir, "xray"), filepath.Join(dir, "candidate")
			if err := os.WriteFile(binary, []byte("old"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(candidate, []byte("new"), 0700); err != nil {
				t.Fatal(err)
			}
			var calls []string
			step := func(name, wantBinary string) func() error {
				return func() error {
					calls = append(calls, name)
					data, err := os.ReadFile(binary)
					if err != nil || string(data) != wantBinary {
						t.Fatalf("%s: unexpected installed binary", name)
					}
					if name == fail {
						return errors.New("injected " + name + " failure")
					}
					return nil
				}
			}
			err := installXrayCandidate(binary, candidate, step("preflight", "old"), step("stop", "old"), step("start", "new"), step("restore", "old"))
			if (err != nil) != (fail != "") {
				t.Fatalf("unexpected result: %v", err)
			}
			want, wantCalls := "old", []string{"preflight"}
			switch fail {
			case "":
				want, wantCalls = "new", []string{"preflight", "stop", "start"}
			case "stop":
				wantCalls = []string{"preflight", "stop"}
			case "start":
				wantCalls = []string{"preflight", "stop", "start", "restore"}
			}
			if !reflect.DeepEqual(calls, wantCalls) {
				t.Fatalf("calls %v, want %v", calls, wantCalls)
			}
			data, _ := os.ReadFile(binary)
			if string(data) != want {
				t.Fatal("wrong binary left installed")
			}
		})
	}
}

func TestInstallXrayCandidateRestoresAfterRenameFailure(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "xray")
	if err := os.WriteFile(binary, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	restored := false
	noop := func() error { return nil }
	err := installXrayCandidate(binary, filepath.Join(dir, "missing"), noop, noop,
		func() error { t.Fatal("started a missing candidate"); return nil },
		func() error { restored = true; return nil })
	data, _ := os.ReadFile(binary)
	if err == nil || !restored || string(data) != "old" {
		t.Fatalf("rename failure did not restore old binary: %v", err)
	}
}

func TestInstallXrayCandidateKeepsBackupWhenRollbackFails(t *testing.T) {
	dir := t.TempDir()
	binary, candidate := filepath.Join(dir, "xray"), filepath.Join(dir, "candidate")
	for path, value := range map[string]string{binary: "old", candidate: "new"} {
		if err := os.WriteFile(path, []byte(value), 0700); err != nil {
			t.Fatal(err)
		}
	}
	noop := func() error { return nil }
	err := installXrayCandidate(binary, candidate, noop, noop, func() error {
		if err := os.Remove(binary); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(binary, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binary, "busy"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		return errors.New("startup failed")
	}, noop)
	data, _ := os.ReadFile(candidate + ".previous")
	if err == nil || !strings.Contains(err.Error(), candidate+".previous") || string(data) != "old" {
		t.Fatal("rollback failure discarded the recovery binary or its location")
	}
}
