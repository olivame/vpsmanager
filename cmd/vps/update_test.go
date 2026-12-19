package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUpdateCLI(t *testing.T) {
	key, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		scenario              string
		check, fail, download bool
	}{
		{"install", false, false, true},
		{"check", true, false, false},
		{"same", false, false, false},
		{"older", false, false, false},
		{"invalid-version", false, true, false},
		{"bad-signature", false, true, false},
		{"wrong-arch", false, true, false},
		{"bad-hash", false, true, true},
		{"wrong-binary", false, true, true},
		{"locked", false, true, false},
		{"concurrent-install", false, true, false},
		{"download-failed", false, true, true},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			if runtime.GOOS == "windows" && (tc.scenario == "install" || tc.scenario == "wrong-binary") {
				t.Skip("test fixture is a POSIX script")
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "vps")
			if err := os.WriteFile(path, []byte("old"), 0755); err != nil {
				t.Fatal(err)
			}
			current, version := "v1.9.0", "v1.10.0"
			name := "vps-" + runtime.GOOS + "-" + runtime.GOARCH
			if runtime.GOOS == "windows" {
				name += ".exe"
			}
			binary := "#!/bin/sh\necho '" + versionLine(version) + "'\n"
			switch tc.scenario {
			case "older":
				version = "v1.8.0"
			case "same":
				version = current
			case "invalid-version":
				version = "v10.1.1-rc.1"
			case "wrong-arch":
				name = "vps-other"
			case "wrong-binary":
				binary = "#!/bin/sh\necho wrong\n"
			case "locked":
				if err := os.Mkdir(filepath.Join(dir, ".vps.update"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			payload := []byte(fmt.Sprintf(`{"version":"%s","sha256":{"%s":"%x"}}`, version, name, sha256.Sum256([]byte(binary))))
			signature := ed25519.Sign(signer, payload)
			if tc.scenario == "bad-signature" {
				signature[0] ^= 1
			}
			if tc.scenario == "bad-hash" {
				binary += "extra"
			}
			var downloads atomic.Int32
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" {
					t.Error("credential in download request")
				}
				switch r.URL.Path {
				case "/vps-release.json":
					if tc.scenario == "concurrent-install" {
						if err := os.Rename(path, path+".moved"); err != nil {
							t.Error(err)
						}
						if err := os.WriteFile(path, []byte("updated"), 0755); err != nil {
							t.Error(err)
						}
					}
					_ = json.NewEncoder(w).Encode(map[string][]byte{"payload": payload, "signature": signature})
				case "/" + name:
					downloads.Add(1)
					if tc.scenario == "download-failed" {
						http.Error(w, "down", 503)
						return
					}
					fmt.Fprint(w, binary)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer ts.Close()
			err := updateCLI(ts.Client(), ts.URL+"/", key, current, path, tc.check)
			if (err != nil) != tc.fail {
				t.Fatalf("error: %v", err)
			}
			if (downloads.Load() != 0) != tc.download {
				t.Fatalf("downloads %d", downloads.Load())
			}
			installed, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			old, backupErr := os.ReadFile(path + ".old")
			if tc.scenario == "install" {
				if string(installed) != binary || backupErr != nil || string(old) != "old" {
					t.Fatal("install or backup failed")
				}
			} else if tc.scenario == "concurrent-install" {
				if string(installed) != "updated" || !os.IsNotExist(backupErr) {
					t.Fatal("overwrote concurrent install")
				}
			} else if string(installed) != "old" || !os.IsNotExist(backupErr) {
				t.Fatal("unexpected file change")
			}
			if tc.scenario != "locked" {
				if _, err := os.Stat(filepath.Join(dir, ".vps.update")); !os.IsNotExist(err) {
					t.Fatal("left staged files")
				}
			}
		})
	}
}

func TestReplaceRunningCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vps.exe")
	backup, staged := path+".old", path+".new"
	if err := os.WriteFile(path, []byte("v1"), 0755); err != nil {
		t.Fatal(err)
	}
	// A missing staged file forces the second rename to fail.
	if err := replaceRunningCLI(path, staged, backup); err == nil {
		t.Fatal("missing file accepted")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "v1" {
		t.Fatal("old executable was not restored")
	}
	if err := os.WriteFile(staged, []byte("v2"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := replaceRunningCLI(path, staged, backup); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{path: "v2", backup: "v1"} {
		if got, err := os.ReadFile(file); err != nil || string(got) != want {
			t.Errorf("%s: got %s, err %v", file, got, err)
		}
	}
}

func TestReleaseLimits(t *testing.T) {
	for _, s := range []string{"", "v1", "v1.2", "v2.0.0+foo", "latest", "v2.1.3-beta"} {
		if stableVersion(s) {
			t.Errorf("unexpected stable version %q", s)
		}
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "oversized") }))
	defer ts.Close()
	if err := fetchRelease(ts.Client(), ts.URL, &strings.Builder{}, 4); err == nil {
		t.Fatal("oversize response accepted")
	}
}
