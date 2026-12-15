package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestApplyRelease(t *testing.T) {
	const asset = "kuwl-test"
	const manifest = "SHA256SUMS"
	const newContents = "updated executable"
	checksum := fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(newContents)), asset)
	path := filepath.Join(t.TempDir(), "kuwl")
	if err := os.WriteFile(path, []byte("previous executable"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, download, want   string
		wantChanged, wantError bool
	}{
		{"corrupt", "corrupted download", "previous executable", false, true},
		{"verified", newContents, newContents, true, false},
		{"already current", "download should be skipped", newContents, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.URL.Path {
				case "/" + manifest:
					fmt.Fprint(w, checksum)
				case "/" + asset:
					fmt.Fprint(w, tc.download)
				default:
					http.NotFound(w, req)
				}
			}))
			defer server.Close()
			changed, err := applyRelease(server.Client(), server.URL+"/", asset, manifest, path)
			if changed != tc.wantChanged || (err != nil) != tc.wantError {
				t.Fatalf("changed = %v, error = %v", changed, err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != tc.want {
				t.Fatalf("installed executable changed unexpectedly, error = %v", err)
			}
		})
	}
}
