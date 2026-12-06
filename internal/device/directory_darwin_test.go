//go:build darwin

package device

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestApplicationSupportDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	directory, err := defaultDirectory()
	if err != nil || directory != filepath.Join(home, "Library", "Application Support") {
		t.Fatal("application support directory not selected")
	}
}

func TestDeviceFileRejectsAdditionalACL(t *testing.T) {
	dir := t.TempDir()
	scope := Scope{App: "notes", Project: "fixture", Origin: "https://example.test"}
	store, err := Open(t.Context(), scope, dir)
	if err != nil {
		t.Fatal(err)
	}
	path := store.(*fileStore).location.path
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/bin/chmod", "+a", "everyone allow read", path).CombinedOutput(); err != nil {
		t.Fatalf("set test ACL: %v: %s", err, out)
	}
	reopened, err := Open(t.Context(), scope, dir)
	if err == nil {
		reopened.Close()
		t.Fatal("device accepted an ACL that grants another user read access")
	}
}
