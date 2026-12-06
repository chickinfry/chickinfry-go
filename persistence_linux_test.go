//go:build linux

package chickinfry

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/chickinfry/chickinfry-go/internal/device"
)

func deviceTestCredentials() SessionCredentials {
	token := func() string {
		var b [32]byte
		_, _ = rand.Read(b[:])
		return base64.RawURLEncoding.EncodeToString(b[:])
	}
	id := func() string {
		var b [16]byte
		_, _ = rand.Read(b[:])
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	}
	return SessionCredentials{AccessToken: token(), RefreshToken: token(), UserID: id(), SessionID: id(), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), RefreshExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}
}
func TestDevicePersistenceAndExplicitOverrides(t *testing.T) {
	path := t.TempDir()
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: path}})
	if err != nil {
		t.Fatal("construction failed")
	}
	expected := deviceTestCredentials()
	if _, err = transport.saveDeviceSession(t.Context(), expected, authCommit{}, ""); err != nil {
		t.Fatal("save failed", storageCategory(err))
	}
	restarted, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: path}})
	if err != nil {
		t.Fatal("restart failed")
	}
	actual, err := restarted.device.read(t.Context())
	if err != nil || actual != expected {
		t.Fatal("credentials not restored")
	}
	otherOrigin, err := NewHTTPWithOptions("https://another.example.test", Options{Persist: Persist{Dir: path}})
	if err != nil {
		t.Fatal("other origin failed")
	}
	empty, err := otherOrigin.device.read(t.Context())
	if err != nil || empty != (SessionCredentials{}) {
		t.Fatal("explicit path crossed origins")
	}
	bearer, err := transport.WithBearer(expected.AccessToken)
	if err != nil || bearer.device != nil || bearer.session != nil {
		t.Fatal("bearer retained device")
	}
	memory := new(MemoryStore)
	if err = memory.Set(expected); err != nil {
		t.Fatal("memory setup failed")
	}
	if _, err = transport.WithSession(memory); err == nil {
		t.Fatal("explicit persist accepted custom store")
	}
	defaultTransport, err := NewHTTPWithOptions("https://example.test", Options{})
	if err != nil {
		t.Fatal("default failed")
	}
	custom, err := defaultTransport.WithSession(memory)
	if err != nil || custom.device != nil || custom.session != memory {
		t.Fatal("custom store did not replace lazy default")
	}
}
func TestLoginWriteFailureAndLogoutBlocking(t *testing.T) {
	path := t.TempDir()
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: path}})
	if err != nil {
		t.Fatal("construction failed")
	}
	if _, err = transport.device.read(t.Context()); err != nil {
		t.Fatal("initial preparation failed", storageCategory(err))
	}
	protectedDirectory := deviceTestDirectory(t, path)
	if err = os.Chmod(protectedDirectory, 0500); err != nil {
		t.Fatal("permission fixture failed")
	}
	defer os.Chmod(protectedDirectory, 0700)
	expected := deviceTestCredentials()
	if _, err = transport.saveDeviceSession(t.Context(), expected, authCommit{}, ""); err != nil {
		t.Fatal("server success was changed to storage failure")
	}
	actual, err := transport.device.read(t.Context())
	if err != nil || actual != expected {
		t.Fatal("execution-only credentials lost")
	}
	if _, _, _, err = transport.device.logout(t.Context()); err == nil {
		t.Fatal("failed logout reported success")
	}
	if _, err = transport.device.read(t.Context()); err == nil {
		t.Fatal("failed logout allowed restore")
	}
	if err = os.Chmod(protectedDirectory, 0700); err != nil {
		t.Fatal("restore device directory permissions", err)
	}
	if _, _, _, err = transport.device.logout(t.Context()); err != nil {
		t.Fatal("explicit logout retry after permissions recovery failed", err)
	}
	if restored, err := transport.device.read(t.Context()); err != nil || restored != (SessionCredentials{}) {
		t.Fatalf("logout retry did not clear the local session: %v", err)
	}
	fresh, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: t.TempDir()}})
	if err != nil {
		t.Fatal("construction failed")
	}
	fresh.device.blocked = &OperationError{Code: "device_storage_unavailable"}
	if _, err = fresh.saveDeviceSession(context.Background(), expected, authCommit{}, ""); err == nil {
		t.Fatal("configuration failure was hidden as memory")
	}
}
func TestDeviceOperationErrors(t *testing.T) {
	for _, code := range []string{"device_storage_unavailable", "device_storage_corrupt", "device_storage_full", "device_storage_version_unsupported"} {
		err := storageError(&device.Error{Code: code})
		typed, ok := errors.AsType[*OperationError](err)
		if !ok || typed.Code != code || typed.Status != 0 || typed.Error() != device.Message(code) {
			t.Fatal("storage category not preserved")
		}
	}
}

func storageCategory(err error) string {
	if failure, ok := errors.AsType[*OperationError](err); ok {
		return failure.Code
	}
	return "unknown"
}

func TestRelativeDirectoryIsPinnedAtConstruction(t *testing.T) {
	original := t.TempDir()
	t.Chdir(original)
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: "./.state"}})
	if err != nil {
		t.Fatal("relative directory rejected")
	}
	t.Chdir(t.TempDir())
	if _, err = transport.device.read(t.Context()); err != nil {
		t.Fatal("fixed directory was not usable")
	}
	if info, err := os.Stat(filepath.Join(original, ".state")); err != nil || !info.IsDir() {
		t.Fatal("directory did not use constructor working directory")
	}
	if _, err = os.Stat(".state"); !os.IsNotExist(err) {
		t.Fatal("directory moved with working directory")
	}
}
