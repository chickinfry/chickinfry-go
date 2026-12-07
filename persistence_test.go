package chickinfry

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chickinfry/chickinfry-go/internal/device"
)

func TestHTTPPersistenceOptions(t *testing.T) {
	for _, options := range []Options{{Timeout: -time.Second}, {Persist: Persist{Disabled: true, Dir: "unused"}}} {
		if _, err := NewHTTPWithOptions("https://example.test", options); err == nil {
			t.Fatal("invalid options accepted")
		}
	}
	transport, err := NewHTTPWithOptions("https://example.test", Options{})
	if err != nil {
		t.Fatal("default options rejected")
	}
	if transport.client.Timeout != 30*time.Second || transport.device == nil {
		t.Fatal("zero options did not select default device and timeout")
	}
	off, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Disabled: true}})
	if err != nil {
		t.Fatal("disabled persistence rejected")
	}
	if off.device != nil {
		t.Fatal("disabled persistence opened device")
	}
}

func TestWhitespaceDirectoryIsUnavailable(t *testing.T) {
	if _, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: " \t"}}); err == nil {
		t.Fatal("blank directory accepted")
	} else if failure, ok := errors.AsType[*OperationError](err); !ok || failure.Code != "device_storage_unavailable" || failure.Status != 0 {
		t.Fatal("blank directory category lost")
	}
}

func TestOnlineSignupPreservesSessionAfterStorageRecovers(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("requires the POSIX device fixture")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const attempt = "00000000-0000-4000-8000-000000000003"
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := os.Chmod(dir, 0); err != nil {
			t.Error(err)
		}
		writeRefreshResponse(t, w, http.StatusOK, map[string]any{"accepted": true, "attempt": attempt})
	}))
	defer peer.Close()
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	transport, err := NewHTTPWithOptions(peer.URL, Options{Persist: Persist{Dir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	credentials := SessionCredentials{
		AccessToken: strings.Repeat("a", 43), RefreshToken: strings.Repeat("b", 43),
		UserID: "00000000-0000-4000-8000-000000000001", SessionID: "00000000-0000-4000-8000-000000000002",
		ExpiresAt: "2099-01-02T00:00:00Z", RefreshExpiresAt: "2099-02-01T00:00:00Z",
	}
	if ok, err := transport.saveDeviceSession(ctx, credentials, authCommit{}, ""); !ok || err != nil {
		t.Fatalf("cannot install session: %v", err)
	}
	var output struct {
		Attempt string `json:"attempt"`
	}
	if err := transport.InvokePublic(ctx, "auth.signup", map[string]string{"email": "pending@example.test"}, &output); err != nil || output.Attempt != attempt {
		t.Errorf("online signup did not return its accepted attempt: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := transport.device.read(ctx); err != nil || got != credentials {
		t.Fatalf("prior session did not recover: %v", err)
	}
}

func TestSignupStoreKeepsSessionAtCapacityAndClearsOnAccountSwitch(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("requires the POSIX device fixture")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	open := func() *HTTPTransport {
		client, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: dir}})
		if err != nil {
			t.Fatal(err)
		}
		client, err = client.WithDeviceScope("test-app", "test-project", "test")
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	ctx, transport := t.Context(), open()
	login := func(user string) {
		expected, err := transport.captureDeviceAuth(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		credentials := SessionCredentials{
			AccessToken: strings.Repeat("a", 43), RefreshToken: strings.Repeat("b", 43),
			UserID: user, SessionID: user, ExpiresAt: "2099-01-02T00:00:00Z",
			RefreshExpiresAt: "2099-02-01T00:00:00Z",
		}
		if ok, err := transport.saveDeviceSession(ctx, credentials, expected, "signed-in@example.test"); err != nil || !ok {
			t.Fatalf("cannot install session: %v", err)
		}
	}
	first := "00000000-0000-4000-8000-000000000001"
	login(first)
	for _, id := range []int{2, 3, 2, 4, 5} {
		expected, err := transport.captureDeviceAuth(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		attempt := device.Attempt{
			ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", id), Screen: "default",
			Email: "pending@example.test", StartedAt: time.Now().UnixMilli(),
		}
		if err := transport.saveSignupAttempt(ctx, expected, attempt); err != nil {
			t.Fatalf("cannot retain attempt %d: %v", id, err)
		}
	}
	if view, err := transport.device.readView(ctx); err != nil || view.credentials.UserID != first {
		t.Fatalf("attempt capacity affected the signed-in session: %v", err)
	}
	login("00000000-0000-4000-8000-000000000006")
	for _, client := range []*HTTPTransport{transport, open()} {
		if attempt, err := client.RecoverSignupAttempt(ctx); err != nil || attempt != "" {
			t.Fatalf("account switch exposed a previous attempt: %v", err)
		}
	}
}

func TestLateSignupCannotCrossVolatileAccountSwitch(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("requires the POSIX device fixture")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	transport, err = transport.WithDeviceScope("test-app", "test-project", "test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	first := SessionCredentials{
		AccessToken: strings.Repeat("a", 43), RefreshToken: strings.Repeat("b", 43),
		UserID: "00000000-0000-4000-8000-000000000001", SessionID: "00000000-0000-4000-8000-000000000002",
		ExpiresAt: "2099-01-02T00:00:00Z", RefreshExpiresAt: "2099-02-01T00:00:00Z",
	}
	if saved, err := transport.saveDeviceSession(ctx, first, authCommit{}, ""); !saved || err != nil {
		t.Fatalf("cannot install initial session: %v", err)
	}
	expected, err := transport.captureDeviceAuth(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	second := first
	second.UserID = "00000000-0000-4000-8000-000000000003"
	second.SessionID = "00000000-0000-4000-8000-000000000004"
	transport.device.retainSession(second, expected.AuthGeneration)
	attempt := device.Attempt{
		ID: "00000000-0000-4000-8000-000000000005", Screen: "default",
		Email: "pending@example.test", StartedAt: time.Now().UnixMilli(),
	}
	err = transport.saveSignupAttempt(ctx, expected, attempt)
	if failure, ok := errors.AsType[*ClientError](err); !ok || failure.Code != CodeUnauthenticated {
		t.Fatalf("prior account's signup was not rejected: %v", err)
	}
	if recovered, err := transport.RecoverSignupAttempt(ctx); err != nil || recovered != "" {
		t.Fatalf("prior account's signup was recoverable: %q, %v", recovered, err)
	}
	current, err := transport.device.read(ctx)
	if err != nil || current != second {
		t.Fatalf("current memory session was lost: %v", err)
	}
	store, err := transport.device.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	state, err := store.Read(ctx)
	if err != nil || len(state.AuthInFlight) != 0 {
		t.Fatalf("stale signup left its authentication marker: %v", err)
	}
	expected, err = transport.captureDeviceAuth(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	saveErr := transport.saveSignupAttempt(ctx, expected, attempt)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if saveErr == nil {
		t.Fatal("unavailable storage accepted the signup write")
	}
	view, err := transport.device.read(ctx)
	if err != nil || view != second {
		t.Fatalf("store recovery did not unblock the current session: %v", err)
	}
}
