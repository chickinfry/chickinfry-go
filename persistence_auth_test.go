//go:build darwin || linux || windows

package chickinfry

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chickinfry/chickinfry-go/internal/device"
)

func TestDeviceRejectedRefreshClearsSession(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
	}))
	defer server.Close()
	options := Options{Persist: Persist{Dir: filepath.Join(t.TempDir(), "device")}}
	transport, err := NewHTTPWithOptions(server.URL, options)
	if err != nil {
		t.Fatal(err)
	}
	session := SessionCredentials{
		AccessToken: strings.Repeat("a", 43), RefreshToken: strings.Repeat("b", 43),
		UserID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", SessionID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
		ExpiresAt:        time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano),
		RefreshExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
	}
	if saved, err := transport.saveDeviceSession(t.Context(), session, authCommit{}, ""); err != nil || !saved {
		t.Fatalf("save session: %v", err)
	}
	var output map[string]any
	err = transport.Invoke(t.Context(), "notes.list", struct{}{}, &output)
	if remote, ok := errors.AsType[*OperationError](err); !ok || remote.Status != http.StatusUnauthorized {
		t.Fatalf("expected the refresh rejection: %v", err)
	}
	restarted, err := NewHTTPWithOptions(server.URL, options)
	if err != nil {
		t.Fatal(err)
	}
	if restored, err := restarted.device.read(t.Context()); err != nil || restored != (SessionCredentials{}) {
		t.Fatalf("definitively rejected credentials still present: %v", err)
	}
}

func TestDeviceLogoutWithExpiredAccess(t *testing.T) {
	for _, name := range []string{"revoked", "refresh already claimed", "different session"} {
		t.Run(name, func(t *testing.T) {
			initial := SessionCredentials{
				AccessToken: strings.Repeat("a", 43), RefreshToken: strings.Repeat("b", 43),
				UserID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", SessionID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
				ExpiresAt:        time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano),
				RefreshExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
			}
			rotated := initial
			rotated.AccessToken = strings.Repeat("c", 43)
			rotated.RefreshToken = strings.Repeat("d", 43)
			rotated.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
			if name == "different session" {
				rotated.SessionID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
			}
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch calls.Add(1) {
				case 1:
					if r.URL.Path != "/auth.logout" || r.Header.Get("Authorization") != "Bearer "+initial.AccessToken {
						t.Error("first request did not sign out the original session")
					}
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
				case 2:
					var input map[string]string
					if r.URL.Path != "/auth.refresh" || r.Header.Get("Authorization") != "" ||
						json.NewDecoder(r.Body).Decode(&input) != nil || input["refresh_token"] != initial.RefreshToken {
						t.Error("refresh request did not use the original session's refresh credential")
					}
					_ = json.NewEncoder(w).Encode(refreshResponse(rotated))
				case 3:
					if r.URL.Path != "/auth.logout" || r.Header.Get("Authorization") != "Bearer "+rotated.AccessToken {
						t.Error("sign-out retry did not use the rotated access credential")
					}
					_, _ = w.Write([]byte(`{}`))
				default:
					t.Error("unexpected authentication request")
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer server.Close()

			options := Options{Persist: Persist{Dir: filepath.Join(t.TempDir(), "device")}}
			transport, err := NewHTTPWithOptions(server.URL, options)
			if err != nil {
				t.Fatal(err)
			}
			if saved, err := transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); err != nil || !saved {
				t.Fatalf("save session: %v", err)
			}
			if name == "refresh already claimed" {
				store, err := openDevice(t.Context(), transport.device.scope, transport.device.directory)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				state, err := store.Read(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if _, claimed, err := store.Apply(t.Context(), device.Transition{Kind: device.BeginRefresh, ExpectedGeneration: state.Generation}); err != nil || !claimed {
					t.Fatalf("claim refresh: %v", err)
				}
			}

			err = transport.Invoke(t.Context(), "auth.logout", struct{}{}, &struct{}{})
			switch name {
			case "revoked":
				if err != nil || calls.Load() != 3 {
					t.Errorf("sign-out requests = %d, want 3: %v", calls.Load(), err)
				}
			case "refresh already claimed":
				if !isInvalidToken(err) || calls.Load() != 1 {
					t.Errorf("sign-out requests = %d, want 1 with invalid_token: %v", calls.Load(), err)
				}
			case "different session":
				if failure, ok := errors.AsType[*ClientError](err); !ok || failure.Code != CodeInternal || calls.Load() != 2 {
					t.Errorf("sign-out requests = %d, want 2 with an invalid response: %v", calls.Load(), err)
				}
			}
			restarted, err := NewHTTPWithOptions(server.URL, options)
			if err != nil {
				t.Fatal(err)
			}
			if restored, err := restarted.device.read(t.Context()); err != nil || restored != (SessionCredentials{}) {
				t.Fatalf("signed-out credentials still present: %v", err)
			}
		})
	}
}

func TestDeviceLogoutDuringRefresh(t *testing.T) {
	for _, scenario := range []string{"shared device", "same client", "refresh rejected", "refresh outcome unknown", "logout canceled"} {
		t.Run(scenario, func(t *testing.T) {
			initial := SessionCredentials{
				AccessToken: strings.Repeat("a", 43), RefreshToken: strings.Repeat("b", 43),
				UserID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", SessionID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
				ExpiresAt:        time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano),
				RefreshExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
			}
			rotated := initial
			rotated.AccessToken = strings.Repeat("c", 43)
			rotated.RefreshToken = strings.Repeat("d", 43)
			rotated.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
			refreshStarted, logoutRejected, releaseRefresh := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var refreshCalls, businessCalls atomic.Int32
			var revoked atomic.Bool
			invalidToken := func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				bearer := r.Header.Get("Authorization")
				switch r.URL.Path {
				case "/notes.list":
					if businessCalls.Add(1) != 1 || bearer != "Bearer "+initial.AccessToken {
						t.Error("old business request was retried")
					}
					invalidToken(w)
				case "/auth.refresh":
					var input map[string]string
					if refreshCalls.Add(1) != 1 || bearer != "" ||
						json.NewDecoder(r.Body).Decode(&input) != nil || input["refresh_token"] != initial.RefreshToken {
						t.Error("original refresh credential was not sent exactly once")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					close(refreshStarted)
					<-releaseRefresh
					switch scenario {
					case "refresh rejected":
						invalidToken(w)
					case "refresh outcome unknown":
						_, _ = w.Write([]byte(`{`))
					default:
						_ = json.NewEncoder(w).Encode(refreshResponse(rotated))
					}
				case "/auth.logout":
					switch bearer {
					case "Bearer " + initial.AccessToken:
						invalidToken(w)
						close(logoutRejected)
					case "Bearer " + rotated.AccessToken:
						revoked.Store(true)
						_, _ = w.Write([]byte(`{}`))
					default:
						t.Error("unexpected logout credential")
						w.WriteHeader(http.StatusBadRequest)
					}
				default:
					t.Error("unexpected operation")
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			release := sync.OnceFunc(func() { close(releaseRefresh) })
			defer release()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			options := Options{Persist: Persist{Dir: filepath.Join(t.TempDir(), "device")}}
			newTransport := func() *HTTPTransport {
				transport, err := NewHTTPWithOptions(server.URL, options)
				if err != nil {
					t.Fatal(err)
				}
				return transport
			}
			refreshing := newTransport()
			signingOut := refreshing
			if scenario != "same client" {
				signingOut = newTransport()
			}
			logoutCtx, cancelLogout := context.WithCancel(ctx)
			defer cancelLogout()
			if scenario == "logout canceled" {
				base := signingOut.client.Transport
				signingOut.client.Transport = responseTransport(func(req *http.Request) (*http.Response, error) {
					response, err := base.RoundTrip(req)
					if err == nil && response.StatusCode == http.StatusUnauthorized {
						// Cancel after the logout response is read, while the rotation is still pending.
						response.Body = &cancelOnClose{ReadCloser: response.Body, cancel: cancelLogout}
					}
					return response, err
				})
			}
			if saved, err := refreshing.saveDeviceSession(ctx, initial, authCommit{}, ""); err != nil || !saved {
				t.Fatalf("save session: %v", err)
			}
			businessDone, logoutDone := make(chan error, 1), make(chan error, 1)
			go func() { businessDone <- refreshing.Invoke(ctx, "notes.list", struct{}{}, &struct{}{}) }()
			select {
			case <-refreshStarted:
			case <-ctx.Done():
				t.Fatal("refresh did not reach the server")
			}
			go func() { logoutDone <- signingOut.Invoke(logoutCtx, "auth.logout", struct{}{}, &struct{}{}) }()
			select {
			case <-logoutRejected:
			case <-ctx.Done():
				t.Fatal("logout did not reach the server while refresh was pending")
			}
			assertSignedOut := func() {
				t.Helper()
				if restored, err := newTransport().device.read(ctx); err != nil || restored != (SessionCredentials{}) {
					t.Fatalf("signed-out credentials still present: %v", err)
				}
			}
			assertSignedOut()
			if scenario != "logout canceled" {
				release()
			}
			select {
			case err := <-logoutDone:
				switch scenario {
				case "refresh rejected":
					if !isInvalidToken(err) || revoked.Load() {
						t.Errorf("logout did not preserve the refresh rejection: %v", err)
					}
				case "refresh outcome unknown":
					failure, ok := errors.AsType[*ClientError](err)
					if !ok || !failure.OutcomeUnknown || failure.Code != CodeInternal || revoked.Load() {
						t.Errorf("logout did not preserve the unknown refresh outcome: %v", err)
					}
				case "logout canceled":
					failure, ok := errors.AsType[*ClientError](err)
					if !errors.Is(err, context.Canceled) || !ok || failure.Code != CodeCanceled ||
						failure.Status != nil || !failure.OutcomeUnknown || revoked.Load() {
						t.Errorf("logout did not preserve cancellation with an unknown refresh outcome: %v", err)
					}
				default:
					if err != nil || !revoked.Load() {
						t.Errorf("logout did not revoke the rotated session: %v", err)
					}
				}
			case <-ctx.Done():
				t.Fatal("logout did not finish")
			}
			release()
			select {
			case err := <-businessDone:
				if err == nil {
					t.Error("old business request survived logout")
				}
			case <-ctx.Done():
				t.Fatal("old business request did not finish")
			}
			assertSignedOut()
		})
	}
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (body *cancelOnClose) Close() error {
	err := body.ReadCloser.Close()
	body.cancel()
	return err
}

func TestDeviceLogoutDuringCrossProcessRefreshHelper(t *testing.T) {
	origin := os.Getenv("CHIK_TEST_CROSS_REFRESH_ORIGIN")
	dir := os.Getenv("CHIK_TEST_CROSS_REFRESH_DIR")
	if origin == "" || dir == "" {
		return
	}
	transport, err := NewHTTPWithOptions(origin, Options{Persist: Persist{Dir: dir}})
	if err != nil {
		t.Fatalf("helper transport: %v", err)
	}
	err = transport.Invoke(t.Context(), "notes.list", struct{}{}, &struct{}{})
	if err == nil {
		t.Fatal("helper business request survived cross-process logout")
	}
}

func TestDeviceLogoutDuringCrossProcessRefresh(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"revoked", "refresh rejected", "refresh outcome unknown", "logout canceled", "refresher crashed"} {
		t.Run(scenario, func(t *testing.T) {
			initial := SessionCredentials{
				AccessToken: strings.Repeat("a", 43), RefreshToken: strings.Repeat("b", 43),
				UserID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", SessionID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
				ExpiresAt:        time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano),
				RefreshExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
			}
			rotated := initial
			rotated.AccessToken = strings.Repeat("c", 43)
			rotated.RefreshToken = strings.Repeat("d", 43)
			rotated.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
			refreshStarted, logoutRejected, releaseRefresh := make(chan struct{}), make(chan struct{}), make(chan struct{})
			revokedDone := make(chan struct{})
			var revokedOnce sync.Once
			var refreshCalls, businessCalls atomic.Int32
			var revoked atomic.Bool
			invalidToken := func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				bearer := r.Header.Get("Authorization")
				switch r.URL.Path {
				case "/notes.list":
					if businessCalls.Add(1) != 1 || bearer != "Bearer "+initial.AccessToken {
						t.Error("old business request was retried")
					}
					invalidToken(w)
				case "/auth.refresh":
					var input map[string]string
					if refreshCalls.Add(1) != 1 || bearer != "" ||
						json.NewDecoder(r.Body).Decode(&input) != nil || input["refresh_token"] != initial.RefreshToken {
						t.Error("original refresh credential was not sent exactly once")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					close(refreshStarted)
					select {
					case <-releaseRefresh:
					case <-r.Context().Done():
						return
					}
					switch scenario {
					case "refresh rejected":
						invalidToken(w)
					case "refresh outcome unknown":
						_, _ = w.Write([]byte(`{`))
					default:
						_ = json.NewEncoder(w).Encode(refreshResponse(rotated))
					}
				case "/auth.logout":
					switch bearer {
					case "Bearer " + initial.AccessToken:
						invalidToken(w)
						close(logoutRejected)
					case "Bearer " + rotated.AccessToken:
						revoked.Store(true)
						_, _ = w.Write([]byte(`{}`))
						revokedOnce.Do(func() { close(revokedDone) })
					default:
						t.Error("unexpected logout credential")
						w.WriteHeader(http.StatusBadRequest)
					}
				default:
					t.Error("unexpected operation")
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			release := sync.OnceFunc(func() { close(releaseRefresh) })
			defer release()

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			dir := filepath.Join(t.TempDir(), "device")
			options := Options{Persist: Persist{Dir: dir}}
			newTransport := func() *HTTPTransport {
				transport, err := NewHTTPWithOptions(server.URL, options)
				if err != nil {
					t.Fatal(err)
				}
				return transport
			}
			seeder := newTransport()
			if saved, err := seeder.saveDeviceSession(ctx, initial, authCommit{}, ""); err != nil || !saved {
				t.Fatalf("save session: %v", err)
			}

			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestDeviceLogoutDuringCrossProcessRefreshHelper$", "-test.count=1")
			cmd.Env = append(os.Environ(),
				"CHIK_TEST_CROSS_REFRESH_ORIGIN="+server.URL,
				"CHIK_TEST_CROSS_REFRESH_DIR="+dir,
			)
			if err := cmd.Start(); err != nil {
				t.Fatalf("start helper process: %v", err)
			}
			childExited := make(chan struct{})
			var childErr error
			go func() {
				childErr = cmd.Wait()
				close(childExited)
			}()
			defer func() {
				release()
				select {
				case <-childExited:
				case <-time.After(3 * time.Second):
					_ = cmd.Process.Kill()
					<-childExited
				}
			}()

			select {
			case <-refreshStarted:
			case <-childExited:
				t.Fatalf("helper exited before reaching refresh: %v", childErr)
			case <-ctx.Done():
				t.Fatal("cross-process refresh did not reach the server")
			}

			signingOut := newTransport()
			logoutCtx, cancelLogout := context.WithCancel(ctx)
			defer cancelLogout()
			if scenario == "logout canceled" {
				base := signingOut.client.Transport
				signingOut.client.Transport = responseTransport(func(req *http.Request) (*http.Response, error) {
					response, err := base.RoundTrip(req)
					if err == nil && response.StatusCode == http.StatusUnauthorized {
						response.Body = &cancelOnClose{ReadCloser: response.Body, cancel: cancelLogout}
					}
					return response, err
				})
			}

			logoutDone := make(chan error, 1)
			go func() { logoutDone <- signingOut.Invoke(logoutCtx, "auth.logout", struct{}{}, &struct{}{}) }()
			select {
			case <-logoutRejected:
			case <-ctx.Done():
				t.Fatal("logout did not reach the server while cross-process refresh was pending")
			}

			assertSignedOut := func() {
				t.Helper()
				if restored, err := newTransport().device.read(ctx); err != nil || restored != (SessionCredentials{}) {
					t.Fatalf("signed-out credentials still present: %v", err)
				}
			}
			assertSignedOut()

			switch scenario {
			case "refresher crashed":
				if err := cmd.Process.Kill(); err != nil {
					t.Fatalf("kill helper process: %v", err)
				}
			case "logout canceled":
			default:
				release()
			}

			select {
			case err := <-logoutDone:
				switch scenario {
				case "refresh rejected":
					if !isInvalidToken(err) || revoked.Load() {
						t.Errorf("logout did not preserve cross-process refresh rejection: %v", err)
					}
				case "refresh outcome unknown":
					failure, ok := errors.AsType[*ClientError](err)
					if !ok || !failure.OutcomeUnknown || failure.Code != CodeInternal || revoked.Load() {
						t.Errorf("logout did not preserve cross-process unknown refresh outcome: %v", err)
					}
				case "logout canceled":
					failure, ok := errors.AsType[*ClientError](err)
					if !errors.Is(err, context.Canceled) || !ok || failure.Code != CodeCanceled ||
						failure.Status != nil || !failure.OutcomeUnknown || revoked.Load() {
						t.Errorf("logout did not preserve cancellation with unknown outcome: %v", err)
					}
				case "refresher crashed":
					if !isInvalidToken(err) || revoked.Load() {
						t.Errorf("logout did not recover from crashed refresher: %v", err)
					}
				default:
					if err != nil || !revoked.Load() {
						t.Errorf("cross-process logout did not revoke the rotated session: %v", err)
					}
				}
			case <-ctx.Done():
				t.Fatal("cross-process logout did not finish")
			}

			release()
			if scenario == "logout canceled" {
				select {
				case <-revokedDone:
				case <-ctx.Done():
					t.Fatal("refresher did not revoke rotated session after caller canceled logout wait")
				}
			}
			if scenario != "refresher crashed" {
				select {
				case <-childExited:
					if childErr != nil {
						t.Errorf("helper process failed: %v", childErr)
					}
				case <-ctx.Done():
					t.Fatal("helper process did not exit")
				}
			}
			assertSignedOut()
		})
	}
}
