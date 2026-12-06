//go:build linux

package chickinfry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type deviceTransportFunc func(*http.Request) (*http.Response, error)

func (f deviceTransportFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}
func deviceRequestError(t *testing.T, message string) (*http.Response, error) {
	t.Helper()
	t.Error(message)
	return nil, errors.New("device request rejected")
}
func deviceTestDirectory(t *testing.T, root string) string {
	t.Helper()
	directory := ""
	err := filepath.WalkDir(root, func(found string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			directory = filepath.Dir(found)
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil || directory == "" {
		t.Fatal("device fixture directory missing")
	}
	return directory
}

func TestRefreshCommitFailureKeepsCurrentExecutionAndBlocksRestart(t *testing.T) {
	directory := t.TempDir()
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: directory}})
	if err != nil {
		t.Fatal("construction failed")
	}
	initial := deviceTestCredentials()
	if _, err = transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); err != nil {
		t.Fatal("initial save failed")
	}
	next := deviceTestCredentials()
	next.UserID = initial.UserID
	next.SessionID = initial.SessionID
	protected := deviceTestDirectory(t, directory)
	defer os.Chmod(protected, 0700)
	var protectedCalls, refreshCalls atomic.Int32
	response := func(request *http.Request, status int, raw []byte) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw)), Request: request}
	}

	transport.client.Transport = deviceTransportFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/auth.refresh" {
			refreshCalls.Add(1)
			store, e := openDevice(t.Context(), transport.device.scope, directory)
			if e != nil {
				return deviceRequestError(t, "claim read failed")
			}
			state, e := store.Read(t.Context())
			_ = store.Close()
			if e != nil || !state.RefreshInFlight {
				return deviceRequestError(t, "refresh sent before durable claim")
			}
			if request.Header.Get("Authorization") != "" {
				return deviceRequestError(t, "refresh carried bearer")
			}
			if os.Chmod(protected, 0500) != nil {
				return deviceRequestError(t, "permission fixture failed")
			}
			raw, e := json.Marshal(refreshResponse(next))
			if e != nil {
				return deviceRequestError(t, "response fixture failed")
			}
			return response(request, 200, raw), nil
		}
		switch protectedCalls.Add(1) {
		case 1:
			if request.Header.Get("Authorization") != "Bearer "+initial.AccessToken {
				return deviceRequestError(t, "initial credentials not used")
			}
			raw, e := json.Marshal(map[string]string{"error": "invalid_token"})
			if e != nil {
				return deviceRequestError(t, "response fixture failed")
			}
			return response(request, 401, raw), nil
		case 2:
			if request.Header.Get("Authorization") != "Bearer "+next.AccessToken {
				return deviceRequestError(t, "retry did not use verified refresh credentials")
			}
			return response(request, 200, []byte("{}")), nil
		default:
			return deviceRequestError(t, "restart sent stored credentials with an unresolved refresh")
		}
	})

	var output struct{}
	if err = transport.Invoke(t.Context(), "probe.status", nil, &output); err != nil {
		t.Fatal("verified refresh success was changed to storage failure")
	}
	if protectedCalls.Load() != 2 || refreshCalls.Load() != 1 {
		t.Fatal("refresh or original request was replayed")
	}
	current, err := transport.device.read(t.Context())
	if err != nil || current != next {
		t.Fatal("verified refresh was not retained for current execution")
	}
	if os.Chmod(protected, 0700) != nil {
		t.Fatal("fixture restore failed")
	}
	store, err := openDevice(t.Context(), transport.device.scope, directory)
	if err != nil {
		t.Fatal("persisted claim open failed")
	}
	state, err := store.Read(t.Context())
	_ = store.Close()
	if err != nil || !state.RefreshInFlight || state.Session == nil || state.Session.AccessToken != initial.AccessToken {
		t.Fatal("failed commit replaced or cleared persisted refresh claim")
	}
	restarted, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: directory}})
	if err != nil {
		t.Fatal("restart construction failed")
	}
	restarted.client.Transport = transport.client.Transport
	if err = restarted.Invoke(t.Context(), "probe.status", nil, &output); !errors.Is(err, errDeviceSessionBusy) {
		t.Fatal("restart did not require reauthentication")
	}
	if protectedCalls.Load() != 2 || refreshCalls.Load() != 1 {
		t.Fatal("restart sent an old authentication request")
	}
}

func TestMemoryFallbackValidatesCredentials(t *testing.T) {
	directory := t.TempDir()
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: directory}})
	if err != nil {
		t.Fatal("construction failed")
	}
	if _, err = transport.device.read(t.Context()); err != nil {
		t.Fatal("preparation failed")
	}
	protected := deviceTestDirectory(t, directory)
	if os.Chmod(protected, 0500) != nil {
		t.Fatal("permission fixture failed")
	}
	defer os.Chmod(protected, 0700)
	invalid := deviceTestCredentials()
	invalid.UserID = "invalid"
	if _, err = transport.saveDeviceSession(t.Context(), invalid, authCommit{}, ""); err == nil {
		t.Fatal("invalid identity reached memory fallback")
	}
	if transport.device.memory != nil {
		t.Fatal("invalid credentials retained")
	}
}

func deviceTestResponse(request *http.Request, status int, value any) *http.Response {
	raw, _ := json.Marshal(value)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw)), Request: request}
}
func TestLateRejectionDoesNotReplayAsAnotherSession(t *testing.T) {
	for _, sameUser := range []bool{false, true} {
		t.Run(map[bool]string{false: "another-user", true: "another-session"}[sameUser], func(t *testing.T) {
			directory := t.TempDir()
			transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: directory}})
			if err != nil {
				t.Fatal("construction failed")
			}
			initial := deviceTestCredentials()
			if accepted, e := transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); e != nil || !accepted {
				t.Fatal("setup failed")
			}
			peer, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: directory}})
			if err != nil {
				t.Fatal("construction failed")
			}
			next := deviceTestCredentials()
			if sameUser {
				next.UserID = initial.UserID
			}
			var calls atomic.Int32
			transport.client.Transport = deviceTransportFunc(func(request *http.Request) (*http.Response, error) {
				if calls.Add(1) != 1 {
					return deviceRequestError(t, "old request was replayed in a different authentication context")
				}
				expected, err := peer.captureDeviceAuth(t.Context(), "")
				if err != nil {
					t.Fatal("checkpoint failed")
				}
				if accepted, e := peer.saveDeviceSession(t.Context(), next, expected, ""); e != nil || !accepted {
					return deviceRequestError(t, "competing sign-in failed")
				}
				return deviceTestResponse(request, 401, map[string]string{"error": "invalid_token"}), nil
			})
			var output struct{}
			if err = transport.Invoke(t.Context(), "probe.status", nil, &output); err == nil {
				t.Fatal("late rejection reused a new session")
			}
			if calls.Load() != 1 {
				t.Fatal("old request replayed")
			}
			current, err := peer.device.read(t.Context())
			if err != nil || current != next {
				t.Fatal("competing session was changed")
			}
		})
	}
}

type deviceCallerKey struct{}

func TestDeviceRefreshCancellationDoesNotCancelSharedFlight(t *testing.T) {
	directory := t.TempDir()
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: directory}})
	if err != nil {
		t.Fatal("construction failed")
	}
	initial := deviceTestCredentials()
	if accepted, e := transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); e != nil || !accepted {
		t.Fatal("setup failed")
	}
	next := deviceTestCredentials()
	next.UserID = initial.UserID
	next.SessionID = initial.SessionID
	secondReady, started, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	defer finish()
	firstCtx, cancelFirst := context.WithCancel(context.WithValue(t.Context(), deviceCallerKey{}, 1))
	defer cancelFirst()
	secondCtx, cancelSecond := context.WithCancel(context.WithValue(t.Context(), deviceCallerKey{}, 2))
	defer cancelSecond()
	var refreshCalls atomic.Int32
	transport.client.Transport = deviceTransportFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/auth.refresh" {
			if refreshCalls.Add(1) != 1 {
				return deviceRequestError(t, "refresh was sent twice")
			}
			close(started)
			select {
			case <-release:
				return deviceTestResponse(request, 200, refreshResponse(next)), nil
			case <-request.Context().Done():
				return nil, request.Context().Err()
			}
		}
		if request.Header.Get("Authorization") == "Bearer "+next.AccessToken {
			return deviceTestResponse(request, 200, struct{}{}), nil
		}
		if request.Context().Value(deviceCallerKey{}) == 2 {
			close(secondReady)
			select {
			case <-started:
			case <-request.Context().Done():
				return nil, request.Context().Err()
			}
		}
		return deviceTestResponse(request, 401, map[string]string{"error": "invalid_token"}), nil
	})
	firstDone, secondDone := make(chan error, 1), make(chan error, 1)
	go func() { var output struct{}; secondDone <- transport.Invoke(secondCtx, "probe.status", nil, &output) }()
	select {
	case <-secondReady:
	case <-time.After(time.Second):
		t.Fatal("second request did not reach barrier")
	}
	go func() { var output struct{}; firstDone <- transport.Invoke(firstCtx, "probe.status", nil, &output) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("refresh did not start")
	}
	cancelFirst()
	select {
	case err = <-firstDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled waiter did not return cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled waiter remained blocked")
	}
	finish()
	select {
	case err = <-secondDone:
		if err != nil {
			t.Fatal("waiter cancellation cancelled the shared refresh")
		}
	case <-time.After(time.Second):
		t.Fatal("remaining waiter did not finish")
	}
	if refreshCalls.Load() != 1 {
		t.Fatal("shared refresh was repeated")
	}
	current, err := transport.device.read(t.Context())
	if err != nil || current != next {
		t.Fatal("shared refresh was not saved")
	}
}

func TestExplicitRefreshUsesDurableClaim(t *testing.T) {
	directory := t.TempDir()
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: directory}})
	if err != nil {
		t.Fatal("construction failed")
	}
	initial := deviceTestCredentials()
	if accepted, e := transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); e != nil || !accepted {
		t.Fatal("setup failed")
	}
	next := deviceTestCredentials()
	next.UserID = initial.UserID
	next.SessionID = initial.SessionID
	var calls atomic.Int32
	transport.client.Transport = deviceTransportFunc(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		store, e := openDevice(t.Context(), transport.device.scope, directory)
		if e != nil {
			return deviceRequestError(t, "claim open failed")
		}
		state, e := store.Read(t.Context())
		_ = store.Close()
		if e != nil || !state.RefreshInFlight {
			return deviceRequestError(t, "explicit refresh sent without durable claim")
		}
		return deviceTestResponse(request, 200, refreshResponse(next)), nil
	})
	var output refreshResponse
	if err = transport.Invoke(t.Context(), "auth.refresh", map[string]string{"refresh_token": deviceTestCredentials().RefreshToken}, &output); err == nil || calls.Load() != 0 {
		t.Fatal("foreign refresh token reached device transport")
	}
	if err = transport.Invoke(t.Context(), "auth.refresh", map[string]string{"refresh_token": initial.RefreshToken}, &output); err != nil {
		t.Fatal("explicit refresh failed")
	}
	if SessionCredentials(output) != next || calls.Load() != 1 {
		t.Fatal("explicit refresh was not coordinated")
	}
}
