//go:build linux

package chickinfry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chickinfry/chickinfry-go/internal/device"
)

type competingDevice struct {
	device.Store
	attempt   device.Attempt
	remaining int
	commits   int
}

func (s *competingDevice) Apply(ctx context.Context, change device.Transition) (device.Snapshot, bool, error) {
	if change.Kind == device.SetSession || change.Kind == device.CompleteRefresh {
		s.commits++
		if s.remaining > 0 {
			s.remaining--
			current, err := s.Store.Read(ctx)
			if err != nil {
				return device.Snapshot{}, false, err
			}
			if _, ok, err := s.Store.Apply(ctx, device.Transition{Kind: device.SaveAttempt, ExpectedGeneration: current.Generation, Attempt: s.attempt}); err != nil || !ok {
				return device.Snapshot{}, false, err
			}
		}
	}
	return s.Store.Apply(ctx, change)
}
func deviceVerificationFixture(t *testing.T) (*HTTPTransport, device.Store, device.Attempt, device.Attempt, authCommit, *atomic.Int32) {
	t.Helper()
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: t.TempDir()}})
	if err != nil {
		t.Fatal("construction failed")
	}
	store, err := openDevice(t.Context(), transport.device.scope, transport.device.directory)
	if err != nil {
		t.Fatal("store open failed")
	}
	t.Cleanup(func() { _ = store.Close() })
	first := device.Attempt{ID: deviceTestCredentials().SessionID, Screen: "first", Email: "first@example.test", StartedAt: time.Now().UnixMilli(), Sequence: 1}
	second := device.Attempt{ID: deviceTestCredentials().SessionID, Screen: "second", Email: "second@example.test", StartedAt: first.StartedAt, Sequence: 1}
	if _, ok, err := store.Apply(t.Context(), device.Transition{Kind: device.SaveAttempt, Attempt: first}); err != nil || !ok {
		t.Fatal("attempt fixture failed")
	}
	expected, err := transport.captureDeviceAuth(t.Context(), first.ID)
	if err != nil {
		t.Fatal("checkpoint failed")
	}
	calls := new(atomic.Int32)
	transport.client.Transport = deviceTransportFunc(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		return deviceRequestError(t, "local commit sent a new authentication request")
	})
	return transport, store, first, second, expected, calls
}
func TestVerificationCommitRebasesWithoutLosingAnotherAttempt(t *testing.T) {
	transport, store, first, second, expected, calls := deviceVerificationFixture(t)
	state, err := store.Read(t.Context())
	if err != nil {
		t.Fatal("fixture read failed")
	}
	if _, ok, err := store.Apply(t.Context(), device.Transition{Kind: device.SaveAttempt, ExpectedGeneration: state.Generation, Attempt: second}); err != nil || !ok {
		t.Fatal("competing signup failed")
	}
	state, err = store.Read(t.Context())
	if err != nil {
		t.Fatal("fixture read failed")
	}
	sibling := first
	sibling.ID = deviceTestCredentials().SessionID
	sibling.Screen = "sibling"
	if _, ok, err := store.Apply(t.Context(), device.Transition{Kind: device.SaveAttempt, ExpectedGeneration: state.Generation, Attempt: sibling}); err != nil || !ok {
		t.Fatal("same-email fixture failed")
	}
	raced := &competingDevice{Store: store, attempt: second, remaining: 1}
	credentials := deviceTestCredentials()
	session, err := credentialsForDevice(credentials)
	if err != nil {
		t.Fatal("credential fixture failed")
	}
	transport.device.mu.Lock()
	accepted, err := transport.device.installDeviceSession(t.Context(), raced, session, credentials, expected, first.Email)
	transport.device.mu.Unlock()
	if err != nil || !accepted || raced.commits != 2 {
		t.Fatal("local CAS was not retried")
	}
	state, err = store.Read(t.Context())
	if err != nil || state.Session == nil || state.Session.UserID != credentials.UserID || len(state.Attempts) != 1 || state.Attempts[0].ID != second.ID {
		t.Fatal("verification lost another signup attempt")
	}
	if calls.Load() != 0 {
		t.Fatal("verification RPC repeated")
	}
}
func TestLateVerificationCannotReplaceChangedAuthentication(t *testing.T) {
	for _, kind := range []string{"logout", "session", "missing-attempt"} {
		t.Run(kind, func(t *testing.T) {
			transport, store, first, _, expected, calls := deviceVerificationFixture(t)
			state, err := store.Read(t.Context())
			if err != nil {
				t.Fatal("fixture read failed")
			}
			change := device.Transition{ExpectedGeneration: state.Generation}
			switch kind {
			case "logout":
				change.Kind = device.Logout
			case "session":
				change.Kind = device.SetSession
				change.Session, err = credentialsForDevice(deviceTestCredentials())
				if err != nil {
					t.Fatal("fixture failed")
				}
			case "missing-attempt":
				change.Kind = device.SaveAttempt
				first.Confirmed = true
				change.Attempt = first
			}
			before, ok, err := store.Apply(t.Context(), change)
			if err != nil || !ok {
				t.Fatal("competing transition failed")
			}
			accepted, err := transport.saveDeviceSession(t.Context(), deviceTestCredentials(), expected, first.Email)
			if err != nil || accepted || transport.device.memory != nil {
				t.Fatal("late verification became a session")
			}
			after, err := store.Read(t.Context())
			expectedGeneration := before.Generation
			if kind == "session" {
				expectedGeneration++
			}
			if err != nil || after.Generation != expectedGeneration || after.AuthGeneration != before.AuthGeneration {
				t.Fatal("late result changed current authentication")
			}
			if (after.Session == nil) != (before.Session == nil) || after.Session != nil && *after.Session != *before.Session {
				t.Fatal("late result replaced current session")
			}
			if calls.Load() != 0 {
				t.Fatal("late result repeated verification RPC")
			}
		})
	}
}
func TestLocalCommitContentionIsBoundedAndKeepsExecutionSession(t *testing.T) {
	transport, store, first, second, expected, calls := deviceVerificationFixture(t)
	raced := &competingDevice{Store: store, attempt: second, remaining: 20}
	credentials := deviceTestCredentials()
	session, err := credentialsForDevice(credentials)
	if err != nil {
		t.Fatal("fixture failed")
	}
	transport.device.mu.Lock()
	accepted, err := transport.device.installDeviceSession(t.Context(), raced, session, credentials, expected, first.Email)
	transport.device.mu.Unlock()
	if err != nil || !accepted || raced.commits != 3 {
		t.Fatal("local CAS contention was not bounded to three attempts")
	}
	current, err := transport.device.read(t.Context())
	if err != nil || current != credentials {
		t.Fatal("contention lost the current execution session")
	}
	state, err := store.Read(t.Context())
	if err != nil || state.Session != nil || len(state.Attempts) != 2 {
		t.Fatal("contention changed committed signup state")
	}
	if calls.Load() != 0 {
		t.Fatal("contention repeated the verification RPC")
	}
	if _, ok, err := store.Apply(t.Context(), device.Transition{Kind: device.Logout, ExpectedGeneration: state.Generation}); err != nil || !ok {
		t.Fatal("peer logout failed")
	}
	if current, err := transport.device.read(t.Context()); err != nil || current != (SessionCredentials{}) || transport.device.memory != nil {
		t.Fatal("execution-only credentials survived peer logout")
	}

}

func TestMemoryAuthenticationRejectsAnOlderResponse(t *testing.T) {
	transport, _, _, _, expected, _ := deviceVerificationFixture(t)
	directory := deviceTestDirectory(t, transport.device.directory)
	if err := os.Chmod(directory, 0500); err != nil {
		t.Fatal("permission fixture failed")
	}
	defer os.Chmod(directory, 0700)
	first := deviceTestCredentials()
	if accepted, err := transport.saveDeviceSession(t.Context(), first, expected, ""); err != nil || !accepted {
		t.Fatal("execution-only sign-in failed")
	}
	latest, err := transport.captureDeviceAuth(t.Context(), "")
	if err != nil {
		t.Fatal("memory checkpoint failed")
	}
	second := deviceTestCredentials()
	second.SessionID = first.SessionID
	if accepted, err := transport.saveDeviceSession(t.Context(), second, latest, ""); err != nil || !accepted {
		t.Fatal("execution-only account switch failed")
	}
	if accepted, err := transport.saveDeviceSession(t.Context(), first, latest, ""); err != nil || accepted {
		t.Fatal("older response replaced execution-only account")
	}
	current, err := transport.device.read(t.Context())
	if err != nil || current != second {
		t.Fatal("current execution account was changed")
	}
}

func TestLateSuccessfulVerificationRemovesConsumedEmailAttempts(t *testing.T) {
	transport, store, first, second, firstExpected, calls := deviceVerificationFixture(t)
	state, err := store.Read(t.Context())
	if err != nil {
		t.Fatal("fixture failed")
	}
	if _, ok, err := store.Apply(t.Context(), device.Transition{Kind: device.SaveAttempt, ExpectedGeneration: state.Generation, Attempt: second}); err != nil || !ok {
		t.Fatal("fixture failed")
	}
	secondExpected, err := transport.captureDeviceAuth(t.Context(), second.ID)
	if err != nil {
		t.Fatal("checkpoint failed")
	}
	initial := deviceTestCredentials()
	if accepted, err := transport.saveDeviceSession(t.Context(), initial, firstExpected, first.Email); err != nil || !accepted {
		t.Fatal("first verification failed")
	}
	state, err = store.Read(t.Context())
	if err != nil {
		t.Fatal("fixture failed")
	}
	authGeneration := state.AuthGeneration
	sibling := second
	sibling.ID = deviceTestCredentials().SessionID
	sibling.Screen = "second-sibling"
	if _, ok, err := store.Apply(t.Context(), device.Transition{Kind: device.SaveAttempt, ExpectedGeneration: state.Generation, Attempt: sibling}); err != nil || !ok {
		t.Fatal("fixture failed")
	}
	if accepted, err := transport.saveDeviceSession(t.Context(), deviceTestCredentials(), secondExpected, second.Email); err != nil || accepted {
		t.Fatal("late verification became an installed session")
	}
	state, err = store.Read(t.Context())
	if err != nil || state.Session == nil || state.Session.UserID != initial.UserID || state.AuthGeneration != authGeneration || len(state.Attempts) != 0 || transport.device.memory != nil {
		t.Fatal("late success changed the active session or retained consumed attempts")
	}
	if calls.Load() != 0 {
		t.Fatal("late verification retried the server request")
	}
}

func TestLateCleanupIOFailureDoesNotInstallOrFailServerSuccess(t *testing.T) {
	transport, store, first, second, expected, calls := deviceVerificationFixture(t)
	state, err := store.Read(t.Context())
	if err != nil {
		t.Fatal("fixture failed")
	}
	if _, ok, err := store.Apply(t.Context(), device.Transition{Kind: device.SaveAttempt, ExpectedGeneration: state.Generation, Attempt: second}); err != nil || !ok {
		t.Fatal("fixture failed")
	}
	secondExpected, err := transport.captureDeviceAuth(t.Context(), second.ID)
	if err != nil {
		t.Fatal("checkpoint failed")
	}
	active := deviceTestCredentials()
	if accepted, err := transport.saveDeviceSession(t.Context(), active, expected, first.Email); err != nil || !accepted {
		t.Fatal("first verification failed")
	}
	protected := deviceTestDirectory(t, transport.device.directory)
	if os.Chmod(protected, 0500) != nil {
		t.Fatal("permission fixture failed")
	}
	defer os.Chmod(protected, 0700)
	if accepted, err := transport.saveDeviceSession(t.Context(), deviceTestCredentials(), secondExpected, second.Email); err != nil || accepted || transport.device.memory != nil {
		t.Fatal("late cleanup failure changed the server success or installed a session")
	}
	if os.Chmod(protected, 0700) != nil {
		t.Fatal("fixture restore failed")
	}
	current, err := transport.device.read(t.Context())
	if err != nil || current != active {
		t.Fatal("cleanup failure replaced active authentication")
	}
	if calls.Load() != 0 {
		t.Fatal("cleanup failure repeated verification RPC")
	}
}

func TestEmailVerificationDoesNotRequireStoredAttempt(t *testing.T) {
	for _, withAttempts := range []bool{false, true} {
		t.Run(map[bool]string{false: "no-attempt", true: "same-email-cleanup"}[withAttempts], func(t *testing.T) {
			transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: t.TempDir()}})
			if err != nil {
				t.Fatal("construction failed")
			}
			email := "verified@example.test"
			store, err := openDevice(t.Context(), transport.device.scope, transport.device.directory)
			if err != nil {
				t.Fatal("store failed")
			}
			defer store.Close()
			var otherID string
			if withAttempts {
				var generation int64
				for i := range 3 {
					attempt := device.Attempt{ID: deviceTestCredentials().SessionID, Email: email, Screen: fmt.Sprint(i), Sequence: 1, StartedAt: time.Now().UnixMilli()}
					if i == 2 {
						attempt.Email = "other@example.test"
						otherID = attempt.ID
					}
					state, ok, err := store.Apply(t.Context(), device.Transition{Kind: device.SaveAttempt, ExpectedGeneration: generation, Attempt: attempt})
					if err != nil || !ok {
						t.Fatal("attempt fixture failed")
					}
					generation = state.Generation
				}
			}
			expected, err := transport.captureDeviceAuth(t.Context(), "")
			if err != nil {
				t.Fatal("checkpoint failed")
			}
			credentials := deviceTestCredentials()
			if accepted, err := transport.saveDeviceSession(t.Context(), credentials, expected, email); err != nil || !accepted {
				t.Fatal("email-only verification required a stored attempt")
			}
			state, err := store.Read(t.Context())
			if err != nil || state.Session == nil || state.Session.UserID != credentials.UserID || state.AuthGeneration != 1 {
				t.Fatal("email verification was not installed")
			}
			if withAttempts && (len(state.Attempts) != 1 || state.Attempts[0].ID != otherID) || !withAttempts && len(state.Attempts) != 0 {
				t.Fatal("email verification cleanup crossed email scope")
			}
		})
	}
}

func reviewTransport(t *testing.T) (*HTTPTransport, string) {
	t.Helper()
	directory := t.TempDir()
	transport, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: directory}})
	if err != nil {
		t.Fatal("setup failed")
	}
	return transport, directory
}

func TestRegressionAccountSwitchWriteFailureDoesNotRestorePreviousUser(t *testing.T) {
	transport, directory := reviewTransport(t)
	initial := deviceTestCredentials()
	if accepted, err := transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); err != nil || !accepted {
		t.Fatal("initial install failed")
	}
	expected, err := transport.captureDeviceAuth(t.Context(), "")
	if err != nil {
		t.Fatal("capture failed")
	}
	protected := deviceTestDirectory(t, directory)
	if os.Chmod(protected, 0500) != nil {
		t.Fatal("failure injection failed")
	}
	defer os.Chmod(protected, 0700)
	next := deviceTestCredentials()
	if accepted, err := transport.saveDeviceSession(t.Context(), next, expected, ""); err != nil || !accepted {
		t.Fatal("server success not retained")
	}
	current, err := transport.device.read(t.Context())
	if err != nil || current != next {
		t.Fatal("account switch did not retain current execution")
	}
	if os.Chmod(protected, 0700) != nil {
		t.Fatal("restore permissions failed")
	}
	restarted, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: directory}})
	if err != nil {
		t.Fatal("restart constructor failed")
	}
	restored, err := restarted.device.read(t.Context())
	if err == nil && restored == initial {
		t.Fatal("previous account restored after successful account switch")
	}
}

func TestRegressionRefreshSurvivesIndependentAttempt(t *testing.T) {
	transport, directory := reviewTransport(t)
	initial := deviceTestCredentials()
	if accepted, err := transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); err != nil || !accepted {
		t.Fatal("initial install failed")
	}
	next := deviceTestCredentials()
	next.UserID, next.SessionID = initial.UserID, initial.SessionID
	var refreshCalls atomic.Int32
	transport.client.Transport = deviceTransportFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/auth.refresh" {
			refreshCalls.Add(1)
			store, err := openDevice(t.Context(), transport.device.scope, directory)
			if err != nil {
				return deviceRequestError(t, "open failed")
			}
			defer store.Close()
			state, err := store.Read(t.Context())
			if err != nil {
				return deviceRequestError(t, "read failed")
			}
			attempt := device.Attempt{ID: deviceTestCredentials().SessionID, Screen: "review", Email: "review@example.test", StartedAt: time.Now().UnixMilli(), Sequence: 1}
			if _, accepted, err := store.Apply(t.Context(), device.Transition{Kind: device.SaveAttempt, ExpectedGeneration: state.Generation, Attempt: attempt}); err != nil || !accepted {
				return deviceRequestError(t, "attempt save failed")
			}
			return deviceTestResponse(request, 200, refreshResponse(next)), nil
		}
		if request.Header.Get("Authorization") == "Bearer "+next.AccessToken {
			return deviceTestResponse(request, 200, struct{}{}), nil
		}
		return deviceTestResponse(request, 401, map[string]string{"error": "invalid_token"}), nil
	})
	var output struct{}
	if err := transport.Invoke(t.Context(), "account.status", nil, &output); err != nil {
		t.Fatal("valid refresh result discarded by independent attempt write")
	}
	store, err := openDevice(t.Context(), transport.device.scope, directory)
	if err != nil {
		t.Fatal("readback open failed")
	}
	defer store.Close()
	state, err := store.Read(t.Context())
	if err != nil || state.Session == nil || credentialsFromDevice(state.Session) != next || len(state.Attempts) != 1 || state.RefreshInFlight || refreshCalls.Load() != 1 {
		t.Fatal("refresh discarded an independent attempt or resent authentication")
	}

}

func TestRegressionLogoutClearsUncertainRefresh(t *testing.T) {
	transport, directory := reviewTransport(t)
	initial := deviceTestCredentials()
	if accepted, err := transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); err != nil || !accepted {
		t.Fatal("initial install failed")
	}
	store, err := openDevice(t.Context(), transport.device.scope, directory)
	if err != nil {
		t.Fatal("open failed")
	}
	defer store.Close()
	state, err := store.Read(t.Context())
	if err != nil {
		t.Fatal("read failed")
	}
	if _, accepted, err := store.Apply(t.Context(), device.Transition{Kind: device.BeginRefresh, ExpectedGeneration: state.Generation}); err != nil || !accepted {
		t.Fatal("claim failed")
	}
	transport.client.Transport = deviceTransportFunc(func(request *http.Request) (*http.Response, error) {
		return deviceTestResponse(request, 200, struct{}{}), nil
	})
	var output struct{}
	if err := transport.Invoke(t.Context(), "auth.logout", nil, &output); err != nil {
		t.Fatal("logout rejected before clearing uncertain refresh")
	}
	state, err = store.Read(t.Context())
	if err != nil || state.Session != nil || state.RefreshInFlight {
		t.Fatal("logout did not clear uncertain refresh")
	}
}

type reviewCommittedErrorStore struct{ device.Store }

func (s reviewCommittedErrorStore) Apply(ctx context.Context, change device.Transition) (device.Snapshot, bool, error) {
	state, applied, err := s.Store.Apply(ctx, change)
	if err != nil || !applied {
		return state, applied, err
	}
	return device.Snapshot{}, false, &device.Error{Code: "device_storage_unavailable", WriteFailure: true, CommitUnknown: true}
}
func TestRegressionCompletedWriteErrorKeepsInstalledSession(t *testing.T) {
	transport, directory := reviewTransport(t)
	expected, err := transport.captureDeviceAuth(t.Context(), "")
	if err != nil {
		t.Fatal("capture failed")
	}
	store, err := openDevice(t.Context(), transport.device.scope, directory)
	if err != nil {
		t.Fatal("open failed")
	}
	defer store.Close()
	credentials := deviceTestCredentials()
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Add(123456 * time.Microsecond)
	credentials.ExpiresAt = expiry.Format("2006-01-02T15:04:05.000000Z")
	credentials.RefreshExpiresAt = expiry.Add(24 * time.Hour).Format("2006-01-02T15:04:05.000000Z")
	session, err := credentialsForDevice(credentials)
	if err != nil {
		t.Fatal("session conversion failed")
	}
	transport.device.mu.Lock()
	accepted, err := transport.device.installDeviceSession(t.Context(), reviewCommittedErrorStore{store}, session, credentials, expected, "")
	transport.device.mu.Unlock()
	if err != nil || !accepted {
		t.Fatal("server success not retained")
	}
	current, err := transport.device.read(t.Context())
	if err != nil || current != credentialsFromDevice(session) {
		t.Fatal("already committed session rejected after write error")
	}
}

func TestRegressionConfirmedCommitAllowsNextRefresh(t *testing.T) {
	transport, directory := reviewTransport(t)
	expected, err := transport.captureDeviceAuth(t.Context(), "")
	if err != nil {
		t.Fatal("setup failed")
	}
	store, err := openDevice(t.Context(), transport.device.scope, directory)
	if err != nil {
		t.Fatal("open failed")
	}
	defer store.Close()
	credentials := deviceTestCredentials()
	session, err := credentialsForDevice(credentials)
	if err != nil {
		t.Fatal("conversion failed")
	}
	transport.device.mu.Lock()
	accepted, err := transport.device.installDeviceSession(t.Context(), reviewCommittedErrorStore{store}, session, credentials, expected, "")
	transport.device.mu.Unlock()
	if err != nil || !accepted {
		t.Fatal("readback did not accept completed commit")
	}
	next := deviceTestCredentials()
	next.UserID, next.SessionID = credentials.UserID, credentials.SessionID
	var refreshCalls atomic.Int32
	transport.client.Transport = deviceTransportFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/auth.refresh" {
			refreshCalls.Add(1)
			return deviceTestResponse(request, 200, refreshResponse(next)), nil
		}
		if request.Header.Get("Authorization") == "Bearer "+next.AccessToken {
			return deviceTestResponse(request, 200, struct{}{}), nil
		}
		return deviceTestResponse(request, 401, map[string]string{"error": "invalid_token"}), nil
	})
	var output struct{}
	if err := transport.Invoke(t.Context(), "probe.read", nil, &output); err != nil {
		t.Fatal("confirmed persisted session cannot refresh")
	}
	if refreshCalls.Load() != 1 {
		t.Fatal("refresh count mismatch")
	}
}

type reviewReadFailureStore struct{ device.Store }

func (s reviewReadFailureStore) Read(context.Context) (device.Snapshot, error) {
	return device.Snapshot{}, &device.Error{Code: "device_storage_unavailable"}
}
func TestRegressionReadFailureCannotInstallLateLogin(t *testing.T) {
	transport, directory := reviewTransport(t)
	expected, err := transport.captureDeviceAuth(t.Context(), "")
	if err != nil {
		t.Fatal("capture failed")
	}
	store, err := openDevice(t.Context(), transport.device.scope, directory)
	if err != nil {
		t.Fatal("open failed")
	}
	defer store.Close()
	state, err := store.Read(t.Context())
	if err != nil {
		t.Fatal("read failed")
	}
	if _, applied, err := store.Apply(t.Context(), device.Transition{Kind: device.Logout, ExpectedGeneration: state.Generation}); err != nil || !applied {
		t.Fatal("peer logout failed")
	}
	credentials := deviceTestCredentials()
	session, err := credentialsForDevice(credentials)
	if err != nil {
		t.Fatal("session conversion failed")
	}
	transport.device.mu.Lock()
	accepted, err := transport.device.installDeviceSession(t.Context(), reviewReadFailureStore{store}, session, credentials, expected, "")
	transport.device.mu.Unlock()
	if accepted || transport.device.memory != nil {
		t.Fatal("failed generation read installed stale login after durable peer logout")
	}
}

func TestAuthenticationTransitionFailureAndUnknownOutcome(t *testing.T) {
	transport, directory := reviewTransport(t)
	initial := deviceTestCredentials()
	if accepted, err := transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); err != nil || !accepted {
		t.Fatal("initial install failed")
	}
	expected, err := transport.captureDeviceAuth(t.Context(), "")
	if err != nil {
		t.Fatal("capture failed")
	}
	restarted, err := NewHTTPWithOptions(transport.origin, Options{Persist: Persist{Dir: directory}})
	if err != nil {
		t.Fatal("restart failed")
	}
	if restored, err := restarted.device.read(t.Context()); restored != (SessionCredentials{}) || !errors.Is(err, errDeviceSessionBusy) {
		t.Fatal("unknown authentication restored previous account")
	}
	if err := transport.finishDeviceAuthFailure(t.Context(), expected); err != nil {
		t.Fatal("definite failure cleanup failed")
	}
	current, err := restarted.device.read(t.Context())
	if err != nil || current != initial {
		t.Fatal("definite failure did not preserve previous account")
	}
	first, err := transport.captureDeviceAuth(t.Context(), "")
	if err != nil {
		t.Fatal("first capture failed")
	}
	second, err := transport.captureDeviceAuth(t.Context(), "")
	if err != nil {
		t.Fatal("second capture failed")
	}
	if err := transport.finishDeviceAuthFailure(t.Context(), second); err != nil {
		t.Fatal("second cleanup failed")
	}
	if restored, err := restarted.device.read(t.Context()); restored != (SessionCredentials{}) || !errors.Is(err, errDeviceSessionBusy) {
		t.Fatal("another unresolved authentication lost its guard")
	}
	if err := transport.finishDeviceAuthFailure(t.Context(), first); err != nil {
		t.Fatal("first cleanup failed")
	}
	protected := deviceTestDirectory(t, directory)
	if os.Chmod(protected, 0500) != nil {
		t.Fatal("permission setup failed")
	}
	defer os.Chmod(protected, 0700)
	if _, err := transport.captureDeviceAuth(t.Context(), ""); err == nil {
		t.Fatal("authentication allowed before durable guard")
	}
}

type reviewUnverifiedWriteStore struct{ device.Store }

func (s reviewUnverifiedWriteStore) Apply(context.Context, device.Transition) (device.Snapshot, bool, error) {
	return device.Snapshot{}, false, &device.Error{Code: "device_storage_unavailable"}
}

type reviewUnknownCommitStore struct {
	device.Store
	failed bool
}

func (s *reviewUnknownCommitStore) Read(ctx context.Context) (device.Snapshot, error) {
	if s.failed {
		return device.Snapshot{}, &device.Error{Code: "device_storage_unavailable"}
	}
	return s.Store.Read(ctx)
}
func (s *reviewUnknownCommitStore) Apply(ctx context.Context, change device.Transition) (device.Snapshot, bool, error) {
	state, applied, err := s.Store.Apply(ctx, change)
	if err != nil || !applied {
		return state, applied, err
	}
	s.failed = true
	return device.Snapshot{}, false, &device.Error{Code: "device_storage_unavailable", WriteFailure: true, CommitUnknown: true}
}
func TestCommitFailureRequiresValidatedWriteAndReadableUnknownOutcome(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(fmt.Sprint(unknown), func(t *testing.T) {
			transport, directory := reviewTransport(t)
			expected, err := transport.captureDeviceAuth(t.Context(), "")
			if err != nil {
				t.Fatal("capture failed")
			}
			store, err := openDevice(t.Context(), transport.device.scope, directory)
			if err != nil {
				t.Fatal("open failed")
			}
			defer store.Close()
			var failing device.Store = reviewUnverifiedWriteStore{store}
			if unknown {
				failing = &reviewUnknownCommitStore{Store: store}
			}
			credentials := deviceTestCredentials()
			session, err := credentialsForDevice(credentials)
			if err != nil {
				t.Fatal("invalid fixture")
			}
			accepted, err := transport.device.installDeviceSession(t.Context(), failing, session, credentials, expected, "")
			if accepted || err == nil || transport.device.memory != nil {
				t.Fatal("unverified storage state enabled memory installation")
			}
		})
	}
}

func TestMemorySessionGenerationAndReadFailure(t *testing.T) {
	for _, switchAccount := range []bool{false, true} {
		name := "logout"
		if switchAccount {
			name = "account-switch"
		}
		t.Run(name, func(t *testing.T) {
			transport, directory := reviewTransport(t)
			initial := deviceTestCredentials()
			if ok, err := transport.saveDeviceSession(t.Context(), initial, authCommit{}, ""); err != nil || !ok {
				t.Fatal("initial install failed")
			}
			expected, err := transport.captureDeviceAuth(t.Context(), "")
			if err != nil {
				t.Fatal("capture failed")
			}
			store, err := openDevice(t.Context(), transport.device.scope, directory)
			if err != nil {
				t.Fatal("open failed")
			}
			defer store.Close()
			before, err := store.Read(t.Context())
			if err != nil || before.Generation == before.AuthGeneration {
				t.Fatal("distinct generations required")
			}
			protected := deviceTestDirectory(t, directory)
			defer os.Chmod(protected, 0700)
			if os.Chmod(protected, 0500) != nil {
				t.Fatal("write restriction failed")
			}
			memory := deviceTestCredentials()
			if ok, err := transport.saveDeviceSession(t.Context(), memory, expected, ""); err != nil || !ok {
				t.Fatal("E1 install failed")
			}
			if transport.device.memoryAuthGeneration != before.AuthGeneration {
				t.Fatal("E1 base is not the last disk auth generation")
			}
			current, err := transport.device.read(t.Context())
			if err != nil || current != memory {
				t.Fatal("same-generation memory session lost")
			}
			if os.Chmod(protected, 0000) != nil {
				t.Fatal("read restriction failed")
			}
			current, err = transport.device.read(t.Context())
			if err != nil || current != memory {
				t.Fatal("read failure must retain E1 session")
			}
			if os.Chmod(protected, 0700) != nil {
				t.Fatal("restore failed")
			}
			change := device.Transition{Kind: device.Logout, ExpectedGeneration: before.Generation}
			next := deviceTestCredentials()
			if switchAccount {
				change.Kind = device.SetSession
				change.Session, err = credentialsForDevice(next)
				if err != nil {
					t.Fatal("new credentials invalid")
				}
			}
			after, ok, err := store.Apply(t.Context(), change)
			if err != nil || !ok || after.AuthGeneration <= before.AuthGeneration {
				t.Fatal("other writer failed")
			}
			calls := 0
			transport.client.Transport = deviceTransportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if switchAccount {
					if r.Header.Get("Authorization") == "" {
						return deviceTestResponse(r, 401, map[string]string{"error": "unauthenticated"}), nil
					}
					if r.Header.Get("Authorization") != "Bearer "+next.AccessToken {
						t.Error("wrong account sent")
					}
					return deviceTestResponse(r, 200, struct{}{}), nil
				}
				if r.Header.Get("Authorization") != "" {
					t.Error("logged-out credential sent")
				}
				return deviceTestResponse(r, 401, map[string]string{"error": "unauthenticated"}), nil
			})
			var output struct{}
			err = transport.Invoke(t.Context(), "review.protected", nil, &output)
			failure, ok := errors.AsType[*OperationError](err)
			if !ok || failure.Status != 401 || failure.Code != "unauthenticated" || calls != 1 || transport.device.memory != nil {
				t.Fatal("discarding call must end with 401 without adopting another session")
			}
			calls = 0
			err = transport.Invoke(t.Context(), "review.protected", nil, &output)
			if calls != 1 {
				t.Fatal("next call did not read the store normally")
			}
			if switchAccount && err != nil {
				t.Fatal("next call did not use replacement session")
			}
			if !switchAccount {
				failure, ok = errors.AsType[*OperationError](err)
				if !ok || failure.Status != 401 {
					t.Fatal("next call did not remain signed out")
				}
			}
		})
	}
}

func TestDiscardedMemorySessionMatchesNoSession(t *testing.T) {
	for _, public := range []bool{false, true} {
		name := "protected"
		if public {
			name = "public"
		}
		t.Run(name, func(t *testing.T) {
			transport, directory := reviewTransport(t)
			expected, err := transport.captureDeviceAuth(t.Context(), "")
			if err != nil {
				t.Fatal("capture failed")
			}
			protected := deviceTestDirectory(t, directory)
			defer os.Chmod(protected, 0700)
			if os.Chmod(protected, 0500) != nil {
				t.Fatal("write restriction failed")
			}
			memory := deviceTestCredentials()
			if ok, err := transport.saveDeviceSession(t.Context(), memory, expected, ""); err != nil || !ok {
				t.Fatal("E1 setup failed")
			}
			if os.Chmod(protected, 0700) != nil {
				t.Fatal("restore failed")
			}
			other, err := NewHTTPWithOptions(transport.origin, Options{Persist: Persist{Dir: directory}})
			if err != nil {
				t.Fatal("other writer setup failed")
			}
			if ok, err := other.saveDeviceSession(t.Context(), deviceTestCredentials(), authCommit{}, ""); err != nil || !ok {
				t.Fatal("other writer failed")
			}
			calls := 0
			roundTrip := deviceTransportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Header.Get("Authorization") != "" {
					t.Error("discarding call adopted a credential")
				}
				if public {
					return deviceTestResponse(r, 200, struct{}{}), nil
				}
				return deviceTestResponse(r, 401, map[string]string{"error": "unauthenticated"}), nil
			})
			control, _ := reviewTransport(t)
			control.client.Transport = roundTrip
			transport.client.Transport = roundTrip
			var output struct{}
			normal := control.Invoke(t.Context(), "review.operation", nil, &output)
			actual := transport.Invoke(t.Context(), "review.operation", nil, &output)
			if calls != 2 {
				t.Error("E1 discard did not follow normal anonymous transport")
			}
			if public {
				if normal != nil || actual != nil {
					t.Fatal("E1 discard blocked a public anonymous operation")
				}
			} else {
				want, wok := errors.AsType[*OperationError](normal)
				got, gok := errors.AsType[*OperationError](actual)
				if !wok || !gok || want.Code != "unauthenticated" || want.Status != 401 || got.Code != want.Code || got.Status != want.Status {
					t.Fatal("E1 discard changed the normal no-session error")
				}
			}
		})
	}
}

func TestRefreshLocalCommitContentionIsBounded(t *testing.T) {
	transport, store, first, second, expected, _ := deviceVerificationFixture(t)
	initial := deviceTestCredentials()
	if accepted, err := transport.saveDeviceSession(t.Context(), initial, expected, first.Email); err != nil || !accepted {
		t.Fatal("initial session was not installed")
	}
	state, err := store.Read(t.Context())
	if err != nil {
		t.Fatal("stored session was not readable")
	}
	claim, matched, err := store.Apply(t.Context(), device.Transition{Kind: device.BeginRefresh, ExpectedGeneration: state.Generation})
	if err != nil || !matched {
		t.Fatal("refresh was not claimed")
	}
	next := deviceTestCredentials()
	next.UserID, next.SessionID = initial.UserID, initial.SessionID
	session, err := credentialsForDevice(next)
	if err != nil {
		t.Fatal("refresh credentials were invalid")
	}
	raced := &competingDevice{Store: store, attempt: second, remaining: 20}
	transport.device.mu.Lock()
	current, err := transport.device.completeDeviceRefresh(t.Context(), raced, claim, session, next)
	transport.device.mu.Unlock()
	if err != nil || current != next || raced.commits != 3 {
		t.Fatal("refresh did not retain its result after exactly three local commit attempts")
	}
	state, err = store.Read(t.Context())
	if err != nil || !state.RefreshInFlight || state.Session == nil || credentialsFromDevice(state.Session) != initial || len(state.Attempts) != 1 || state.Attempts[0].ID != second.ID {
		t.Fatal("contention changed the refresh claim or lost the independent attempt")
	}
	if transport.device.memoryAuthGeneration != state.AuthGeneration {
		t.Fatal("memory refresh used a bundle generation instead of the disk authentication generation")
	}
	current, err = transport.device.read(t.Context())
	if err != nil || current != next {
		t.Fatal("current execution lost the refresh result")
	}
	restarted, err := NewHTTPWithOptions(transport.origin, Options{Persist: Persist{Dir: transport.device.directory}})
	if err != nil {
		t.Fatal("restart construction failed")
	}
	if restored, err := restarted.device.read(t.Context()); restored != (SessionCredentials{}) || !errors.Is(err, errDeviceSessionBusy) {
		t.Fatal("restart restored the consumed refresh")
	}
}
