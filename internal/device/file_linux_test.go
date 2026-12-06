//go:build linux

package device

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testScope() Scope {
	return Scope{App: "test-app", Origin: "https://example.test", Project: "test-project", Environment: "test"}
}
func token() string {
	var data [32]byte
	_, _ = rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}
func uuid() string {
	data := make([]byte, 16)
	_, _ = rand.Read(data)
	return fmt.Sprintf("%x-%x-%x-%x-%x", data[:4], data[4:6], data[6:8], data[8:10], data[10:])
}
func session() *Session {
	return &Session{AccessToken: token(), RefreshToken: token(), UserID: uuid(), SessionID: uuid(), ExpiresAt: time.Now().Add(time.Hour).UnixMilli(), RefreshExpiresAt: time.Now().Add(24 * time.Hour).UnixMilli()}
}
func attempt(screen string, now int64) Attempt {
	return Attempt{ID: uuid(), Screen: screen, Email: "person@example.test", StartedAt: now, Sequence: 1}
}
func openTest(t *testing.T) *fileStore {
	t.Helper()
	stateRoot := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateRoot)
	s, err := Open(t.Context(), testScope(), "")
	if err != nil {
		t.Fatal("open failed:", errorCode(err))
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*fileStore)
}
func apply(t *testing.T, s Store, change Transition) Snapshot {
	t.Helper()
	state, ok, err := s.Apply(t.Context(), change)
	if err != nil || !ok {
		t.Fatal("transition failed:", errorCode(err), ok)
	}
	return state
}

func TestRefreshAndLogout(t *testing.T) {
	s := openTest(t)
	state := apply(t, s, Transition{Kind: SetSession, Session: session()})
	state = apply(t, s, Transition{Kind: BeginRefresh, ExpectedGeneration: state.Generation})
	if !state.RefreshInFlight {
		t.Fatal("refresh was not marked before send")
	}
	_, ok, err := s.Apply(t.Context(), Transition{Kind: BeginRefresh, ExpectedGeneration: state.Generation})
	if err != nil || ok {
		t.Fatal("refresh was claimed twice")
	}
	rotated := *state.Session
	rotated.AccessToken = token()
	rotated.RefreshToken = token()
	state = apply(t, s, Transition{Kind: CompleteRefresh, ExpectedGeneration: state.Generation, Session: &rotated})
	if state.RefreshInFlight {
		t.Fatal("refresh marker not cleared")
	}
	old := state.Generation
	state = apply(t, s, Transition{Kind: Logout, ExpectedGeneration: old})
	if state.Session != nil || len(state.Attempts) != 0 || state.BlockingGeneration != state.Generation {
		t.Fatal("logout did not persist its boundary")
	}
	_, ok, err = s.Apply(t.Context(), Transition{Kind: SetSession, ExpectedGeneration: old, Session: session()})
	if err != nil || ok {
		t.Fatal("late response restored session")
	}
}

func TestAttemptCapAndPruning(t *testing.T) {
	s := openTest(t)
	now := time.Now().UnixMilli()
	var state Snapshot
	for i := range maxAttempts {
		state = apply(t, s, Transition{Kind: SaveAttempt, ExpectedGeneration: state.Generation, Now: now, Attempt: attempt(fmt.Sprint(i), now)})
	}
	_, ok, err := s.Apply(t.Context(), Transition{Kind: SaveAttempt, ExpectedGeneration: state.Generation, Now: now, Attempt: attempt("extra", now)})
	if errorCode(err) != "device_storage_full" || ok {
		t.Fatal("fourth attempt accepted")
	}
	preserved, err := s.Read(t.Context())
	if err != nil || len(preserved.Attempts) != maxAttempts || preserved.Generation != state.Generation {
		t.Fatal("cap evicted existing attempt")
	}
	state = apply(t, s, Transition{Kind: SaveAttempt, ExpectedGeneration: state.Generation, Now: now + attemptLifetimeMillis, Attempt: attempt("new", now+attemptLifetimeMillis)})
	if len(state.Attempts) != 1 {
		t.Fatal("expired attempts not pruned at boundary")
	}
	state = apply(t, s, Transition{Kind: SetSession, ExpectedGeneration: state.Generation, Session: session(), ConfirmedEmail: "person@example.test", Now: now + attemptLifetimeMillis})
	if len(state.Attempts) != 0 || state.Session == nil {
		t.Fatal("confirmation was not atomic")
	}
}

func child(t *testing.T, root, mode string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestStoreChild$")
	cmd.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.Getenv("TMPDIR"), "LANG=C", "LC_ALL=C", "DEVICE_TEST_ROOT=" + root, "DEVICE_TEST_MODE=" + mode}
	return cmd
}
func runChild(t *testing.T, root, mode string) {
	t.Helper()
	out, err := child(t, root, mode).CombinedOutput()
	if err != nil {
		t.Fatal("child failed; output bytes:", len(out))
	}
}
func TestRestartCompetitionAndCrash(t *testing.T) {
	root := t.TempDir()
	runChild(t, root, "save")
	runChild(t, root, "restore")
	t.Setenv("XDG_STATE_HOME", root)
	beforeStore, err := Open(t.Context(), testScope(), "")
	if err != nil {
		t.Fatal("baseline open failed")
	}
	before, err := beforeStore.Read(t.Context())
	_ = beforeStore.Close()
	if err != nil {
		t.Fatal("baseline read failed")
	}
	crash := child(t, root, "crash").Run()
	crashed, ok := errors.AsType[*exec.ExitError](crash)
	if !ok || crashed.ExitCode() != 24 {
		t.Fatal("crash child did not reach transaction")
	}
	runChild(t, root, "restore")
	afterStore, err := Open(t.Context(), testScope(), "")
	if err != nil {
		t.Fatal("recovery open failed")
	}
	after, err := afterStore.Read(t.Context())
	_ = afterStore.Close()
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("crash changed the committed bundle")
	}
	one, two := child(t, root, "claim"), child(t, root, "claim")
	if err := one.Start(); err != nil {
		t.Fatal("start failed")
	}
	if err := two.Start(); err != nil {
		t.Fatal("start failed")
	}
	a, b := one.Wait(), two.Wait()
	code := func(err error) int {
		if err == nil {
			return 0
		}
		if e, ok := errors.AsType[*exec.ExitError](err); ok {
			return e.ExitCode()
		}
		return -1
	}
	if !((code(a) == 0 && code(b) == 23) || (code(a) == 23 && code(b) == 0)) {
		t.Fatal("two processes did not elect one refresh sender", code(a), code(b))
	}
	runChild(t, root, "marked")
	runChild(t, root, "logout")
	runChild(t, root, "blocked")
}
func TestStoreChild(t *testing.T) {
	mode := os.Getenv("DEVICE_TEST_MODE")
	if mode == "" {
		return
	}
	_ = os.Setenv("XDG_STATE_HOME", os.Getenv("DEVICE_TEST_ROOT"))
	s, err := Open(context.Background(), testScope(), "")
	if err != nil {
		os.Exit(20)
	}
	defer s.Close()
	state, err := s.Read(context.Background())
	if err != nil {
		os.Exit(21)
	}
	switch mode {
	case "save":
		_, ok, e := s.Apply(context.Background(), Transition{Kind: SetSession, Session: session()})
		if e != nil || !ok {
			os.Exit(22)
		}
	case "restore":
		if state.Session == nil || state.Generation != 1 {
			os.Exit(22)
		}
	case "claim":
		_, ok, e := s.Apply(context.Background(), Transition{Kind: BeginRefresh, ExpectedGeneration: 1})
		if e != nil {
			os.Exit(22)
		}
		if !ok {
			os.Exit(23)
		}
	case "marked":
		if !state.RefreshInFlight || state.Session == nil {
			os.Exit(22)
		}
	case "logout":
		_, ok, e := s.Apply(context.Background(), Transition{Kind: Logout, ExpectedGeneration: state.Generation})
		if e != nil || !ok {
			os.Exit(22)
		}
	case "blocked":
		if state.Session != nil || state.BlockingGeneration == 0 || state.RefreshInFlight {
			os.Exit(22)
		}
	case "crash":
		native := s.(*fileStore)
		err := native.locked(context.Background(), func() error {
			state.Generation++
			state.Session = nil
			name, e := native.location.stage(state)
			if e != nil {
				return e
			}
			info, e := os.Lstat(filepath.Join(filepath.Dir(native.location.path), name))
			if e != nil || info.Mode().Perm() != 0600 {
				os.Exit(26)
			}
			os.Exit(24)
			return nil
		})
		if err != nil {
			os.Exit(22)
		}
	default:
		os.Exit(25)
	}
}

func TestUnsafePathsAndCorruptStores(t *testing.T) {
	t.Run("shared", func(t *testing.T) {
		root := t.TempDir()
		_ = os.Chmod(root, 0777)
		t.Setenv("XDG_STATE_HOME", root)
		_, err := Open(t.Context(), testScope(), "")
		if errorCode(err) != "device_storage_unavailable" {
			t.Fatal("shared root accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		root := t.TempDir()
		link := filepath.Join(t.TempDir(), "state")
		if err := os.Symlink(root, link); err != nil {
			t.Fatal("fixture failed")
		}
		t.Setenv("XDG_STATE_HOME", link)
		_, err := Open(t.Context(), testScope(), "")
		if errorCode(err) != "device_storage_unavailable" {
			t.Fatal("symlink accepted")
		}
	})
	t.Run("newer", func(t *testing.T) {
		s := openTest(t)
		raw, err := os.ReadFile(s.location.path)
		if err != nil {
			t.Fatal("fixture failed")
		}
		var state Snapshot
		if json.Unmarshal(raw, &state) != nil {
			t.Fatal("fixture failed")
		}
		state.Format = formatVersion + 1
		raw, err = json.Marshal(state)
		if err != nil {
			t.Fatal("fixture failed")
		}
		if os.WriteFile(s.location.path, raw, 0600) != nil {
			t.Fatal("fixture failed")
		}
		_, err = s.Read(t.Context())
		if errorCode(err) != "device_storage_version_unsupported" {
			t.Fatal("newer format accepted")
		}
		after, err := os.ReadFile(s.location.path)
		if err != nil || !bytes.Equal(raw, after) {
			t.Fatal("newer store changed")
		}
	})
	t.Run("permission", func(t *testing.T) {
		s := openTest(t)
		if os.Chmod(s.location.path, 0644) != nil {
			t.Fatal("fixture failed")
		}
		_, err := s.Read(t.Context())
		if errorCode(err) != "device_storage_unavailable" {
			t.Fatal("permission error hidden")
		}
	})
	t.Run("corrupt", func(t *testing.T) {
		s := openTest(t)
		raw := make([]byte, 128)
		_, _ = rand.Read(raw)
		if os.WriteFile(s.location.path, raw, 0600) != nil {
			t.Fatal("fixture failed")
		}
		_, err := s.Read(t.Context())
		if errorCode(err) != "device_storage_corrupt" {
			t.Fatal("corruption hidden")
		}
		after, e := os.ReadFile(s.location.path)
		if e != nil || !bytes.Equal(raw, after) {
			t.Fatal("corrupt source changed")
		}
	})
	t.Run("field", func(t *testing.T) {
		s := openTest(t)
		invalid := session()
		invalid.AccessToken = strings.Repeat("x", 44)
		_, _, err := s.Apply(t.Context(), Transition{Kind: SetSession, Session: invalid})
		if errorCode(err) != "device_storage_full" {
			t.Fatal("field cap ignored")
		}
	})
	t.Run("hardlink", func(t *testing.T) {
		s := openTest(t)
		link := filepath.Join(filepath.Dir(s.location.path), "linked")
		if os.Link(s.location.path, link) != nil {
			t.Fatal("fixture failed")
		}
		_, err := s.Read(t.Context())
		if errorCode(err) != "device_storage_unavailable" {
			t.Fatal("hard link accepted")
		}
	})
	t.Run("owner", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("requires disposable root container")
		}
		s := openTest(t)
		if os.Chown(s.location.path, 1001, -1) != nil {
			t.Fatal("fixture failed")
		}
		defer os.Chown(s.location.path, 0, -1)
		_, err := s.Read(t.Context())
		if errorCode(err) != "device_storage_unavailable" {
			t.Fatal("foreign owner accepted")
		}
	})
	t.Run("data-symlink", func(t *testing.T) {
		s := openTest(t)
		target := filepath.Join(filepath.Dir(s.location.path), "original")
		if os.Rename(s.location.path, target) != nil || os.Symlink(target, s.location.path) != nil {
			t.Fatal("fixture failed")
		}
		_, err := s.Read(t.Context())
		if errorCode(err) != "device_storage_unavailable" {
			t.Fatal("data symlink accepted")
		}
	})
	t.Run("directory-replacement", func(t *testing.T) {
		s := openTest(t)
		directory := filepath.Dir(s.location.path)
		moved := directory + "-moved"
		if os.Rename(directory, moved) != nil {
			t.Fatal("fixture failed")
		}
		defer os.Rename(moved, directory)
		if os.Symlink(moved, directory) != nil {
			t.Fatal("fixture failed")
		}
		defer os.Remove(directory)
		_, err := s.Read(t.Context())
		if errorCode(err) != "device_storage_unavailable" {
			t.Fatal("directory replacement accepted")
		}
	})
	t.Run("lock", func(t *testing.T) {
		s := openTest(t)
		other, err := Open(t.Context(), testScope(), "")
		if err != nil {
			t.Fatal("second open failed")
		}
		defer other.Close()
		if unix.Flock(int(s.location.lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			t.Fatal("fixture failed")
		}
		defer unix.Flock(int(s.location.lock.Fd()), unix.LOCK_UN)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		_, _, err = other.Apply(ctx, Transition{Kind: SetSession, Session: session()})
		if errorCode(err) != "device_storage_unavailable" {
			t.Fatal("lock failure hidden")
		}
	})
}

func TestScopeIsolationAndCorruptionBlocking(t *testing.T) {
	s := openTest(t)
	state := apply(t, s, Transition{Kind: SetSession, Session: session()})
	otherScope := testScope()
	otherScope.Project = "another-project"
	other, err := Open(t.Context(), otherScope, "")
	if err != nil {
		t.Fatal("other scope open failed")
	}
	defer other.Close()
	empty, err := other.Read(t.Context())
	if err != nil || empty.Session != nil {
		t.Fatal("scope inherited credentials")
	}
	state.Scope = otherScope
	raw, err := json.Marshal(state)
	if err != nil || os.WriteFile(s.location.path, raw, 0600) != nil {
		t.Fatal("fixture failed")
	}
	if _, err = s.Read(t.Context()); errorCode(err) != "device_storage_corrupt" {
		t.Fatal("wrong scope accepted")
	}
	state.Scope = testScope()
	raw, err = json.Marshal(state)
	if err != nil || os.WriteFile(s.location.path, raw, 0600) != nil {
		t.Fatal("fixture restore failed")
	}
	if _, err = s.Read(t.Context()); errorCode(err) != "device_storage_corrupt" {
		t.Fatal("corrupt handle resumed")
	}
}
func TestDirectorySelection(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", "relative")
	path, err := defaultDirectory()
	if err != nil || path != filepath.Join(root, ".local", "state") {
		t.Fatal("relative XDG did not fall back")
	}
	t.Setenv("XDG_STATE_HOME", root)
	path, err = defaultDirectory()
	if err != nil || path != root {
		t.Fatal("absolute XDG ignored")
	}
	t.Setenv("HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	if _, err = defaultDirectory(); errorCode(err) != "device_storage_unavailable" {
		t.Fatal("missing home hidden")
	}
}

func TestConfirmedAttemptDoesNotConsumeCapacity(t *testing.T) {
	s := openTest(t)
	now := time.Now().UnixMilli()
	var state Snapshot
	for i := range maxAttempts {
		state = apply(t, s, Transition{Kind: SaveAttempt, ExpectedGeneration: state.Generation, Now: now, Attempt: attempt(fmt.Sprint(i), now)})
	}
	confirmed := attempt("confirmed", now)
	confirmed.Confirmed = true
	state = apply(t, s, Transition{Kind: SaveAttempt, ExpectedGeneration: state.Generation, Now: now, Attempt: confirmed})
	if len(state.Attempts) != maxAttempts {
		t.Fatal("confirmed attempt consumed capacity")
	}
}

func TestBlockedPayloadCannotRestoreCredentials(t *testing.T) {
	s := openTest(t)
	state := apply(t, s, Transition{Kind: SetSession, Session: session()})
	state.BlockingGeneration = state.Generation
	raw, err := json.Marshal(state)
	if err != nil || os.WriteFile(s.location.path, raw, 0600) != nil {
		t.Fatal("fixture failed")
	}
	if _, err = s.Read(t.Context()); errorCode(err) != "device_storage_corrupt" {
		t.Fatal("blocked payload restored credentials")
	}
}

func TestOwnedReadonlyRootMayContainPrivateDevice(t *testing.T) {
	root := t.TempDir()
	if os.Chmod(root, 0755) != nil {
		t.Fatal("fixture failed")
	}
	store, err := Open(t.Context(), testScope(), root)
	if err != nil {
		t.Fatal("owned root without shared writes rejected")
	}
	defer store.Close()
	native := store.(*fileStore)
	info, err := os.Stat(filepath.Dir(native.location.path))
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("device directory not private")
	}
}

func TestAuthenticationGenerationOnlyTracksContextChanges(t *testing.T) {
	s := openTest(t)
	now := time.Now().UnixMilli()
	state := apply(t, s, Transition{Kind: SaveAttempt, Attempt: attempt("first", now)})
	if state.AuthGeneration != 0 {
		t.Fatal("signup changed authentication context")
	}
	state = apply(t, s, Transition{Kind: SetSession, ExpectedGeneration: state.Generation, Session: session()})
	if state.AuthGeneration != 1 {
		t.Fatal("initial session did not advance authentication context")
	}
	state = apply(t, s, Transition{Kind: BeginRefresh, ExpectedGeneration: state.Generation})
	rotated := *state.Session
	rotated.AccessToken = token()
	rotated.RefreshToken = token()
	state = apply(t, s, Transition{Kind: CompleteRefresh, ExpectedGeneration: state.Generation, Session: &rotated})
	if state.AuthGeneration != 1 {
		t.Fatal("refresh changed authentication context")
	}
	next := *state.Session
	next.SessionID = uuid()
	state = apply(t, s, Transition{Kind: SetSession, ExpectedGeneration: state.Generation, Session: &next})
	if state.AuthGeneration != 2 {
		t.Fatal("new session did not advance authentication context")
	}
	state = apply(t, s, Transition{Kind: Logout, ExpectedGeneration: state.Generation})
	if state.AuthGeneration != 3 {
		t.Fatal("logout did not advance authentication context")
	}
}

func TestAttemptSequenceGuardChecksEveryRow(t *testing.T) {
	s := openTest(t)
	now := time.Now().UnixMilli()
	older := attempt("screen", now)
	state := apply(t, s, Transition{Kind: SaveAttempt, Attempt: older})
	newer := attempt("screen", now)
	newer.Sequence = 2
	newer.Email = "another@example.test"
	state = apply(t, s, Transition{Kind: SaveAttempt, ExpectedGeneration: state.Generation, Attempt: newer})
	if _, ok, err := s.Apply(t.Context(), Transition{Kind: SaveAttempt, ExpectedGeneration: state.Generation, Attempt: older}); err != nil || ok {
		t.Fatal("an older response bypassed a later row")
	}
	older.Confirmed = true
	state = apply(t, s, Transition{Kind: SaveAttempt, ExpectedGeneration: state.Generation, Attempt: older})
	if len(state.Attempts) != 1 || state.Attempts[0].ID != newer.ID {
		t.Fatal("confirmed cleanup removed an unrelated newer attempt")
	}
}

func TestClockRollbackAfterExpiredRead(t *testing.T) {
	s := openTest(t)
	started := time.Now().UnixMilli()
	pending := attempt("clock", started)
	state := apply(t, s, Transition{Kind: SaveAttempt, Attempt: pending, Now: started})
	clock := started + attemptLifetimeMillis
	s.now = func() time.Time { return time.UnixMilli(clock) }
	state, err := s.Read(t.Context())
	if err != nil || len(state.Attempts) != 0 {
		t.Fatal("expired read restored attempt")
	}
	clock = started + attemptLifetimeMillis - 60*60*1000
	state, err = s.Read(t.Context())
	if err != nil || len(state.Attempts) != 0 {
		t.Fatal("clock rollback revived an expired attempt")
	}
	reopened, err := Open(t.Context(), testScope(), "")
	if err != nil {
		t.Fatal("reopen failed")
	}
	defer reopened.Close()
	reopened.(*fileStore).now = s.now
	state, err = reopened.Read(t.Context())
	if err != nil || len(state.Attempts) != 0 {
		t.Fatal("restart revived an expired attempt")
	}
}
