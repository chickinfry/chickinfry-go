//go:build darwin || linux || windows

package device

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeDeviceReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "device")
	ctx := t.Context()
	scope := Scope{App: "notes", Project: "fixture", Environment: "development", Origin: "https://example.test"}
	first, err := Open(ctx, scope, dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	attempt := Attempt{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Screen: "default", Email: "test@example.test", StartedAt: now.UnixMilli(), Sequence: 1}
	if _, applied, err := first.Apply(ctx, Transition{Kind: SaveAttempt, Attempt: attempt}); err != nil || !applied {
		t.Fatalf("save attempt: applied=%v, error=%v", applied, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := Open(ctx, scope, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	state, err := second.Read(ctx)
	if err != nil || len(state.Attempts) != 1 || state.Attempts[0] != attempt {
		t.Fatalf("restored attempts: %d, error=%v", len(state.Attempts), err)
	}
}

func TestNativeDeviceCacheExpiryAndLogoutFence(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "device")
	scope := Scope{App: "notes", Project: "fixture", Environment: "development", Origin: "https://example.test"}
	open := func() *fileStore {
		t.Helper()
		store, err := Open(ctx, scope, dir)
		if err != nil {
			t.Fatal(err)
		}
		return store.(*fileStore)
	}
	first := open()
	now := time.UnixMilli(time.Now().UnixMilli())
	expires := now.Add(time.Minute)
	session := Session{
		AccessToken: strings.Repeat("a", 43), RefreshToken: strings.Repeat("b", 43),
		UserID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", SessionID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
		ExpiresAt: expires.UnixMilli(), RefreshExpiresAt: expires.Add(time.Minute).UnixMilli(),
	}
	state, applied, err := first.Apply(ctx, Transition{Kind: SetSession, Session: &session, Now: now.UnixMilli()})
	if err != nil || !applied {
		t.Fatalf("sign in: applied=%v, error=%v", applied, err)
	}
	generation := state.AuthGeneration
	key := strings.Repeat("c", 64)
	first.now = func() time.Time { return now }
	wire := json.RawMessage(`{"items":[]}`)
	if entry, valid, err := first.Cache(ctx, generation, session.UserID, session.SessionID, key, wire); err != nil || !valid || entry.StoredAt != now.UnixMilli() {
		t.Fatalf("store: valid=%v, error=%v", valid, err)
	}
	for _, sibling := range []Scope{
		{App: "other", Project: scope.Project, Environment: scope.Environment, Origin: scope.Origin},
		{App: scope.App, Project: "other", Environment: scope.Environment, Origin: scope.Origin},
		{App: scope.App, Project: scope.Project, Environment: "other", Origin: scope.Origin},
		{App: scope.App, Project: scope.Project, Environment: scope.Environment, Origin: "https://other.test"},
	} {
		store, err := Open(ctx, sibling, dir)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, readErr := store.Read(ctx)
		closeErr := store.Close()
		if readErr != nil || closeErr != nil || snapshot.Session != nil || len(snapshot.CachedReads) != 0 {
			t.Fatalf("another scope reached the session or cached data: read=%v, close=%v", readErr, closeErr)
		}
	}
	first.now = func() time.Time { return expires.Add(-time.Millisecond) }
	if entry, valid, err := first.Cache(ctx, generation, session.UserID, session.SessionID, key, nil); err != nil || !valid || string(entry.Output) != string(wire) {
		t.Fatalf("before expiry: valid=%v, error=%v", valid, err)
	}
	first.now = func() time.Time { return expires }
	if _, valid, err := first.Cache(ctx, generation, session.UserID, session.SessionID, key, nil); err != nil || valid {
		t.Fatalf("at expiry: valid=%v, error=%v", valid, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second := open()
	defer second.Close()
	second.now = func() time.Time { return expires.Add(-time.Millisecond) }
	if _, valid, err := second.Cache(ctx, generation, session.UserID, session.SessionID, key, nil); err != nil || valid {
		t.Fatalf("clock rollback: valid=%v, error=%v", valid, err)
	}
	if _, applied, err := second.Apply(ctx, Transition{Kind: Logout, ExpectedGeneration: state.Generation}); err != nil || !applied {
		t.Fatalf("sign out: applied=%v, error=%v", applied, err)
	}
	if _, valid, err := second.Cache(ctx, generation, session.UserID, session.SessionID, key, wire); err != nil || valid {
		t.Fatalf("late read: valid=%v, error=%v", valid, err)
	}
	state, err = second.Read(ctx)
	if err != nil || len(state.CachedReads) != 0 {
		t.Fatalf("after sign out: cached=%d, error=%v", len(state.CachedReads), err)
	}
}
