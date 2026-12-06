package device

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBundleLimits(t *testing.T) {
	state := Snapshot{Format: formatVersion, Scope: Scope{App: "test-app", Origin: "https://example.test", Project: "test-project"}}
	if err := validate(state); err != nil {
		t.Fatal("empty bundle rejected")
	}
	state.Attempts = make([]Attempt, maxAttempts+1)
	if err := validate(state); errorCode(err) != "device_storage_full" {
		t.Fatal("attempt cap not enforced")
	}
	state.Attempts = nil
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal("fixture serialization failed")
	}
	state.Scope.App = strings.Repeat("x", maxBundleBytes-len(raw)+len(state.Scope.App))
	if err := validate(state); err != nil {
		t.Fatal("exact 8 KiB rejected")
	}
	state.Scope.App += "x"
	if err := validate(state); errorCode(err) != "device_storage_full" {
		t.Fatal("bundle cap not enforced")
	}
}

func TestRevocationTransitionsAndValidation(t *testing.T) {
	state := Snapshot{
		Format: formatVersion,
		Scope:  Scope{App: "test-app", Origin: "https://example.test", Project: "test-project"},
	}
	session := &Session{
		AccessToken:      strings.Repeat("a", maxTokenChars),
		RefreshToken:     strings.Repeat("b", maxTokenChars),
		UserID:           "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		SessionID:        "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
		ExpiresAt:        2000,
		RefreshExpiresAt: 4000,
	}
	if ok, err := transition(&state, Transition{Kind: SetSession, ExpectedGeneration: 0, Session: session}, 1000); err != nil || !ok {
		t.Fatalf("set session: ok=%v err=%v", ok, err)
	}
	authGen := state.AuthGeneration
	if ok, err := transition(&state, Transition{Kind: BeginRefresh, ExpectedGeneration: state.Generation}, 1500); err != nil || !ok {
		t.Fatalf("begin refresh: ok=%v err=%v", ok, err)
	}
	if ok, err := transition(&state, Transition{Kind: Logout, ExpectedGeneration: state.Generation, RecordRevocation: true}, 1600); err != nil || !ok {
		t.Fatalf("logout with pending revocation: ok=%v err=%v", ok, err)
	}
	if state.Session != nil || state.RefreshInFlight || state.Revocation == nil ||
		state.Revocation.AuthGeneration != authGen || state.Revocation.State != RevocationPending {
		t.Fatalf("unexpected pending revocation state: %+v", state)
	}
	// A subsequent login preserves the pending revocation for the older auth generation.
	nextSession := *session
	nextSession.SessionID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
	if ok, err := transition(&state, Transition{Kind: SetSession, ExpectedGeneration: state.Generation, Session: &nextSession}, 1700); err != nil || !ok {
		t.Fatalf("set second session: ok=%v err=%v", ok, err)
	}
	if state.Revocation == nil || state.Revocation.AuthGeneration != authGen || state.Revocation.State != RevocationPending {
		t.Fatalf("pending revocation lost after new login: %+v", state.Revocation)
	}
	// FinishRevocation updates only the revocation without touching the active new session.
	if ok, err := transition(&state, Transition{
		Kind:               FinishRevocation,
		ExpectedGeneration: state.Generation,
		Revocation:         &Revocation{AuthGeneration: authGen, State: RevocationRevoked},
	}, 1800); err != nil || !ok {
		t.Fatalf("finish revocation: ok=%v err=%v", ok, err)
	}
	if state.Session == nil || state.Session.SessionID != nextSession.SessionID ||
		state.Revocation == nil || state.Revocation.State != RevocationRevoked {
		t.Fatalf("unexpected state after finish revocation: %+v", state)
	}
	// Reject invalid revocation records during validation.
	bad := state
	bad.Revocation = &Revocation{AuthGeneration: state.AuthGeneration, State: RevocationRevoked}
	if err := validate(bad); errorCode(err) != "device_storage_corrupt" {
		t.Fatalf("revocation for current auth generation accepted: %v", err)
	}
	bad.Revocation = &Revocation{AuthGeneration: authGen, State: RevocationPending, ErrorCode: "invalid_token"}
	if err := validate(bad); errorCode(err) != "device_storage_corrupt" {
		t.Fatalf("pending revocation with error metadata accepted: %v", err)
	}
	bad.Revocation = &Revocation{AuthGeneration: authGen, State: RevocationFailed, ErrorKind: "unknown", ErrorCode: "x"}
	if err := validate(bad); errorCode(err) != "device_storage_corrupt" {
		t.Fatalf("invalid error kind accepted: %v", err)
	}
}
