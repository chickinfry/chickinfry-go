// Package device implements the private, transactional authentication device store.
package device

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	formatVersion               = 3
	maxAttempts                 = 3
	maxBundleBytes              = 8 * 1024
	maxTokenChars               = 43
	maxIDChars                  = 36
	maxEmailChars               = 320
	maxScreenChars              = 64
	attemptLifetimeMillis int64 = 24 * 60 * 60 * 1000
)

// Store returns errors rather than interpreting failed reads as empty credentials.
type Store interface {
	Read(context.Context) (Snapshot, error)
	Apply(context.Context, Transition) (Snapshot, bool, error)
	Cache(context.Context, int64, string, string, string, json.RawMessage) (CachedResult, bool, error)
	TryLockRefresh(context.Context) (bool, error)
	UnlockRefresh() error
	Close() error
}

// Scope contains trusted application context; callers must supply a canonical origin.
type Scope struct{ App, Origin, Project, Environment string }

// Session is the complete native credential bundle. Times are Unix milliseconds.
type Session struct {
	AccessToken      string
	RefreshToken     string
	UserID           string
	SessionID        string
	ExpiresAt        int64
	RefreshExpiresAt int64
}

// Attempt belongs to one stable screen and retains its first request time.
type Attempt struct {
	ID        string
	Screen    string
	Email     string
	StartedAt int64
	Sequence  int64
	Confirmed bool `json:",omitzero"`
}

// RevocationState describes cross-process sign-out coordination for an in-flight refresh.
type RevocationState string

const (
	RevocationPending RevocationState = "pending"
	RevocationRevoked RevocationState = "revoked"
	RevocationFailed  RevocationState = "failed"
)

// Revocation records non-secret coordination metadata when sign-out overlaps
// another process's in-flight refresh. It never stores credentials or tokens.
type Revocation struct {
	AuthGeneration int64
	State          RevocationState
	ErrorKind      string `json:",omitzero"`
	ErrorCode      string `json:",omitzero"`
	ErrorMessage   string `json:",omitzero"`
	ErrorStatus    int    `json:",omitzero"`
	OutcomeUnknown bool   `json:",omitzero"`
}

// Snapshot is one committed generation, including the durable send and logout guards.
type Snapshot struct {
	Format int
	Scope  Scope
	// Generation changes on every committed bundle transition.
	Generation int64
	// AuthGeneration changes when the active authentication context is replaced.
	AuthGeneration     int64
	BlockingGeneration int64
	LastObservedAt     int64
	Session            *Session                `json:",omitzero"`
	Attempts           []Attempt               `json:",omitempty"`
	RefreshInFlight    bool                    `json:",omitzero"`
	AuthInFlight       []int64                 `json:",omitempty"`
	Revocation         *Revocation             `json:",omitzero"`
	CacheObservedAt    int64                   `json:",omitzero"`
	CachedReads        map[string]CachedResult `json:",omitempty"`
}

// Kind identifies one atomic authentication transition.
type Kind uint8

const (
	// SaveAttempt preserves a validated signup result without evicting another attempt.
	SaveAttempt Kind = iota
	// SetSession commits a login or verification result and its attempt cleanup.
	SetSession
	// BeginRefresh durably claims the refresh before the caller sends it.
	BeginRefresh
	// CompleteRefresh replaces credentials only for the claimed generation.
	CompleteRefresh
	// AbortRefresh releases a claim after a request failed before transmission.
	AbortRefresh
	// BeginAuth guards the previous session before an authentication RPC.
	BeginAuth
	// EndAuth removes only a definitively failed authentication guard.
	EndAuth
	// Logout deletes authentication data and advances the durable blocking generation.
	Logout
	// FinishRevocation records the outcome of a cross-process logout revocation.
	FinishRevocation
)

// Transition compares the expected generation before changing any records.
// Now is Unix milliseconds; zero uses the current clock.
type Transition struct {
	Kind               Kind
	ExpectedGeneration int64
	Now                int64
	Session            *Session
	Attempt            Attempt
	ConfirmedEmail     string
	ResetAttempts      bool
	ConsumedAttempts   []string
	AuthTransition     int64
	RecordRevocation   bool
	Revocation         *Revocation
}

// Error is internal storage failure metadata, mapped to the SDK error at its boundary.
// It deliberately contains no native error, path, or credential.
type Error struct {
	Code string
	// Reason distinguishes a security rejection from unavailable storage.
	Reason string
	// WriteFailure means the latest bundle was validated before writing failed.
	WriteFailure bool
	// CommitUnknown means replacement happened before durability confirmation failed.
	CommitUnknown bool
}

// Error returns the stable message for this storage category.
func (e *Error) Error() string { return Message(e.Code) }

// Message returns the user-facing text for a storage code without native diagnostics.
func Message(code string) string {
	switch code {
	case "device_storage_unavailable":
		return "Could not use device storage for the session. Check that the storage location is writable, or set persist to another directory or turn it off."
	case "device_storage_corrupt":
		return "Stored session data could not be read. Sign out to clear it, then sign in again."
	case "device_storage_full":
		return "Device storage for sign-in is full. Finish or cancel pending sign-ups, then try again."
	case "device_storage_version_unsupported":
		return "Stored session data was written by a newer SDK. Update the SDK, or sign out and sign in again."
	default:
		return "Could not use device storage for the session."
	}
}
func failure(code string) error { return &Error{Code: code} }
func errorCode(err error) string {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Code
	}
	return ""
}
func unavailable() error { return failure("device_storage_unavailable") }
func permission() error  { return &Error{Code: "device_storage_unavailable", Reason: "permission"} }
func corrupt() error     { return failure("device_storage_corrupt") }
func full() error        { return failure("device_storage_full") }

func validate(s Snapshot) error {
	cache := s.CachedReads
	s.CachedReads = nil
	raw, err := json.Marshal(s)
	if err != nil {
		return corrupt()
	}
	if len(raw) > maxBundleBytes || len(s.Attempts) > maxAttempts {
		return full()
	}
	if err := validateCache(cache, s.CacheObservedAt, s.Session); err != nil {
		return err
	}
	if s.Format > formatVersion {
		return failure("device_storage_version_unsupported")
	}
	if s.Format != formatVersion || s.Generation < 0 || s.AuthGeneration < 0 || s.AuthGeneration > s.Generation || s.BlockingGeneration < 0 || s.BlockingGeneration > s.Generation || s.LastObservedAt < 0 || s.Scope.App == "" || s.Scope.Origin == "" || s.Scope.Project == "" {
		return corrupt()
	}
	if s.BlockingGeneration > 0 && s.AuthGeneration == 0 {
		return corrupt()
	}
	if s.BlockingGeneration == s.Generation && (s.Session != nil || len(s.Attempts) != 0 || s.RefreshInFlight || len(s.AuthInFlight) != 0) {
		return corrupt()
	}
	if s.Session != nil {
		if s.AuthGeneration == 0 {
			return corrupt()
		}
		if err := ValidateSession(s.Session); err != nil {
			return err
		}
	}

	if s.RefreshInFlight && s.Session == nil {
		return corrupt()
	}
	if len(s.AuthInFlight) != 0 && s.Session == nil {
		return corrupt()
	}
	if s.Revocation != nil {
		if err := validateRevocation(*s.Revocation, s.AuthGeneration); err != nil {
			return err
		}
	}
	var previous int64
	for _, pending := range s.AuthInFlight {
		if pending <= previous || pending > s.Generation {
			return corrupt()
		}
		previous = pending
	}
	ids := make(map[string]bool, len(s.Attempts))
	for _, a := range s.Attempts {
		if len(a.ID) > maxIDChars || len(a.Screen) > maxScreenChars || utf8.RuneCountInString(a.Email) > maxEmailChars {
			return full()
		}
		if !validID(a.ID) || !ascii(a.Screen) || a.Screen == "" || !utf8.ValidString(a.Email) || a.Email == "" || a.StartedAt <= 0 || a.Sequence <= 0 || a.StartedAt > math.MaxInt64-attemptLifetimeMillis || ids[a.ID] {
			return corrupt()
		}
		ids[a.ID] = true
	}
	return nil
}

// ValidateSession checks the native credential bundle before persistence or memory fallback.
func ValidateSession(c *Session) error {
	if c == nil {
		return corrupt()
	}
	if len(c.AccessToken) > maxTokenChars || len(c.RefreshToken) > maxTokenChars || len(c.UserID) > maxIDChars || len(c.SessionID) > maxIDChars {
		return full()
	}
	if !validToken(c.AccessToken) || !validToken(c.RefreshToken) || !validID(c.UserID) || !validID(c.SessionID) || c.ExpiresAt <= 0 || c.RefreshExpiresAt < c.ExpiresAt {
		return corrupt()
	}
	return nil
}
func ascii(s string) bool {
	for i := range len(s) {
		if s[i] < 32 || s[i] > 126 {
			return false
		}
	}
	return true
}
func validToken(s string) bool {
	if len(s) != maxTokenChars {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func validID(s string) bool {
	if len(s) != maxIDChars {
		return false
	}
	for i := range len(s) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
			continue
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", rune(s[i])) {
			return false
		}
	}
	return true
}
func prune(s *Snapshot, now int64) {
	s.Attempts = slices.DeleteFunc(s.Attempts, func(a Attempt) bool {
		return a.Confirmed || now >= a.StartedAt && now-a.StartedAt >= attemptLifetimeMillis
	})
}

func transition(s *Snapshot, c Transition, now int64) (bool, error) {
	if s.Generation != c.ExpectedGeneration {
		return false, nil
	}
	if s.Generation == math.MaxInt64 {
		return false, full()
	}
	now = max(now, s.LastObservedAt)
	prune(s, now)
	switch c.Kind {
	case SaveAttempt:
		a := c.Attempt
		existing := -1
		for i, old := range s.Attempts {
			if !a.Confirmed && old.Screen == a.Screen && old.Sequence > a.Sequence {
				return false, nil
			}
			if old.ID == a.ID {
				if old.Screen != a.Screen || old.Email != a.Email || old.Sequence != a.Sequence {
					return false, corrupt()
				}
				a.StartedAt = old.StartedAt
				existing = i
			}
		}
		known := existing >= 0
		if known {
			s.Attempts = append(s.Attempts[:existing], s.Attempts[existing+1:]...)
		}

		if now < a.StartedAt || now-a.StartedAt >= attemptLifetimeMillis {
			return false, nil
		}
		if a.Confirmed && known {
			s.Attempts = slices.DeleteFunc(s.Attempts, func(pending Attempt) bool { return pending.Email == a.Email })
		} else {
			s.Attempts = append(s.Attempts, a)
		}
		if c.AuthTransition != 0 {
			index := slices.Index(s.AuthInFlight, c.AuthTransition)
			if index < 0 {
				return false, nil
			}
			s.AuthInFlight = slices.Delete(s.AuthInFlight, index, index+1)
		}
	case SetSession, CompleteRefresh:
		if c.Session == nil {
			return false, corrupt()
		}
		if c.Kind == CompleteRefresh && (!s.RefreshInFlight || len(s.AuthInFlight) != 0 || s.Session == nil || s.Session.UserID != c.Session.UserID || s.Session.SessionID != c.Session.SessionID) {
			return false, nil
		}
		if c.Kind == SetSession && (s.Session == nil || s.Session.UserID != c.Session.UserID || s.Session.SessionID != c.Session.SessionID) {
			if c.ResetAttempts || s.Session != nil && s.Session.UserID != c.Session.UserID {
				s.Attempts = nil
			}
			s.AuthGeneration++
			s.CachedReads = nil
		}
		s.Session = c.Session
		s.RefreshInFlight = false
		if c.Kind == SetSession {
			s.AuthInFlight = nil
		}
		if c.ConfirmedEmail != "" || len(c.ConsumedAttempts) > 0 {
			s.Attempts = slices.DeleteFunc(s.Attempts, func(a Attempt) bool {
				return a.Email == c.ConfirmedEmail || slices.Contains(c.ConsumedAttempts, a.ID)
			})
		}
	case BeginAuth:
		if s.Session == nil {
			return false, nil
		}
		s.AuthInFlight = append(s.AuthInFlight, s.Generation+1)
	case EndAuth:
		index := slices.Index(s.AuthInFlight, c.AuthTransition)
		if index < 0 {
			return false, nil
		}
		s.AuthInFlight = slices.Delete(s.AuthInFlight, index, index+1)
	case BeginRefresh:
		if s.Session == nil || len(s.AuthInFlight) != 0 || s.RefreshInFlight || s.Session.RefreshExpiresAt <= now {
			return false, nil
		}
		s.RefreshInFlight = true
	case AbortRefresh:
		if !s.RefreshInFlight {
			return false, nil
		}
		s.RefreshInFlight = false
	case Logout:
		var revocation *Revocation
		if c.RecordRevocation && s.RefreshInFlight && len(s.AuthInFlight) == 0 {
			revocation = &Revocation{AuthGeneration: s.AuthGeneration, State: RevocationPending}
		} else if s.Revocation != nil && s.Revocation.State == RevocationPending {
			revocation = s.Revocation
		}
		s.Session = nil
		s.AuthInFlight = nil
		s.Attempts = nil
		s.RefreshInFlight = false
		s.BlockingGeneration = s.Generation + 1
		s.AuthGeneration++
		s.CachedReads = nil
		s.Revocation = revocation
	case FinishRevocation:
		if c.Revocation == nil || c.Revocation.State == RevocationPending {
			return false, corrupt()
		}
		if s.Revocation == nil || s.Revocation.AuthGeneration != c.Revocation.AuthGeneration || s.Revocation.State != RevocationPending {
			return false, nil
		}
		completed := *c.Revocation
		s.Revocation = &completed
	default:
		return false, corrupt()
	}
	s.Generation++
	s.LastObservedAt = now
	prune(s, now)
	if err := validate(*s); err != nil {
		return false, err
	}
	return true, nil
}

func validateRevocation(r Revocation, authGeneration int64) error {
	if r.AuthGeneration <= 0 || r.AuthGeneration >= authGeneration {
		return corrupt()
	}
	switch r.State {
	case RevocationPending, RevocationRevoked:
		if r.ErrorKind != "" || r.ErrorCode != "" || r.ErrorMessage != "" || r.ErrorStatus != 0 || r.OutcomeUnknown {
			return corrupt()
		}
	case RevocationFailed:
		if r.ErrorKind != "operation" && r.ErrorKind != "client" {
			return corrupt()
		}
		if r.ErrorCode == "" || len(r.ErrorCode) > 64 || !ascii(r.ErrorCode) ||
			len(r.ErrorMessage) > 128 || !ascii(r.ErrorMessage) ||
			r.ErrorStatus < 0 || r.ErrorStatus > 599 {
			return corrupt()
		}
	default:
		return corrupt()
	}
	return nil
}
