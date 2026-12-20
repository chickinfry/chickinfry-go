package chickinfry

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chickinfry/chickinfry-go/internal/device"
)

// Persist controls device persistence. Its zero value enables persistence.
// Disabled and Dir cannot be specified together.
type Persist struct {
	Disabled bool
	Dir      string
}

// Options configures an HTTP transport. A zero Timeout uses DefaultRequestTimeout.
type Options struct {
	Timeout time.Duration
	Persist Persist
}

// NewHTTPWithOptions enables lazy device persistence. Use the generated SDK
// constructor for application-scoped storage. Relative directories are resolved
// against the working directory at construction.
func NewHTTPWithOptions(origin string, options Options) (*HTTPTransport, error) {
	if options.Persist.Disabled && options.Persist.Dir != "" {
		return nil, errors.New("persist Disabled and Dir cannot be combined")
	}
	if options.Persist.Dir != "" {
		if strings.TrimSpace(options.Persist.Dir) == "" {
			return nil, &OperationError{Code: "device_storage_unavailable"}
		}
		absolute, err := filepath.Abs(options.Persist.Dir)
		if err != nil {
			return nil, &OperationError{Code: "device_storage_unavailable"}
		}
		options.Persist.Dir = absolute
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = DefaultRequestTimeout
	}
	transport, err := NewHTTPTransport(origin, WithTimeout(timeout))
	if err != nil {
		return nil, err
	}
	transport.persist = options.Persist
	if options.Persist.Disabled {
		transport.session = &MemoryStore{}
	} else {
		transport.device = &sessionDevice{scope: device.Scope{App: "default", Origin: transport.origin, Project: "default"}, directory: options.Persist.Dir}
	}
	return transport, nil
}

// WithDeviceScope binds a generated SDK to its application, project and deployment.
// An explicit bearer or caller-managed session store keeps ownership of authentication.
func (transport *HTTPTransport) WithDeviceScope(application, project, environment string) (*HTTPTransport, error) {
	for _, value := range []string{application, project, environment} {
		if value == "" || value != strings.TrimSpace(value) || len(value) > 256 {
			return nil, &ClientError{Code: CodeInvalidArgument, Message: "device scope requires an application, project and environment"}
		}
	}
	if transport.bearer != "" || transport.session != nil {
		return transport, nil
	}
	scope := device.Scope{App: application, Project: project, Origin: deviceOrigin(transport.origin), Environment: environment}
	if transport.device != nil && transport.device.scope == scope {
		return transport, nil
	}
	scoped := *transport
	scoped.device = &sessionDevice{scope: scope, directory: transport.persist.Dir}
	return &scoped, nil
}

func deviceOrigin(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Hostname() == "" {
		return origin
	}
	host := parsed.Hostname()
	address, zone, hasZone := strings.Cut(host, "%")
	host = strings.ToLower(address)
	if hasZone {
		host += "%" + zone
	}
	port := parsed.Port()
	if port != "" && !(parsed.Scheme == "https" && port == "443" || parsed.Scheme == "http" && port == "80") {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	parsed.Host = host
	return parsed.String()
}

type sessionDevice struct {
	mu                     sync.Mutex
	scope                  device.Scope
	directory              string
	memory                 *SessionCredentials
	memoryAuthGeneration   int64
	memoryAttempts         []device.Attempt
	attemptsAuthGeneration int64
	consumedAttempts       map[string]bool
	finishedSignup         map[int64]int64
	observedAuthGeneration int64
	blocked                error
}

type deviceRefreshScope struct {
	scope          device.Scope
	directory      string
	authGeneration int64
}

var deviceRefreshes refreshFlights

func (d *sessionDevice) refreshKey(generation int64, token string) refreshKey {
	return refreshKey{
		device: deviceRefreshScope{scope: d.scope, directory: d.directory, authGeneration: generation},
		token:  token,
	}
}

func storageError(err error) error {
	if failure, ok := errors.AsType[*device.Error](err); ok {
		return &OperationError{Code: failure.Code, cause: err}
	}
	return err
}
func (d *sessionDevice) open(ctx context.Context) (device.Store, error) {
	if d.blocked != nil {
		return nil, d.blocked
	}
	store, err := openDevice(ctx, d.scope, d.directory)
	return store, storageError(err)
}
func credentialsFromDevice(s *device.Session) SessionCredentials {
	return SessionCredentials{AccessToken: s.AccessToken, RefreshToken: s.RefreshToken, UserID: s.UserID, SessionID: s.SessionID, ExpiresAt: time.UnixMilli(s.ExpiresAt).UTC().Format(time.RFC3339Nano), RefreshExpiresAt: time.UnixMilli(s.RefreshExpiresAt).UTC().Format(time.RFC3339Nano)}
}
func credentialsForDevice(c SessionCredentials) (*device.Session, error) {
	if !validCredentials(c) {
		return nil, errors.New("invalid session credential")
	}
	access, err := time.Parse(time.RFC3339Nano, c.ExpiresAt)
	if err != nil {
		return nil, errors.New("invalid session expiry")
	}
	refresh, err := time.Parse(time.RFC3339Nano, c.RefreshExpiresAt)
	if err != nil {
		return nil, errors.New("invalid refresh expiry")
	}
	value := &device.Session{AccessToken: c.AccessToken, RefreshToken: c.RefreshToken, UserID: c.UserID, SessionID: c.SessionID, ExpiresAt: access.UnixMilli(), RefreshExpiresAt: refresh.UnixMilli()}
	if err := device.ValidateSession(value); err != nil {
		return nil, errors.New("invalid session credential")
	}
	return value, nil
}

const maxLocalCommitAttempts = 3

var errDeviceSessionBusy = &ClientError{Code: CodeUnauthenticated, Message: "device session has an unresolved authentication change"}

type authCommit struct {
	AuthGeneration int64
	UserID         string
	SessionID      string
	AttemptID      string
	AuthTransition int64
}
type sessionView struct {
	credentials    SessionCredentials
	authGeneration int64
	persistent     bool
}

func volatileStorageFailure(err error) bool {
	failure, ok := errors.AsType[*OperationError](storageError(err))
	return ok && (failure.Code == "device_storage_unavailable" || failure.Code == "device_storage_full")
}
func (d *sessionDevice) loadAuthState(ctx context.Context) (device.Snapshot, error) {
	store, err := d.open(ctx)
	if err != nil {
		return device.Snapshot{}, err
	}
	defer store.Close()
	state, err := store.Read(ctx)
	if err == nil {
		state, err = d.releaseFinishedSignups(ctx, store, state)
	}
	if err == nil {
		if state.AuthGeneration < d.observedAuthGeneration {
			return device.Snapshot{}, &OperationError{Code: "device_storage_corrupt"}
		}
		d.observedAuthGeneration = state.AuthGeneration
	}
	return state, storageError(err)
}
func (d *sessionDevice) releaseFinishedSignups(
	ctx context.Context, store device.Store, state device.Snapshot,
) (device.Snapshot, error) {
	for range maxLocalCommitAttempts {
		conflict := false
		for marker, generation := range d.finishedSignup {
			if generation != state.AuthGeneration || !slices.Contains(state.AuthInFlight, marker) {
				delete(d.finishedSignup, marker)
				continue
			}
			next, applied, err := store.Apply(ctx, device.Transition{
				Kind: device.EndAuth, ExpectedGeneration: state.Generation, AuthTransition: marker,
			})
			if err != nil {
				continue
			}
			if !applied {
				conflict = true
				state, err = store.Read(ctx)
				if err != nil {
					d.memory = nil
					if volatileStorageFailure(err) {
						return device.Snapshot{}, errDeviceSessionBusy
					}
					return device.Snapshot{}, err
				}
				break
			}
			delete(d.finishedSignup, marker)
			state = next
		}
		if !conflict {
			state.AuthInFlight = slices.DeleteFunc(slices.Clone(state.AuthInFlight), func(marker int64) bool {
				generation, ok := d.finishedSignup[marker]
				return ok && generation == state.AuthGeneration
			})
			return state, nil
		}
	}
	return device.Snapshot{}, errDeviceSessionBusy
}

func (d *sessionDevice) readView(ctx context.Context) (sessionView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.blocked != nil {
		return sessionView{}, d.blocked
	}
	state, err := d.loadAuthState(ctx)
	if err != nil {
		if d.memory != nil && volatileStorageFailure(err) {
			return sessionView{credentials: *d.memory, authGeneration: d.memoryAuthGeneration}, nil
		}
		return sessionView{}, err
	}
	if d.memory != nil {
		if state.AuthGeneration != d.memoryAuthGeneration {
			d.memory = nil
			return sessionView{authGeneration: state.AuthGeneration}, nil
		}
		return sessionView{credentials: *d.memory, authGeneration: d.memoryAuthGeneration}, nil
	}
	if state.RefreshInFlight || len(state.AuthInFlight) != 0 {
		return sessionView{}, errDeviceSessionBusy
	}
	view := sessionView{authGeneration: state.AuthGeneration}
	if state.Session != nil {
		view.credentials = credentialsFromDevice(state.Session)
		view.persistent = true
	}
	return view, nil
}
func (d *sessionDevice) read(ctx context.Context) (SessionCredentials, error) {
	view, err := d.readView(ctx)
	return view.credentials, err
}

// RecoverSignupAttempt restores the only valid pending attempt in device storage.
// It returns an empty ID when selection is ambiguous or no attempt remains.
func (transport *HTTPTransport) RecoverSignupAttempt(ctx context.Context) (string, error) {
	d := transport.device
	if d == nil || d.scope.Environment == "" {
		return "", &ClientError{Code: CodeUnimplemented, Message: "device signup storage is not attached"}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	state, err := d.loadAuthState(ctx)
	if err != nil {
		return "", err
	}
	attempts := d.pendingAttempts(state)
	if len(attempts) != 1 {
		return "", nil
	}
	return attempts[0].ID, nil
}

func (d *sessionDevice) pendingAttempts(state device.Snapshot) []device.Attempt {
	now := time.Now().UnixMilli()
	if d.attemptsAuthGeneration != state.AuthGeneration || now < state.LastObservedAt {
		d.memoryAttempts = nil
		d.consumedAttempts = nil
	}
	d.memoryAttempts = slices.DeleteFunc(d.memoryAttempts, func(attempt device.Attempt) bool {
		return now < attempt.StartedAt || now-attempt.StartedAt >= (24*time.Hour).Milliseconds()
	})
	d.pruneConsumedAttempts(state)
	attempts := slices.DeleteFunc(slices.Clone(state.Attempts), func(attempt device.Attempt) bool {
		return d.consumedAttempts[attempt.ID]
	})
	for _, memory := range d.memoryAttempts {
		if !slices.ContainsFunc(attempts, func(saved device.Attempt) bool { return saved.ID == memory.ID }) {
			attempts = append(attempts, memory)
		}
	}
	return attempts
}

func (d *sessionDevice) pruneConsumedAttempts(state device.Snapshot) {
	maps.DeleteFunc(d.consumedAttempts, func(id string, _ bool) bool {
		return !slices.ContainsFunc(state.Attempts, func(attempt device.Attempt) bool {
			return attempt.ID == id
		})
	})
}

func (d *sessionDevice) rememberFinishedSignup(expected authCommit) {
	if expected.AuthTransition == 0 {
		return
	}
	if d.finishedSignup == nil {
		d.finishedSignup = map[int64]int64{}
	}
	d.finishedSignup[expected.AuthTransition] = expected.AuthGeneration
}

func (d *sessionDevice) forgetMemorySignup(id string) {
	d.memoryAttempts = slices.DeleteFunc(d.memoryAttempts, func(item device.Attempt) bool {
		return item.ID == id
	})
}

func (transport *HTTPTransport) saveSignupAttempt(ctx context.Context, expected authCommit, attempt device.Attempt) error {
	d := transport.device
	d.mu.Lock()
	defer d.mu.Unlock()
	store, err := d.open(ctx)
	if err != nil {
		d.rememberFinishedSignup(expected)
		return err
	}
	defer store.Close()
	for range maxLocalCommitAttempts {
		state, err := store.Read(ctx)
		if err != nil {
			d.rememberFinishedSignup(expected)
			return storageError(err)
		}
		if state.AuthGeneration != expected.AuthGeneration || expected.AuthTransition != 0 && !slices.Contains(state.AuthInFlight, expected.AuthTransition) {
			return &ClientError{Code: CodeUnauthenticated, Message: "session changed"}
		}
		if d.memory != nil && d.memoryAuthGeneration == state.AuthGeneration &&
			(d.memory.SessionID != expected.SessionID || d.memory.UserID != expected.UserID) {
			d.rememberFinishedSignup(expected)
			_, _ = d.releaseFinishedSignups(ctx, store, state)
			return &ClientError{Code: CodeUnauthenticated, Message: "session changed"}
		}
		attempt.Sequence = state.Generation + 1
		kind := device.SaveAttempt
		index := slices.IndexFunc(state.Attempts, func(saved device.Attempt) bool { return saved.ID == attempt.ID })
		if index >= 0 {
			previous := state.Attempts[index]
			if previous.Email != attempt.Email {
				d.rememberFinishedSignup(expected)
				return &OperationError{Code: "device_storage_corrupt"}
			}
			attempt = previous
			d.forgetMemorySignup(attempt.ID)
			if expected.AuthTransition == 0 {
				return nil
			}
			kind = device.EndAuth
		} else if d.attemptsAuthGeneration == state.AuthGeneration {
			for _, previous := range d.memoryAttempts {
				if previous.ID == attempt.ID && previous.Email == attempt.Email {
					attempt.StartedAt = min(attempt.StartedAt, previous.StartedAt)
					break
				}
			}
		}
		_, applied, err := store.Apply(ctx, device.Transition{
			Kind: kind, ExpectedGeneration: state.Generation, Attempt: attempt, AuthTransition: expected.AuthTransition,
		})
		if volatileStorageFailure(err) {
			if failure, ok := errors.AsType[*device.Error](err); ok && failure.CommitUnknown {
				latest, readErr := store.Read(ctx)
				if readErr != nil {
					d.rememberFinishedSignup(expected)
					return storageError(readErr)
				}
				if latest.AuthGeneration != expected.AuthGeneration {
					return &ClientError{Code: CodeUnauthenticated, Message: "session changed"}
				}
				if slices.ContainsFunc(latest.Attempts, func(saved device.Attempt) bool {
					return saved.ID == attempt.ID && saved.Email == attempt.Email && saved.StartedAt == attempt.StartedAt
				}) && !slices.Contains(latest.AuthInFlight, expected.AuthTransition) {
					d.forgetMemorySignup(attempt.ID)
					return nil
				}
				state = latest
			}
			if expected.AuthTransition != 0 {
				if !slices.Contains(state.AuthInFlight, expected.AuthTransition) {
					return &ClientError{Code: CodeUnauthenticated, Message: "session changed"}
				}
				_, released, releaseErr := store.Apply(ctx, device.Transition{
					Kind: device.EndAuth, ExpectedGeneration: state.Generation,
					AuthTransition: expected.AuthTransition,
				})
				if volatileStorageFailure(releaseErr) {
					d.rememberFinishedSignup(expected)
				} else if releaseErr != nil {
					return storageError(releaseErr)
				} else if !released {
					continue
				}
			}
			if kind == device.EndAuth {
				return nil
			}
			d.pendingAttempts(state)
			d.attemptsAuthGeneration = state.AuthGeneration
			if !slices.ContainsFunc(d.memoryAttempts, func(saved device.Attempt) bool { return saved.ID == attempt.ID }) {
				d.memoryAttempts = append(d.memoryAttempts, attempt)
			}
			return nil
		}
		if err != nil || applied {
			if applied && err == nil {
				d.forgetMemorySignup(attempt.ID)
			} else {
				d.rememberFinishedSignup(expected)
			}
			return storageError(err)
		}
	}
	d.rememberFinishedSignup(expected)
	return &OperationError{Code: "device_storage_unavailable"}
}

// captureDeviceAuth guards the previous session before the RPC; definite failures
// release the authentication marker, while session successes call saveDeviceSession.
func (transport *HTTPTransport) captureDeviceAuth(ctx context.Context, attemptID string) (authCommit, error) {
	if transport.device == nil {
		expected := authCommit{AttemptID: attemptID}
		if transport.session != nil {
			credentials := transport.session.Credentials()
			expected.SessionID, expected.UserID = credentials.SessionID, credentials.UserID
		}
		return expected, nil
	}
	d := transport.device
	d.mu.Lock()
	defer d.mu.Unlock()
	store, err := d.open(ctx)
	if err != nil {
		return authCommit{}, err
	}
	defer store.Close()
	for range maxLocalCommitAttempts {
		state, err := store.Read(ctx)
		if err != nil {
			return authCommit{}, storageError(err)
		}
		if state.AuthGeneration < d.observedAuthGeneration {
			return authCommit{}, &OperationError{Code: "device_storage_corrupt"}
		}
		d.observedAuthGeneration = state.AuthGeneration
		expected := authCommit{AuthGeneration: state.AuthGeneration, AttemptID: attemptID}
		if state.Session != nil {
			expected.SessionID, expected.UserID = state.Session.SessionID, state.Session.UserID
		}
		if d.memory != nil {
			if d.memoryAuthGeneration == state.AuthGeneration {
				expected.SessionID, expected.UserID = d.memory.SessionID, d.memory.UserID
			} else {
				d.memory = nil
			}
		}
		if state.Session == nil {
			return expected, nil
		}
		written, applied, err := store.Apply(ctx, device.Transition{Kind: device.BeginAuth, ExpectedGeneration: state.Generation})
		if err != nil {
			return authCommit{}, &OperationError{Code: "device_storage_unavailable"}
		}
		if applied {
			expected.AuthTransition = written.Generation
			return expected, nil
		}
	}
	return authCommit{}, &OperationError{Code: "device_storage_unavailable"}
}
func (transport *HTTPTransport) finishDeviceAuth(ctx context.Context, expected authCommit, signupAccepted bool) (result error) {
	if transport.device == nil || expected.AuthTransition == 0 {
		return nil
	}
	d := transport.device
	d.mu.Lock()
	defer d.mu.Unlock()
	defer func() {
		if signupAccepted && volatileStorageFailure(result) {
			d.rememberFinishedSignup(expected)
			result = nil
		}
	}()
	store, err := d.open(ctx)
	if err != nil {
		return err
	}
	defer store.Close()
	for range maxLocalCommitAttempts {
		state, err := store.Read(ctx)
		if err != nil {
			return storageError(err)
		}
		if state.AuthGeneration != expected.AuthGeneration {
			return nil
		}
		if !slices.Contains(state.AuthInFlight, expected.AuthTransition) {
			return nil
		}
		_, applied, err := store.Apply(ctx, device.Transition{Kind: device.EndAuth, ExpectedGeneration: state.Generation, AuthTransition: expected.AuthTransition})
		if err != nil {
			return storageError(err)
		}
		if applied {
			return nil
		}
	}
	return &OperationError{Code: "device_storage_unavailable"}
}
func (d *sessionDevice) retainSession(credentials SessionCredentials, authGeneration int64) {
	d.memory = new(credentials)
	d.memoryAuthGeneration = authGeneration
}
func (d *sessionDevice) commitFailure(ctx context.Context, store device.Store, err error, credentials SessionCredentials, session *device.Session, before device.Snapshot) (bool, error) {
	failure, writable := errors.AsType[*device.Error](err)
	if !volatileStorageFailure(err) {
		return false, storageError(err)
	}
	latest, readErr := store.Read(ctx)
	if readErr == nil {
		d.observedAuthGeneration = max(d.observedAuthGeneration, latest.AuthGeneration)
		if latest.Session != nil && *latest.Session == *session && latest.Generation > before.Generation && !latest.RefreshInFlight && len(latest.AuthInFlight) == 0 {
			d.memory = nil
			return true, nil
		}
		if latest.AuthGeneration != before.AuthGeneration || (latest.Session == nil) != (before.Session == nil) || latest.Session != nil && *latest.Session != *before.Session {
			return false, nil
		}
	} else if !volatileStorageFailure(readErr) || writable && failure.CommitUnknown {
		return false, storageError(readErr)
	}
	if writable && failure.WriteFailure && d.blocked == nil {
		d.retainSession(credentials, before.AuthGeneration)
		return true, nil
	}
	return false, storageError(err)
}
func (d *sessionDevice) matchingAuthCommit(state device.Snapshot, expected authCommit, confirmedEmail string) (bool, string) {
	if state.AuthGeneration != expected.AuthGeneration {
		return false, ""
	}
	if expected.AttemptID == "" {
		return true, confirmedEmail
	}
	for _, attempt := range d.pendingAttempts(state) {
		if attempt.ID == expected.AttemptID {
			return true, attempt.Email
		}
	}
	return false, ""
}
func (d *sessionDevice) discardConsumedAttempt(ctx context.Context, store device.Store, expected authCommit) (bool, error) {
	if expected.AttemptID == "" {
		return false, nil
	}
	for range maxLocalCommitAttempts {
		state, err := store.Read(ctx)
		if err != nil {
			return false, nil
		}
		var consumed *device.Attempt
		for _, attempt := range state.Attempts {
			if attempt.ID == expected.AttemptID {
				consumed = new(attempt)
				break
			}
		}
		if consumed == nil {
			return false, nil
		}
		consumed.Confirmed = true
		_, applied, err := store.Apply(ctx, device.Transition{Kind: device.SaveAttempt, ExpectedGeneration: state.Generation, Attempt: *consumed})
		if err != nil {
			return false, nil
		}
		if applied {
			return false, nil
		}
	}
	return false, nil
}
func (d *sessionDevice) installDeviceSession(ctx context.Context, store device.Store, session *device.Session, credentials SessionCredentials, expected authCommit, confirmedEmail string) (bool, error) {
	for range maxLocalCommitAttempts {
		state, err := store.Read(ctx)
		if err == nil {
			d.observedAuthGeneration = max(d.observedAuthGeneration, state.AuthGeneration)
		}
		if err != nil {
			return false, storageError(err)
		}
		matches, email := d.matchingAuthCommit(state, expected, confirmedEmail)
		if !matches {
			return d.discardConsumedAttempt(ctx, store, expected)
		}
		d.pruneConsumedAttempts(state)
		written, applied, err := store.Apply(ctx, device.Transition{
			Kind: device.SetSession, ExpectedGeneration: state.Generation, Session: session,
			ConfirmedEmail: email, ResetAttempts: expected.UserID != "" && expected.UserID != session.UserID,
			ConsumedAttempts: slices.Sorted(maps.Keys(d.consumedAttempts)),
		})
		if err != nil {
			adopted, failure := d.commitFailure(ctx, store, err, credentials, session, state)
			if adopted {
				d.excludeConsumedAttempts(state, email, expected.UserID, session.UserID)
			}
			return adopted, failure
		}
		if applied {
			d.observedAuthGeneration = written.AuthGeneration
			d.memoryAttempts = slices.DeleteFunc(d.memoryAttempts, func(attempt device.Attempt) bool { return attempt.Email == email })
			d.memory = nil
			return true, nil
		}
	}
	state, err := store.Read(ctx)
	if err != nil {
		return false, storageError(err)
	}
	matches, email := d.matchingAuthCommit(state, expected, confirmedEmail)
	if !matches {
		return d.discardConsumedAttempt(ctx, store, expected)
	}
	d.excludeConsumedAttempts(state, email, expected.UserID, session.UserID)
	d.retainSession(credentials, expected.AuthGeneration)
	return true, nil
}
func (d *sessionDevice) excludeConsumedAttempts(state device.Snapshot, email, previousUser, userID string) {
	d.pendingAttempts(state)
	d.attemptsAuthGeneration = state.AuthGeneration
	if d.consumedAttempts == nil {
		d.consumedAttempts = map[string]bool{}
	}
	switching := previousUser != "" && previousUser != userID
	for _, attempt := range state.Attempts {
		if switching || attempt.Email == email {
			d.consumedAttempts[attempt.ID] = true
		}
	}
	d.memoryAttempts = slices.DeleteFunc(d.memoryAttempts, func(attempt device.Attempt) bool {
		return switching || attempt.Email == email
	})
}

func (transport *HTTPTransport) saveDeviceSession(ctx context.Context, credentials SessionCredentials, expected authCommit, confirmedEmail string) (bool, error) {
	if transport.device == nil {
		if memory, ok := transport.session.(*MemoryStore); ok {
			if !validCredentials(credentials) {
				return false, errors.New("invalid session credential")
			}
			memory.mu.Lock()
			defer memory.mu.Unlock()
			if memory.credentials.SessionID != expected.SessionID || memory.credentials.UserID != expected.UserID {
				return false, nil
			}
			memory.credentials = credentials
			memory.revision++
			return true, nil
		}
		return true, nil
	}
	d := transport.device
	d.mu.Lock()
	defer d.mu.Unlock()
	session, err := credentialsForDevice(credentials)
	if err != nil {
		return false, err
	}
	late := d.observedAuthGeneration > expected.AuthGeneration || d.memory != nil && (d.memory.SessionID != expected.SessionID || d.memory.UserID != expected.UserID)
	store, err := d.open(ctx)
	if err != nil {
		if late {
			return false, nil
		}
		return false, storageError(err)
	}
	defer store.Close()
	if late {
		return d.discardConsumedAttempt(ctx, store, expected)
	}
	return d.installDeviceSession(ctx, store, session, credentials, expected, confirmedEmail)
}

func acquireRefreshLock(ctx context.Context, store device.Store, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	lockCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		locked, err := store.TryLockRefresh(lockCtx)
		if err != nil {
			return storageError(err)
		}
		if locked {
			return nil
		}
		select {
		case <-lockCtx.Done():
			return &OperationError{Code: "device_storage_unavailable"}
		case <-ticker.C:
		}
	}
}

func revocationFromError(authGeneration int64, err error) device.Revocation {
	if remote, ok := errors.AsType[*OperationError](err); ok && remote.Code != "" {
		code := sanitizeASCII(remote.Code, 64)
		if code == "" {
			code = "operation_failed"
		}
		status := remote.Status
		if status < 0 || status > 599 {
			status = 0
		}
		return device.Revocation{
			AuthGeneration: authGeneration,
			State:          device.RevocationFailed,
			ErrorKind:      "operation",
			ErrorCode:      code,
			ErrorStatus:    status,
		}
	}
	if local, ok := errors.AsType[*ClientError](err); ok && local.Code != "" {
		code := sanitizeASCII(string(local.Code), 64)
		if code == "" {
			code = string(CodeInternal)
		}
		status := 0
		if local.Status != nil && *local.Status >= 0 && *local.Status <= 599 {
			status = *local.Status
		}
		return device.Revocation{
			AuthGeneration: authGeneration,
			State:          device.RevocationFailed,
			ErrorKind:      "client",
			ErrorCode:      code,
			ErrorMessage:   sanitizeASCII(local.Message, 128),
			ErrorStatus:    status,
			OutcomeUnknown: local.OutcomeUnknown,
		}
	}
	return device.Revocation{
		AuthGeneration: authGeneration,
		State:          device.RevocationFailed,
		ErrorKind:      "client",
		ErrorCode:      string(CodeInternal),
		ErrorMessage:   "sign-out failed",
		OutcomeUnknown: true,
	}
}

func errorFromRevocation(r device.Revocation) error {
	if r.ErrorKind == "operation" {
		return &OperationError{Code: r.ErrorCode, Status: r.ErrorStatus}
	}
	var status *int
	if r.ErrorStatus != 0 {
		value := r.ErrorStatus
		status = &value
	}
	return &ClientError{
		Code:           ClientErrorCode(r.ErrorCode),
		Message:        r.ErrorMessage,
		Status:         status,
		OutcomeUnknown: r.OutcomeUnknown,
	}
}

func sanitizeASCII(s string, limit int) string {
	var b strings.Builder
	for i := range len(s) {
		if b.Len() >= limit {
			break
		}
		if s[i] >= 32 && s[i] <= 126 {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func finishDeviceRevocation(ctx context.Context, store device.Store, outcome device.Revocation) error {
	for range maxLocalCommitAttempts {
		latest, err := store.Read(ctx)
		if err != nil {
			return storageError(err)
		}
		if latest.Revocation == nil || latest.Revocation.AuthGeneration != outcome.AuthGeneration ||
			latest.Revocation.State != device.RevocationPending {
			return nil
		}
		_, applied, err := store.Apply(ctx, device.Transition{
			Kind:               device.FinishRevocation,
			ExpectedGeneration: latest.Generation,
			Revocation:         &outcome,
		})
		if err != nil || applied {
			return storageError(err)
		}
	}
	return &OperationError{Code: "device_storage_unavailable"}
}

func (d *sessionDevice) revokePendingLogout(ctx context.Context, transport *HTTPTransport, store device.Store, claim device.Snapshot, rotated SessionCredentials) bool {
	latest, err := store.Read(ctx)
	if err != nil {
		return false
	}
	if latest.Revocation == nil || latest.Revocation.AuthGeneration != claim.AuthGeneration ||
		latest.Revocation.State != device.RevocationPending {
		return false
	}
	var out struct{}
	revokeErr := transport.invokeOnce(ctx, "auth.logout", struct{}{}, &out, rotated.AccessToken, nil, nil)
	outcome := device.Revocation{AuthGeneration: claim.AuthGeneration, State: device.RevocationRevoked}
	if revokeErr != nil {
		outcome = revocationFromError(claim.AuthGeneration, revokeErr)
	}
	_ = finishDeviceRevocation(ctx, store, outcome)
	return true
}

func (d *sessionDevice) markRevoked(ctx context.Context, authGeneration int64) {
	store, err := openDevice(ctx, d.scope, d.directory)
	if err != nil {
		return
	}
	defer store.Close()
	_ = finishDeviceRevocation(ctx, store, device.Revocation{
		AuthGeneration: authGeneration,
		State:          device.RevocationRevoked,
	})
}

func (d *sessionDevice) waitRevocation(ctx context.Context, authGeneration int64, fallbackErr error) error {
	if err := ctx.Err(); err != nil {
		failure := newTransportError(err)
		failure.OutcomeUnknown = true
		return failure
	}
	storeCtx := context.WithoutCancel(ctx)
	store, err := openDevice(storeCtx, d.scope, d.directory)
	if err != nil {
		return storageError(err)
	}
	defer store.Close()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			failure := newTransportError(err)
			failure.OutcomeUnknown = true
			return failure
		}
		state, err := store.Read(storeCtx)
		if err != nil {
			return storageError(err)
		}
		if done, outcome := revocationOutcome(state.Revocation, authGeneration, fallbackErr); done {
			return outcome
		}
		acquired, err := store.TryLockRefresh(storeCtx)
		if err != nil {
			return storageError(err)
		}
		if acquired {
			state, readErr := store.Read(storeCtx)
			_ = store.UnlockRefresh()
			if readErr != nil {
				return storageError(readErr)
			}
			if done, outcome := revocationOutcome(state.Revocation, authGeneration, fallbackErr); done {
				return outcome
			}
			_ = finishDeviceRevocation(storeCtx, store, revocationFromError(authGeneration, fallbackErr))
			return fallbackErr
		}
		select {
		case <-ctx.Done():
			failure := newTransportError(ctx.Err())
			failure.OutcomeUnknown = true
			return failure
		case <-ticker.C:
		}
	}
}

func revocationOutcome(rev *device.Revocation, authGeneration int64, fallbackErr error) (bool, error) {
	if rev == nil || rev.AuthGeneration != authGeneration {
		return true, fallbackErr
	}
	switch rev.State {
	case device.RevocationRevoked:
		return true, nil
	case device.RevocationFailed:
		return true, errorFromRevocation(*rev)
	default:
		return false, nil
	}
}

func (d *sessionDevice) refresh(ctx context.Context, transport *HTTPTransport, failed sessionView) (SessionCredentials, error) {
	d.mu.Lock()
	store, err := d.open(ctx)
	if err != nil {
		d.mu.Unlock()
		return SessionCredentials{}, err
	}
	defer store.Close()
	memoryOnly := d.memory != nil
	d.mu.Unlock()
	// An unpersisted login cannot safely claim a single-use refresh.
	if memoryOnly {
		return SessionCredentials{}, &OperationError{Code: "device_storage_unavailable"}
	}
	if err := acquireRefreshLock(ctx, store, transport.client.Timeout); err != nil {
		return SessionCredentials{}, err
	}
	defer func() { _ = store.UnlockRefresh() }()
	state, err := store.Read(ctx)
	if err != nil {
		return SessionCredentials{}, storageError(err)
	}
	if state.AuthGeneration != failed.authGeneration {
		return SessionCredentials{}, &ClientError{Code: CodeUnauthenticated, Message: "session changed during refresh"}
	}
	if state.Session == nil {
		return SessionCredentials{}, &OperationError{Code: "invalid_token", Status: 401}
	}
	current := credentialsFromDevice(state.Session)
	if current != failed.credentials {
		return current, nil
	}
	claim, matched, err := store.Apply(ctx, device.Transition{Kind: device.BeginRefresh, ExpectedGeneration: state.Generation})
	if err != nil {
		return SessionCredentials{}, storageError(err)
	}
	if !matched {
		return SessionCredentials{}, &OperationError{Code: "invalid_token", Status: 401}
	}
	var response refreshResponse
	if err = transport.invokeOnce(ctx, "auth.refresh", map[string]string{"refresh_token": current.RefreshToken}, &response, "", nil, nil); err != nil {
		if isUnauthorized(err) {
			joined := errors.Join(err, finishDeviceRefresh(ctx, store, claim, device.Logout))
			_ = finishDeviceRevocation(ctx, store, revocationFromError(claim.AuthGeneration, err))
			return SessionCredentials{}, joined
		}
		if local, ok := errors.AsType[*ClientError](err); ok && local.Status == nil && !local.OutcomeUnknown {
			joined := errors.Join(err, finishDeviceRefresh(ctx, store, claim, device.AbortRefresh))
			_ = finishDeviceRevocation(ctx, store, revocationFromError(claim.AuthGeneration, err))
			return SessionCredentials{}, joined
		}
		_ = finishDeviceRevocation(ctx, store, revocationFromError(claim.AuthGeneration, err))
		return SessionCredentials{}, err
	}
	rotated := SessionCredentials(response)
	next, err := credentialsForDevice(rotated)
	if err != nil {
		_ = finishDeviceRevocation(ctx, store, revocationFromError(claim.AuthGeneration, err))
		return SessionCredentials{}, err
	}
	if !sameSession(current, rotated) {
		mismatch := &ClientError{Code: CodeInternal, Message: "invalid operation response", OutcomeUnknown: true}
		_ = finishDeviceRevocation(ctx, store, revocationFromError(claim.AuthGeneration, mismatch))
		return SessionCredentials{}, mismatch
	}
	d.mu.Lock()
	// A logout that cleared this generation may still use the validated rotation to revoke it.
	if d.blocked != nil || d.memory != nil || d.observedAuthGeneration > state.AuthGeneration {
		d.mu.Unlock()
		if d.revokePendingLogout(ctx, transport, store, claim, rotated) {
			return SessionCredentials{}, errors.New("session changed during refresh")
		}
		return rotated, errors.New("session changed during refresh")
	}
	_, err = d.completeDeviceRefresh(ctx, store, claim, next, rotated)
	d.mu.Unlock()
	if err != nil {
		if d.revokePendingLogout(ctx, transport, store, claim, rotated) {
			return SessionCredentials{}, err
		}
		return rotated, err
	}
	return rotated, nil
}

func finishDeviceRefresh(ctx context.Context, store device.Store, claim device.Snapshot, kind device.Kind) error {
	for range maxLocalCommitAttempts {
		latest, err := store.Read(ctx)
		if err != nil {
			return storageError(err)
		}
		if latest.AuthGeneration != claim.AuthGeneration || latest.Session == nil ||
			*latest.Session != *claim.Session || !latest.RefreshInFlight || len(latest.AuthInFlight) != 0 {
			return nil
		}
		_, applied, err := store.Apply(ctx, device.Transition{Kind: kind, ExpectedGeneration: latest.Generation})
		if err != nil || applied {
			return storageError(err)
		}
	}
	return &OperationError{Code: "device_storage_unavailable"}
}

func (d *sessionDevice) completeDeviceRefresh(ctx context.Context, store device.Store, claim device.Snapshot, next *device.Session, credentials SessionCredentials) (SessionCredentials, error) {
	for range maxLocalCommitAttempts {
		latest, err := store.Read(ctx)
		if err != nil {
			return SessionCredentials{}, storageError(err)
		}
		if latest.AuthGeneration != claim.AuthGeneration || latest.Session == nil || *latest.Session != *claim.Session || !latest.RefreshInFlight || len(latest.AuthInFlight) != 0 {
			return SessionCredentials{}, errors.New("session changed during refresh")
		}
		_, matched, err := store.Apply(ctx, device.Transition{Kind: device.CompleteRefresh, ExpectedGeneration: latest.Generation, Session: next})
		if err != nil {
			accepted, failure := d.commitFailure(ctx, store, err, credentials, next, latest)
			if accepted {
				return credentials, nil
			}
			if failure != nil {
				return SessionCredentials{}, failure
			}
			return SessionCredentials{}, errors.New("session changed during refresh")
		}
		if matched {
			return credentials, nil
		}
	}
	latest, err := store.Read(ctx)
	if err != nil {
		return SessionCredentials{}, storageError(err)
	}
	if latest.AuthGeneration != claim.AuthGeneration || latest.Session == nil || *latest.Session != *claim.Session || !latest.RefreshInFlight || len(latest.AuthInFlight) != 0 {
		return SessionCredentials{}, errors.New("session changed during refresh")
	}
	d.retainSession(credentials, latest.AuthGeneration)
	return credentials, nil
}

func (d *sessionDevice) logout(ctx context.Context) (credentials SessionCredentials, flight *refreshFlight, pendingAuthGen int64, result error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer func() {
		d.memory = nil
		d.memoryAttempts = nil
		d.consumedAttempts = nil
		d.finishedSignup = nil
		d.blocked = result
	}()
	store, err := openDevice(ctx, d.scope, d.directory)
	if err != nil {
		if d.memory != nil {
			credentials = *d.memory
		}
		return credentials, nil, 0, storageError(err)
	}
	defer store.Close()
	var generation int64
	for i := range maxLocalCommitAttempts {
		state, err := store.Read(ctx)
		if err != nil {
			return credentials, nil, 0, storageError(err)
		}
		if i == 0 {
			generation = state.AuthGeneration
		} else if state.AuthGeneration != generation {
			return credentials, nil, 0, &ClientError{Code: CodeUnauthenticated, Message: "session changed during sign-out"}
		}
		flight = nil
		recordRevocation := false
		if d.memory != nil && d.memoryAuthGeneration == generation {
			credentials = *d.memory
			credentials.RefreshToken = ""
		} else if state.Session != nil {
			credentials = credentialsFromDevice(state.Session)
			if state.RefreshInFlight && len(state.AuthInFlight) == 0 && generation >= d.observedAuthGeneration {
				key := d.refreshKey(generation, credentials.RefreshToken)
				deviceRefreshes.mu.Lock()
				flight = deviceRefreshes.flights[key]
				deviceRefreshes.mu.Unlock()
				recordRevocation = flight == nil
			}
			// Transfer the refresh credential only from an unclaimed, current device session.
			if state.RefreshInFlight || len(state.AuthInFlight) != 0 || generation < d.observedAuthGeneration ||
				state.Session.RefreshExpiresAt <= max(time.Now().UnixMilli(), state.LastObservedAt) {
				credentials.RefreshToken = ""
			}
		}
		written, matched, err := store.Apply(ctx, device.Transition{
			Kind:               device.Logout,
			ExpectedGeneration: state.Generation,
			RecordRevocation:   recordRevocation,
		})
		if err != nil {
			return credentials, nil, 0, storageError(err)
		}
		if matched {
			d.observedAuthGeneration = written.AuthGeneration
			if recordRevocation {
				return credentials, nil, generation, nil
			}
			return credentials, flight, 0, nil
		}
	}
	return credentials, nil, 0, &OperationError{Code: "device_storage_unavailable"}
}

func (transport *HTTPTransport) refreshDevice(ctx context.Context, failed sessionView) (SessionCredentials, error) {
	key := transport.device.refreshKey(failed.authGeneration, failed.credentials.RefreshToken)
	_, err := deviceRefreshes.Do(ctx, key, func() (SessionCredentials, error) {
		return transport.device.refresh(context.WithoutCancel(ctx), transport, failed)
	})
	if err != nil {
		return SessionCredentials{}, err
	}
	latest, err := transport.device.readView(ctx)
	if err != nil {
		return SessionCredentials{}, err
	}
	if latest.authGeneration != failed.authGeneration || latest.credentials.UserID != failed.credentials.UserID || latest.credentials.SessionID != failed.credentials.SessionID {
		return SessionCredentials{}, errors.New("session changed during request")
	}
	return latest.credentials, nil
}
func (transport *HTTPTransport) invokeDevice(ctx context.Context, operation string, input, output any, public bool) error {
	if operation == "auth.logout" {
		credentials, flight, pendingAuthGen, localErr := transport.device.logout(context.WithoutCancel(ctx))
		if localErr != nil && credentials.AccessToken == "" {
			return localErr
		}
		remoteErr := transport.invokeOnce(ctx, operation, input, output, credentials.AccessToken, nil, nil)
		if localErr == nil && remoteErr == nil && pendingAuthGen != 0 {
			transport.device.markRevoked(context.WithoutCancel(ctx), pendingAuthGen)
			return nil
		}
		if localErr != nil || !isInvalidToken(remoteErr) {
			return errors.Join(localErr, remoteErr)
		}
		var rotated SessionCredentials
		switch {
		case flight != nil:
			var err error
			rotated, err = flight.wait(ctx)
			if rotated == (SessionCredentials{}) && err != nil {
				return err
			}
		case pendingAuthGen != 0:
			return transport.device.waitRevocation(ctx, pendingAuthGen, remoteErr)
		case credentials.RefreshToken != "":
			var response refreshResponse
			if err := transport.invokeOnce(ctx, "auth.refresh", map[string]string{"refresh_token": credentials.RefreshToken}, &response, "", nil, nil); err != nil {
				return err
			}
			rotated = SessionCredentials(response)
		default:
			return remoteErr
		}
		if !sameSession(credentials, rotated) {
			return &ClientError{Code: CodeInternal, Message: "invalid operation response", OutcomeUnknown: true}
		}
		return transport.invokeOnce(ctx, operation, input, output, rotated.AccessToken, nil, nil)
	}

	view, err := transport.device.readView(ctx)
	if err != nil {
		if public && errors.Is(err, errDeviceSessionBusy) && !strings.HasPrefix(operation, "auth.") {
			return transport.invokeOnce(ctx, operation, input, output, "", nil, nil)
		}
		return err
	}
	credentials := view.credentials
	if operation == "auth.refresh" {
		raw, err := json.Marshal(input)
		if err != nil || len(raw) > 4<<20 {
			return errors.New("invalid operation request")
		}
		var request map[string]json.RawMessage
		if json.Unmarshal(raw, &request) != nil || len(request) != 1 {
			return errors.New("invalid operation request")
		}
		var token string
		if json.Unmarshal(request["refresh_token"], &token) != nil || token == "" || token != credentials.RefreshToken {
			return errors.New("refresh credential does not match device session")
		}
		credentials, err = transport.refreshDevice(ctx, view)
		if err != nil {
			return err
		}
		if output == nil {
			return nil
		}
		raw, err = json.Marshal(refreshResponse(credentials))
		if err != nil || json.Unmarshal(raw, output) != nil {
			return errors.New("invalid operation output")
		}
		return nil
	}
	if credentials.AccessToken == "" && !public && transport.device.scope.Environment != "" {
		return &ClientError{Code: CodeUnauthenticated, Message: "session is required"}
	}
	var adopt func([]byte, int) error
	var expected authCommit
	if public {
		switch operation {
		case "auth.signin", "auth.identity", "auth.verify_email", "auth.signup":
			var authInput struct {
				Email   string `json:"email"`
				Attempt string `json:"attempt"`
			}
			wire, encodeErr := json.Marshal(input)
			if encodeErr != nil || json.Unmarshal(wire, &authInput) != nil {
				return &ClientError{Code: CodeInvalidArgument, Message: "invalid operation request"}
			}
			expected, err = transport.captureDeviceAuth(ctx, "")
			if err != nil {
				return err
			}
			if expected.AuthGeneration != view.authGeneration || expected.SessionID != view.credentials.SessionID {
				failure := &ClientError{Code: CodeUnauthenticated, Message: "session changed"}
				return errors.Join(failure, transport.finishDeviceAuth(context.WithoutCancel(ctx), expected, false))
			}
			started := time.Now().UnixMilli()
			adopt = func(data []byte, status int) error {
				var response refreshResponse
				decodeErr := json.Unmarshal(data, &response)
				next := SessionCredentials(response)
				if decodeErr == nil && operation == "auth.signup" && next == (SessionCredentials{}) {
					var signup struct {
						Accepted bool   `json:"accepted"`
						Attempt  string `json:"attempt"`
					}
					accepted := json.Unmarshal(data, &signup) == nil && signup.Accepted && signup.Attempt != ""
					if accepted && transport.device.scope.Environment != "" && authInput.Email != "" {
						return transport.saveSignupAttempt(context.WithoutCancel(ctx), expected, device.Attempt{
							ID: signup.Attempt, Screen: "default", Email: authInput.Email, StartedAt: started,
						})
					}
					return transport.finishDeviceAuth(context.WithoutCancel(ctx), expected, accepted)
				}
				if decodeErr != nil || !validCredentials(next) {
					return &ClientError{Code: CodeInternal, Message: "invalid operation response", Status: new(status), OutcomeUnknown: true}
				}
				confirmedEmail := ""
				if operation == "auth.verify_email" {
					confirmedEmail = authInput.Email
					if authInput.Attempt != "" {
						confirmedEmail, err = transport.device.attemptEmail(context.WithoutCancel(ctx), authInput.Attempt)
						if err != nil {
							return err
						}
					}
				}
				accepted, err := transport.saveDeviceSession(context.WithoutCancel(ctx), next, expected, confirmedEmail)
				if err == nil && !accepted {
					return &ClientError{Code: CodeUnauthenticated, Message: "session changed"}
				}
				return err
			}
		}
	}
	if adopt == nil {
		err, _ := transport.invokeDeviceOperation(ctx, operation, input, output, view)
		return err
	}
	err = transport.invokeOnce(ctx, operation, input, output, credentials.AccessToken, nil, adopt)
	if remote, ok := errors.AsType[*OperationError](err); ok && remote.Status >= 400 && remote.Status < 500 {
		return errors.Join(err, transport.finishDeviceAuth(context.WithoutCancel(ctx), expected, false))
	}
	if local, ok := errors.AsType[*ClientError](err); ok && !local.OutcomeUnknown {
		return errors.Join(err, transport.finishDeviceAuth(context.WithoutCancel(ctx), expected, false))
	}
	return err
}

func (d *sessionDevice) attemptEmail(ctx context.Context, id string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	state, err := d.loadAuthState(ctx)
	if err != nil {
		return "", err
	}
	for _, attempt := range d.pendingAttempts(state) {
		if attempt.ID == id {
			return attempt.Email, nil
		}
	}
	return "", err
}

func (transport *HTTPTransport) invokeDeviceOperation(ctx context.Context, operation string, input, output any, view sessionView) (err error, mayFallback bool) {
	err = transport.invokeOnce(ctx, operation, input, output, view.credentials.AccessToken, nil, nil)
	if view.credentials.AccessToken == "" || !isInvalidToken(err) {
		return err, true
	}
	credentials, err := transport.refreshDevice(ctx, view)
	if err != nil {
		return err, false
	}
	return transport.invokeOnce(ctx, operation, input, output, credentials.AccessToken, nil, nil), false
}
