//go:build darwin || linux || windows

package device

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

type fileStore struct {
	now      func() time.Time
	mu       sync.Mutex
	location *location
	scope    Scope
	blocked  error
}

// Open uses the private file store for the given application scope.
func Open(ctx context.Context, scope Scope, directory string) (Store, error) {
	if err := validate(Snapshot{Format: formatVersion, Scope: scope}); err != nil {
		return nil, err
	}
	if directory == "" {
		var err error
		directory, err = defaultDirectory()
		if err != nil {
			return nil, err
		}
	}
	if !filepath.IsAbs(directory) {
		return nil, unavailable()
	}
	loc, err := scopeLocation(directory, scope)
	if err != nil {
		return nil, err
	}
	return openFileStore(ctx, scope, loc)
}

func openFileStore(ctx context.Context, scope Scope, loc *location) (Store, error) {
	store := &fileStore{scope: scope, location: loc, now: time.Now}
	err := store.locked(ctx, func() error {
		_, err := store.load()
		if errors.Is(err, os.ErrNotExist) {
			return loc.write(Snapshot{Format: formatVersion, Scope: scope})
		}
		return err
	})
	if err != nil {
		_ = loc.close()
		return nil, err
	}
	return store, nil
}
func (s *fileStore) locked(ctx context.Context, operation func() error) (result error) {
	if s.blocked != nil {
		return s.blocked
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	timer := time.NewTicker(5 * time.Millisecond)
	defer timer.Stop()
	for {
		if ctx.Err() != nil {
			return unavailable()
		}
		busy, err := s.location.tryLock()
		if err != nil {
			return fileError(err)
		}
		if !busy {
			break
		}
		select {
		case <-ctx.Done():
			return unavailable()
		case <-timer.C:
		}
	}
	defer func() {
		if err := s.location.unlock(); err != nil && result == nil {
			result = fileError(err)
		}
	}()
	if err := s.location.verify(); err != nil {
		return err
	}
	result = operation()
	if code := errorCode(result); code == "device_storage_corrupt" || code == "device_storage_version_unsupported" {
		s.blocked = result
	}
	return result
}
func (s *fileStore) load() (Snapshot, error) {
	file, err := s.location.openData()
	if errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, os.ErrNotExist
	}
	if err != nil {
		return Snapshot{}, fileError(err)
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxStoreBytes+1))
	if err != nil {
		return Snapshot{}, fileError(err)
	}
	if len(raw) > maxStoreBytes || !utf8.Valid(raw) {
		return Snapshot{}, corrupt()
	}
	var header struct {
		Format         int
		AuthGeneration *int64
	}
	if json.Unmarshal(raw, &header) != nil {
		return Snapshot{}, corrupt()
	}
	if header.Format > formatVersion {
		return Snapshot{}, failure("device_storage_version_unsupported")
	}
	if header.AuthGeneration == nil {
		return Snapshot{}, corrupt()
	}
	var state Snapshot
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&state) != nil {
		return Snapshot{}, corrupt()
	}
	var tail any
	if err := decoder.Decode(&tail); !errors.Is(err, io.EOF) {
		return Snapshot{}, corrupt()
	}
	if state.Scope != s.scope {
		return Snapshot{}, corrupt()
	}
	if err = validate(state); err != nil {
		if errorCode(err) == "device_storage_version_unsupported" {
			return Snapshot{}, err
		}
		return Snapshot{}, corrupt()
	}
	if err := s.location.verifyData(file); err != nil {
		return Snapshot{}, err
	}
	return state, nil
}
func (loc *location) stage(state Snapshot) (name string, result error) {
	raw, err := json.Marshal(state)
	if err != nil {
		return "", corrupt()
	}
	if len(raw) > maxStoreBytes {
		return "", full()
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return "", unavailable()
	}
	name = ".device-" + hex.EncodeToString(random[:]) + ".tmp"
	file, err := loc.createTemp(name)
	if err != nil {
		return "", fileError(err)
	}
	defer func() {
		if result != nil {
			_ = file.Close()
			_ = loc.remove(name)
		}
	}()
	n, err := file.Write(raw)
	if err != nil {
		return name, fileError(err)
	}
	if n != len(raw) {
		return name, unavailable()
	}
	if err = file.Sync(); err != nil {
		return name, fileError(err)
	}
	if err = file.Close(); err != nil {
		return name, fileError(err)
	}
	return name, nil
}
func (loc *location) write(state Snapshot) error {
	name, err := loc.stage(state)
	if err != nil {
		return &Error{Code: errorCode(err), WriteFailure: true}
	}
	defer loc.remove(name)
	if err = loc.verify(); err != nil {
		return err
	}
	replaced, err := loc.replace(name)
	if err != nil {
		return &Error{Code: errorCode(fileError(err)), WriteFailure: true, CommitUnknown: replaced}
	}
	if err = loc.verify(); err != nil {
		return &Error{Code: errorCode(err), WriteFailure: true, CommitUnknown: true}
	}
	return nil
}
func (s *fileStore) Read(ctx context.Context) (state Snapshot, result error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result = s.locked(ctx, func() error {
		var err error
		state, err = s.load()
		if errors.Is(err, os.ErrNotExist) {
			return corrupt()
		}
		if err != nil {
			return err
		}
		now := s.now().UnixMilli()
		count := len(state.Attempts)
		if now < state.LastObservedAt {
			state.Attempts = nil
		} else {
			prune(&state, now)
		}
		if len(state.Attempts) != count {
			if state.Generation == math.MaxInt64 {
				return full()
			}
			state.Generation++
			state.LastObservedAt = max(now, state.LastObservedAt)
			return s.location.write(state)
		}
		return nil
	})
	if result != nil {
		return Snapshot{}, result
	}
	return state, nil
}
func (s *fileStore) Apply(ctx context.Context, change Transition) (state Snapshot, matched bool, result error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result = s.locked(ctx, func() error {
		var err error
		state, err = s.load()
		if errors.Is(err, os.ErrNotExist) {
			return corrupt()
		}
		if err != nil {
			return err
		}
		now := change.Now
		if now == 0 {
			now = s.now().UnixMilli()
		}
		matched, err = transition(&state, change, now)
		if err != nil || !matched {
			return err
		}
		return s.location.write(state)
	})
	if result != nil {
		return Snapshot{}, false, result
	}
	return state, matched, nil
}

func (s *fileStore) Cache(ctx context.Context, generation int64, user, session, key string, output json.RawMessage) (entry CachedResult, valid bool, result error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result = s.locked(ctx, func() error {
		state, err := s.load()
		if errors.Is(err, os.ErrNotExist) {
			return corrupt()
		}
		if err != nil {
			return err
		}
		if state.AuthGeneration != generation || state.Session == nil ||
			state.Session.UserID != user || state.Session.SessionID != session ||
			state.RefreshInFlight || len(state.AuthInFlight) != 0 {
			return nil
		}

		now := s.now().UnixMilli()
		last := max(state.LastObservedAt, state.CacheObservedAt)
		if output == nil {
			valid = now >= last && now < state.Session.ExpiresAt && now < state.Session.RefreshExpiresAt
			if valid {
				entry = state.CachedReads[key]
			}
			if now <= last {
				return nil
			}
			state.CacheObservedAt = now
		} else {
			if now <= 0 {
				return unavailable()
			}
			state.CacheObservedAt = max(last, now)
			entry = CachedResult{StoredAt: now, Output: output}
			if err := cacheWrite(&state, key, entry); err != nil {
				return err
			}
			valid = true
		}
		return s.location.write(state)
	})
	if result != nil {
		return CachedResult{}, false, result
	}
	return entry, valid, nil
}
func (s *fileStore) TryLockRefresh(ctx context.Context) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blocked != nil {
		return false, s.blocked
	}
	if ctx.Err() != nil {
		return false, unavailable()
	}
	if err := s.location.verify(); err != nil {
		return false, err
	}
	busy, err := s.location.tryRefreshLock()
	if err != nil {
		return false, fileError(err)
	}
	return !busy, nil
}

func (s *fileStore) UnlockRefresh() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.location.unlockRefresh(); err != nil {
		return fileError(err)
	}
	return nil
}

func (s *fileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blocked = unavailable()
	return s.location.close()
}
func fileError(err error) error {
	if failure, ok := errors.AsType[*Error](err); ok {
		return failure
	}
	if errors.Is(err, os.ErrPermission) {
		return permission()
	}
	if isFull(err) {
		return full()
	}
	return unavailable()
}
