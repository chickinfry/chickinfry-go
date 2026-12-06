package device

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
)

const cacheByteLimit = 2 << 20
const maxStoreBytes = maxBundleBytes + cacheByteLimit

// CachedResult is a validated operation result and its original write time.
type CachedResult struct {
	StoredAt int64
	Output   json.RawMessage
}

func validateCache(entries map[string]CachedResult, observed int64, session *Session) error {
	if observed < 0 || len(entries) > 0 && session == nil {
		return corrupt()
	}
	if len(entries) == 0 {
		return nil
	}
	for key, entry := range entries {
		decoded, err := hex.DecodeString(key)
		if len(decoded) != 32 || err != nil || entry.StoredAt <= 0 || entry.StoredAt > observed ||
			!json.Valid(entry.Output) || len(entry.Output) == 0 || entry.Output[0] != '{' {
			return corrupt()
		}
	}
	if size := cacheSize(entries); size > cacheByteLimit {
		return corrupt()
	}
	return nil
}

// cacheSize encodes the same fields as encoding/json, which compacts raw messages.
func cacheSize(entries map[string]CachedResult) int {
	raw, _ := json.Marshal(entries)
	return len(raw)
}

func cacheWrite(state *Snapshot, key string, entry CachedResult) error {
	if state.CachedReads == nil {
		state.CachedReads = make(map[string]CachedResult)
	}
	if cacheSize(map[string]CachedResult{key: entry}) > cacheByteLimit {
		return full()
	}
	state.CachedReads[key] = entry
	size := cacheSize(state.CachedReads)
	if size <= cacheByteLimit {
		return nil
	}
	older := make([]string, 0, len(state.CachedReads)-1)
	for candidate := range state.CachedReads {
		if candidate != key {
			older = append(older, candidate)
		}
	}
	slices.SortFunc(older, func(left, right string) int {
		a, b := state.CachedReads[left].StoredAt, state.CachedReads[right].StoredAt
		if a < b {
			return -1
		}
		if a > b {
			return 1
		}
		return strings.Compare(left, right)
	})
	for _, candidate := range older {
		size -= cacheSize(map[string]CachedResult{candidate: state.CachedReads[candidate]}) - 1
		delete(state.CachedReads, candidate)
		if size <= cacheByteLimit {
			break
		}
	}
	return nil
}
