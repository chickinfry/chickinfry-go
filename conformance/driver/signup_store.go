package driver

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chickinfry/chickinfry-go/internal/device"
)

func (s *server) signupStore(req request, a args) *Error {
	binding := s.clients[a.ClientRef]
	if binding == nil || binding.deviceDir == "" || a.CaseID != "C-11" {
		return failure("driver", "invalid_reference")
	}
	store, err := device.Open(s.ctx, device.Scope{
		App: "conformance", Project: "conformance", Origin: binding.deviceOrigin, Environment: "default",
	}, binding.deviceDir)
	if err != nil {
		return normalize(err)
	}
	state, err := store.Read(s.ctx)
	_ = store.Close()
	if err != nil {
		return normalize(err)
	}
	if req.Command == "signup.store.expire" {
		if len(state.Attempts) != 1 || ageSignupFixture(binding.deviceDir) != nil {
			return failure("driver", "driver_failed")
		}
	}
	s.reply(req.ID, map[string]int{"attempts": len(state.Attempts)}, nil)
	return nil
}

// The isolated fixture adjusts its recorded start time between requests. The
// driver's next process still uses the production's expiry and delete path.
func ageSignupFixture(dir string) error {
	var path string
	err := filepath.WalkDir(dir, func(current string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".json") {
			if path != "" {
				return os.ErrInvalid
			}
			path = current
		}
		return nil
	})
	if err != nil {
		return err
	}
	if path == "" {
		return os.ErrNotExist
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(data, &envelope); err != nil {
		return err
	}
	var attempts []device.Attempt
	if err := json.Unmarshal(envelope["Attempts"], &attempts); err != nil {
		return err
	}
	if len(attempts) != 1 {
		return os.ErrInvalid
	}
	attempts[0].StartedAt -= (24 * time.Hour).Milliseconds()
	envelope["Attempts"], err = json.Marshal(attempts)
	if err != nil {
		return err
	}
	data, err = json.Marshal(envelope)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
