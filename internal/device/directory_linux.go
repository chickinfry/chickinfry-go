//go:build linux

package device

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func defaultDirectory() (string, error) {
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return state, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", unavailable()
	}
	return filepath.Join(home, ".local", "state"), nil
}

func deviceDirectoryPath(path string) string { return path }

func ownerOnlyACL(int) bool { return true }

func localFilesystem(fd int) bool {
	var filesystem unix.Statfs_t
	if unix.Fstatfs(fd, &filesystem) != nil {
		return false
	}
	switch uint64(filesystem.Type) {
	case 0x6969, 0x517B, 0xFF534D42, 0xFE534D42, 0x73757245:
		return false
	}
	return true
}
