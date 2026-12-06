//go:build darwin || linux

package device

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type pathEntry struct {
	parent  int
	name    string
	file    *os.File
	stat    unix.Stat_t
	private bool
	owned   bool
}
type location struct {
	entries     []pathEntry
	directory   *os.File
	lock        *os.File
	refreshLock *os.File
	path        string
}

func scopeLocation(base string, scope Scope) (*location, error) {
	base = deviceDirectoryPath(base)
	raw, err := json.Marshal(scope)
	if err != nil {
		return nil, corrupt()
	}
	key := sha256.Sum256(raw)
	return openLocation(base, filepath.Join("chickinfry", hex.EncodeToString(key[:]), "device.lock"))
}
func openLocation(base, relative string) (result *location, err error) {
	if !filepath.IsAbs(base) || filepath.Clean(base) == "/" {
		return nil, unavailable()
	}
	loc := &location{}
	defer func() {
		if err != nil {
			_ = loc.close()
		}
	}()
	root, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, unavailable()
	}
	loc.entries = append(loc.entries, pathEntry{file: os.NewFile(uintptr(root), "/")})
	directory := filepath.Join(base, filepath.Dir(relative))
	base = filepath.Clean(base)
	current := ""
	for _, part := range strings.Split(strings.TrimPrefix(directory, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return nil, unavailable()
		}
		parent := int(loc.entries[len(loc.entries)-1].file.Fd())
		current += "/" + part
		if e = unix.Mkdirat(parent, part, 0700); e == nil {
			if syncErr := loc.entries[len(loc.entries)-1].file.Sync(); syncErr != nil {
				return nil, unavailable()
			}
		} else if !errors.Is(e, unix.EEXIST) {
			return nil, unavailable()
		}
		fd, e := unix.Openat(parent, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, unavailable()
		}
		entry := pathEntry{parent: parent, name: part, file: os.NewFile(uintptr(fd), part), private: strings.HasPrefix(current, base+"/"), owned: current == base}
		loc.entries = append(loc.entries, entry)
		entryPtr := &loc.entries[len(loc.entries)-1]
		if e = unix.Fstat(fd, &entryPtr.stat); e != nil {
			return nil, fileError(e)
		}
		if !safeDirectory(entryPtr.stat, entry.private) || entry.private && !ownerOnlyACL(fd) ||
			entry.owned && (int(entryPtr.stat.Uid) != os.Geteuid() || entryPtr.stat.Mode&0022 != 0) {
			return nil, permission()
		}
	}
	loc.directory = loc.entries[len(loc.entries)-1].file
	if !localFilesystem(int(loc.directory.Fd())) {
		return nil, unavailable()
	}
	name := filepath.Base(relative)
	lockFile, e := openLockFile(int(loc.directory.Fd()), name)
	if e != nil {
		return nil, unavailable()
	}
	loc.lock = lockFile
	refreshFile, e := openLockFile(int(loc.directory.Fd()), "refresh.lock")
	if e != nil {
		return nil, unavailable()
	}
	loc.refreshLock = refreshFile
	loc.path = filepath.Join(directory, "device.json")
	if e = loc.verify(); e != nil {
		return nil, e
	}
	return loc, nil
}

func openLockFile(dirFd int, name string) (*os.File, error) {
	fd, e := unix.Openat(dirFd, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if errors.Is(e, unix.EEXIST) {
		fd, e = unix.Openat(dirFd, name, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	}
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), name), nil
}
func safeDirectory(st unix.Stat_t, private bool) bool {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	if private {
		return int(st.Uid) == os.Geteuid() && st.Mode&0o077 == 0
	}
	if int(st.Uid) != os.Geteuid() && st.Uid != 0 {
		return false
	}
	// System sticky directories may contain private roots used by the caller.
	return st.Mode&0022 == 0 || st.Uid == 0 && st.Mode&unix.S_ISVTX != 0
}
func safeFile(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && int(st.Uid) == os.Geteuid() && st.Mode&0o077 == 0 && st.Nlink == 1
}
func (loc *location) verify() error {
	for i := 1; i < len(loc.entries); i++ {
		entry := loc.entries[i]
		var st unix.Stat_t
		if unix.Fstatat(entry.parent, entry.name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			st.Dev != entry.stat.Dev || st.Ino != entry.stat.Ino || !safeDirectory(st, entry.private) ||
			entry.private && !ownerOnlyACL(int(entry.file.Fd())) ||
			entry.owned && (int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0) {
			return unavailable()
		}
	}
	for _, item := range []struct {
		name string
		file *os.File
	}{
		{"device.lock", loc.lock},
		{"refresh.lock", loc.refreshLock},
	} {
		var opened, entry unix.Stat_t
		if item.file == nil || unix.Fstat(int(item.file.Fd()), &opened) != nil ||
			unix.Fstatat(int(loc.directory.Fd()), item.name, &entry, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			!safeFile(opened) || !safeFile(entry) || !ownerOnlyACL(int(item.file.Fd())) || opened.Dev != entry.Dev || opened.Ino != entry.Ino {
			return permission()
		}
	}
	var data unix.Stat_t
	e := unix.Fstatat(int(loc.directory.Fd()), "device.json", &data, unix.AT_SYMLINK_NOFOLLOW)
	if e != nil && !errors.Is(e, unix.ENOENT) {
		return fileError(e)
	}
	if e == nil && !safeFile(data) {
		return permission()
	}
	return nil
}
func (loc *location) close() error {
	var first error
	if loc.refreshLock != nil {
		first = loc.refreshLock.Close()
	}
	if loc.lock != nil {
		if e := loc.lock.Close(); e != nil && first == nil {
			first = e
		}
	}
	for i := len(loc.entries) - 1; i >= 0; i-- {
		if e := loc.entries[i].file.Close(); e != nil && first == nil {
			first = e
		}
	}
	if first != nil {
		return permission()
	}
	return nil
}

func (loc *location) tryLock() (bool, error) {
	err := unix.Flock(int(loc.lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return true, nil
	}
	return false, err
}

func (loc *location) unlock() error {
	return unix.Flock(int(loc.lock.Fd()), unix.LOCK_UN)
}

func (loc *location) tryRefreshLock() (bool, error) {
	err := unix.Flock(int(loc.refreshLock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return true, nil
	}
	return false, err
}

func (loc *location) unlockRefresh() error {
	return unix.Flock(int(loc.refreshLock.Fd()), unix.LOCK_UN)
}

func (loc *location) openData() (*os.File, error) {
	fd, err := unix.Openat(int(loc.directory.Fd()), "device.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "device.json")
	if err := loc.verifyData(file); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func (loc *location) verifyData(file *os.File) error {
	var opened, current unix.Stat_t
	if unix.Fstat(int(file.Fd()), &opened) != nil || !safeFile(opened) ||
		unix.Fstatat(int(loc.directory.Fd()), "device.json", &current, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		current.Dev != opened.Dev || current.Ino != opened.Ino || !safeFile(current) || !ownerOnlyACL(int(file.Fd())) {
		return unavailable()
	}
	return nil
}

func (loc *location) createTemp(name string) (*os.File, error) {
	fd, err := unix.Openat(int(loc.directory.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	if !ownerOnlyACL(fd) {
		_ = file.Close()
		_ = loc.remove(name)
		return nil, permission()
	}
	return file, nil
}

func (loc *location) remove(name string) error {
	return unix.Unlinkat(int(loc.directory.Fd()), name, 0)
}

func (loc *location) replace(name string) (bool, error) {
	dir := int(loc.directory.Fd())
	if err := unix.Renameat(dir, name, dir, "device.json"); err != nil {
		return false, err
	}
	return true, loc.directory.Sync()
}

func isFull(err error) bool {
	return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT)
}
