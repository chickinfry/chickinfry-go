//go:build darwin

package device

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func defaultDirectory() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", unavailable()
	}
	return filepath.Join(home, "Library", "Application Support"), nil
}

func deviceDirectoryPath(path string) string {
	for _, alias := range []string{"/var", "/tmp"} {
		if path == alias || strings.HasPrefix(path, alias+"/") {
			if target, err := os.Readlink(alias); err == nil && target == "private"+alias {
				return "/private" + path
			}
		}
	}
	return path
}

func localFilesystem(fd int) bool {
	var filesystem unix.Statfs_t
	return unix.Fstatfs(fd, &filesystem) == nil &&
		filesystem.Flags&(unix.MNT_LOCAL|unix.MNT_IGNORE_OWNERSHIP) == unix.MNT_LOCAL
}

func ownerOnlyACL(fd int) bool {
	// Read the descriptor-bound attribute header. A returned ACL can grant
	// access beyond the POSIX mode, so any such ACL is unsuitable here.
	attributes := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_RETURNED_ATTRS | unix.ATTR_CMN_EXTENDED_SECURITY}
	var header [6]uint32
	_, _, err := syscall.Syscall6(syscall.SYS_FGETATTRLIST, uintptr(fd), uintptr(unsafe.Pointer(&attributes)),
		uintptr(unsafe.Pointer(&header)), unsafe.Sizeof(header), unix.FSOPT_REPORT_FULLSIZE, 0)
	return err == 0 && header[0] >= uint32(unsafe.Sizeof(header)) &&
		header[1]&unix.ATTR_CMN_EXTENDED_SECURITY == 0
}
