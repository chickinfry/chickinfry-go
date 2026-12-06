package device

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type location struct {
	directories []windows.Handle
	lock        *os.File
	refreshLock *os.File
	path        string
	user        *windows.SID
	attributes  windows.SecurityAttributes
}

func scopeLocation(base string, scope Scope) (result *location, err error) {
	base = filepath.Clean(base)
	volume := filepath.VolumeName(base)
	if len(volume) != 2 || volume[1] != ':' || len(base) <= 3 {
		return nil, unavailable()
	}
	root := volume + `\`
	rootName, err := windows.UTF16PtrFromString(root)
	var flags uint32
	if err != nil || windows.GetDriveType(rootName) != windows.DRIVE_FIXED ||
		windows.GetVolumeInformation(rootName, nil, 0, nil, nil, &flags, nil, 0) != nil ||
		flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return nil, fmt.Errorf("validate local volume: %w", unavailable())
	}

	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read current owner: %w", unavailable())
	}
	user := token.User.Sid
	descriptor, err := windows.SecurityDescriptorFromString("O:" + user.String() + "D:P(A;;FA;;;" + user.String() + ")")
	if err != nil {
		return nil, fmt.Errorf("prepare private permissions: %w", unavailable())
	}
	loc := &location{user: user, attributes: windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}}
	defer func() {
		if err != nil {
			_ = loc.close()
		}
	}()
	raw, err := json.Marshal(scope)
	if err != nil {
		return nil, corrupt()
	}
	key := sha256.Sum256(raw)
	dir := filepath.Join(base, "chickinfry", hex.EncodeToString(key[:]))
	loc.path = filepath.Join(dir, "device.json")
	current := root
	if err = loc.pinDirectory(root, false, false, false); err != nil {
		return nil, fmt.Errorf("validate volume root: %w", err)
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(dir, root), `\`) {
		current = filepath.Join(current, part)
		private := len(current) > len(base)
		if err = loc.pinDirectory(current, true, private, strings.EqualFold(current, base)); err != nil {
			return nil, fmt.Errorf("validate store path component %d: %w", len(loc.directories), err)
		}
	}

	handle, err := openWindowsFile(filepath.Join(dir, "device.lock"), windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.OPEN_ALWAYS, &loc.attributes)
	if err != nil {
		return nil, fmt.Errorf("open device lock: %w", fileError(err))
	}
	loc.lock = os.NewFile(uintptr(handle), "device.lock")
	if err = loc.checkFile(handle); err != nil {
		return nil, fmt.Errorf("validate device lock: %w", err)
	}
	refreshHandle, err := openWindowsFile(filepath.Join(dir, "refresh.lock"), windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.OPEN_ALWAYS, &loc.attributes)
	if err != nil {
		return nil, fmt.Errorf("open refresh lock: %w", fileError(err))
	}
	loc.refreshLock = os.NewFile(uintptr(refreshHandle), "refresh.lock")
	if err = loc.checkFile(refreshHandle); err != nil {
		return nil, fmt.Errorf("validate refresh lock: %w", err)
	}
	return loc, nil
}

func (loc *location) pinDirectory(path string, create, private, owned bool) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return permission()
	}
	if create {
		err = windows.CreateDirectory(name, &loc.attributes)
		if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return fmt.Errorf("create directory: %w", fileError(err))
		}
	}
	handle, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fmt.Errorf("open directory: %w", fileError(err))
	}
	loc.directories = append(loc.directories, handle)
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(handle, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return fmt.Errorf("verify directory attributes: %w", unavailable())
	}
	return loc.checkACL(handle, private, owned)
}

func (loc *location) checkACL(handle windows.Handle, private, owned bool) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read security descriptor: %w", fileError(err))
	}
	owner, _, err := sd.Owner()
	if err != nil || !owner.Equals(loc.user) && (private || owned || !windowsSystemOwner(owner)) {
		return fmt.Errorf("verify descriptor owner: %w", permission())
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("read access control list: %w", permission())
	}
	control, _, err := sd.Control()
	if err != nil || private && control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("verify protected access control list: %w", permission())
	}
	const deleteChild = 0x40 // FILE_DELETE_CHILD
	const modify = windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
		deleteChild | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return fmt.Errorf("read access control entry: %w", permission())
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if sid.Equals(loc.user) {
				continue
			}
			if !private && (windowsSystemOwner(sid) || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Mask&modify == 0) {
				continue
			}
		}
		return fmt.Errorf("verify access control entry type %d mask %#x: %w", ace.Header.AceType, ace.Mask, permission())
	}
	return nil
}

func windowsSystemOwner(sid *windows.SID) bool {
	// TrustedInstaller owns some protected Windows filesystem roots.
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		sid.String() == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
}

func openWindowsFile(path string, access, disposition uint32, attributes *windows.SecurityAttributes) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(name, access|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		attributes, disposition, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func (loc *location) checkFile(handle windows.Handle) error {
	var info windows.ByHandleFileInformation
	kind, err := windows.GetFileType(handle)
	if err != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetFileInformationByHandle(handle, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return fmt.Errorf("verify file attributes: %w", permission())
	}
	return loc.checkACL(handle, true, true)
}

func (loc *location) verify() error {
	if err := loc.checkFile(windows.Handle(loc.lock.Fd())); err != nil {
		return fmt.Errorf("verify device lock: %w", err)
	}
	if err := loc.checkFile(windows.Handle(loc.refreshLock.Fd())); err != nil {
		return fmt.Errorf("verify refresh lock: %w", err)
	}
	file, err := loc.openData()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fileError(err)
	}
	return file.Close()
}

func (loc *location) openData() (*os.File, error) {
	handle, err := openWindowsFile(loc.path, windows.GENERIC_READ, windows.OPEN_EXISTING, nil)
	if err != nil {
		return nil, err
	}
	if err := loc.checkFile(handle); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("verify stored data: %w", err)
	}
	return os.NewFile(uintptr(handle), loc.path), nil
}

func (loc *location) verifyData(file *os.File) error {
	return loc.checkFile(windows.Handle(file.Fd()))
}

func (loc *location) tryLock() (bool, error) {
	err := windows.LockFileEx(windows.Handle(loc.lock.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return true, nil
	}
	return false, err
}

func (loc *location) unlock() error {
	return windows.UnlockFileEx(windows.Handle(loc.lock.Fd()), 0, 1, 0, &windows.Overlapped{})
}

func (loc *location) tryRefreshLock() (bool, error) {
	err := windows.LockFileEx(windows.Handle(loc.refreshLock.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return true, nil
	}
	return false, err
}

func (loc *location) unlockRefresh() error {
	return windows.UnlockFileEx(windows.Handle(loc.refreshLock.Fd()), 0, 1, 0, &windows.Overlapped{})
}

func (loc *location) createTemp(name string) (*os.File, error) {
	path := filepath.Join(filepath.Dir(loc.path), name)
	handle, err := openWindowsFile(path, windows.GENERIC_WRITE, windows.CREATE_NEW, &loc.attributes)
	if err != nil {
		return nil, err
	}
	if err := loc.checkFile(handle); err != nil {
		_ = windows.CloseHandle(handle)
		_ = os.Remove(path)
		return nil, fmt.Errorf("verify staged data file: %w", err)
	}
	return os.NewFile(uintptr(handle), path), nil
}

func (loc *location) remove(name string) error {
	return os.Remove(filepath.Join(filepath.Dir(loc.path), name))
}

func (loc *location) replace(name string) (bool, error) {
	source, err := windows.UTF16PtrFromString(filepath.Join(filepath.Dir(loc.path), name))
	if err != nil {
		return false, err
	}
	target, err := windows.UTF16PtrFromString(loc.path)
	if err != nil {
		return false, err
	}
	err = windows.MoveFileEx(source, target, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
	// Verify the resulting file even when Windows reports an uncertain replacement.
	return true, err
}

func (loc *location) close() error {
	var err error
	if loc.refreshLock != nil {
		err = loc.refreshLock.Close()
	}
	if loc.lock != nil {
		err = errors.Join(err, loc.lock.Close())
	}
	for i := len(loc.directories) - 1; i >= 0; i-- {
		err = errors.Join(err, windows.CloseHandle(loc.directories[i]))
	}
	if err != nil {
		return unavailable()
	}
	return nil
}

func isFull(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL) ||
		errors.Is(err, windows.ERROR_DISK_QUOTA_EXCEEDED)
}
