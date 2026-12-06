//go:build windows

package device

import "golang.org/x/sys/windows"

func defaultDirectory() (string, error) {
	directory, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return "", unavailable()
	}
	return directory, nil
}
