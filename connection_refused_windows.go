package chickinfry

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isConnectionRefused(err error) bool {
	return errors.Is(err, windows.WSAECONNREFUSED)
}

func isNetworkConnectionLoss(err error) bool {
	return isConnectionRefused(err) || errors.Is(err, windows.WSAENETDOWN) ||
		errors.Is(err, windows.WSAENETUNREACH) || errors.Is(err, windows.WSAEHOSTUNREACH) ||
		errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.WSAETIMEDOUT)
}
