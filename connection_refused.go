//go:build !plan9 && !windows

package chickinfry

import (
	"errors"
	"syscall"
)

// isConnectionRefused matches the errno-backed refusal that networked
// platforms report through the error chain.
func isConnectionRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func isNetworkConnectionLoss(err error) bool {
	return isConnectionRefused(err) || errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ETIMEDOUT)
}
