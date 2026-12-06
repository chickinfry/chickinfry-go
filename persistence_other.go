//go:build !darwin && !linux && !windows

package chickinfry

import (
	"context"
	"github.com/chickinfry/chickinfry-go/internal/device"
)

func openDevice(context.Context, device.Scope, string) (device.Store, error) {
	return nil, &device.Error{Code: "device_storage_unavailable"}
}
