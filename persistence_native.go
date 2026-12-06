//go:build darwin || linux || windows

package chickinfry

import (
	"context"

	"github.com/chickinfry/chickinfry-go/internal/device"
)

func openDevice(ctx context.Context, scope device.Scope, path string) (device.Store, error) {
	return device.Open(ctx, scope, path)
}
