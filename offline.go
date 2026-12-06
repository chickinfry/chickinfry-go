package chickinfry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"time"

	"github.com/chickinfry/chickinfry-go/internal/device"
)

// ReadMetadata describes the source and local storage time of a read result.
type ReadMetadata struct {
	FromCache bool
	Pending   bool
	StoredAt  string
}

// InvokeOffline is the operation bridge used by generated SDKs.
func (transport *HTTPTransport) InvokeOffline(ctx context.Context, operation string, input, output any, revision string, disabled, public bool) (ReadMetadata, error) {
	d := transport.device
	if disabled || d == nil || d.scope.Environment == "" {
		err := transport.invoke(ctx, operation, input, output, public)
		if disabled && offlineConnection(err) {
			err = &ClientError{Code: CodeOfflineUnavailable, Message: "This operation is unavailable offline.", cause: err}
		}
		return ReadMetadata{}, err
	}
	var metadata ReadMetadata
	err := transport.observeInvocation(ctx, func(ctx context.Context) error {
		var err error
		metadata, err = transport.readOffline(ctx, operation, input, output, revision, public)
		return err
	})
	return metadata, err
}

func (transport *HTTPTransport) readOffline(ctx context.Context, operation string, input, output any, revision string, public bool) (ReadMetadata, error) {
	d := transport.device
	body, err := json.Marshal(input)
	if err != nil {
		return ReadMetadata{}, &ClientError{Code: CodeInvalidArgument, Message: "invalid operation request"}
	}
	if len(body) > 4<<20 {
		return ReadMetadata{}, &ClientError{Code: CodeResourceExhausted, Message: "operation request is too large"}
	}
	view, err := d.readView(ctx)
	if err != nil {
		if errors.Is(err, errDeviceSessionBusy) {
			if public {
				return ReadMetadata{}, transport.invokeOnce(ctx, operation, json.RawMessage(body), output, "", nil, nil)
			}
			return ReadMetadata{}, err
		}
		return ReadMetadata{}, offlineStorageError(ctx, err)
	}
	if view.credentials.AccessToken == "" && !public {
		return ReadMetadata{}, &ClientError{Code: CodeUnauthenticated, Message: "session is required"}
	}
	err, mayFallback := transport.invokeDeviceOperation(ctx, operation, json.RawMessage(body), output, view)
	if !view.persistent || err != nil && (!mayFallback || !offlineConnection(err)) {
		return ReadMetadata{}, err
	}
	keyData, errDigest := json.Marshal([]any{view.credentials.UserID, operation, revision, json.RawMessage(body)})
	if errDigest != nil {
		return ReadMetadata{}, &ClientError{Code: CodeInvalidArgument, Message: "invalid operation request"}
	}
	key := sha256.Sum256(keyData)
	fromCache := err != nil
	var wire json.RawMessage
	if !fromCache {
		wire, err = json.Marshal(output)
		if err != nil {
			return ReadMetadata{}, &ClientError{Code: CodeInternal, Message: "invalid operation response"}
		}
	}
	entry, valid, err := d.offlineCache(ctx, view, hex.EncodeToString(key[:]), wire)
	if err != nil {
		return ReadMetadata{}, offlineStorageError(ctx, err)
	}
	if !valid {
		return ReadMetadata{}, &ClientError{Code: CodeUnauthenticated, Message: "session is unavailable"}
	}
	if entry.StoredAt == 0 {
		return ReadMetadata{}, &ClientError{Code: CodeOfflineCacheMiss, Message: "No cached result for this operation and input."}
	}
	if fromCache && json.Unmarshal(entry.Output, output) != nil {
		return ReadMetadata{}, &ClientError{Code: CodeOfflineStorageError, Reason: "corrupt", Message: "Could not use device storage for the offline operation."}
	}
	return ReadMetadata{FromCache: fromCache, StoredAt: time.UnixMilli(entry.StoredAt).UTC().Format(time.RFC3339Nano)}, nil
}

func (d *sessionDevice) offlineCache(ctx context.Context, view sessionView, key string, output json.RawMessage) (device.CachedResult, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.blocked != nil {
		return device.CachedResult{}, false, d.blocked
	}
	if d.memory != nil || d.observedAuthGeneration > view.authGeneration {
		return device.CachedResult{}, false, nil
	}
	store, err := openDevice(ctx, d.scope, d.directory)
	if err != nil {
		return device.CachedResult{}, false, err
	}
	defer store.Close()
	return store.Cache(ctx, view.authGeneration, view.credentials.UserID, view.credentials.SessionID, key, output)
}

func offlineConnection(err error) bool {
	failure, local := errors.AsType[*ClientError](err)
	if !local || failure.Status != nil ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	switch failure.Code {
	case CodeUnavailable:
		_, dns := errors.AsType[*net.DNSError](err)
		return dns || isNetworkConnectionLoss(err)
	case CodeDeadlineExceeded:
		return isNetworkConnectionLoss(err)
	default:
		return false
	}
}

func offlineStorageError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return newTransportError(ctx.Err())
	}
	reason := "unavailable"
	code := ""
	if failure, ok := errors.AsType[*device.Error](err); ok {
		code = failure.Code
		if failure.Reason != "" {
			reason = failure.Reason
		}
	} else if failure, ok := errors.AsType[*OperationError](err); ok {
		code = failure.Code
	}
	switch code {
	case "device_storage_full":
		reason = "capacity"
	case "device_storage_corrupt", "device_storage_version_unsupported":
		reason = "corrupt"
	}
	return &ClientError{Code: CodeOfflineStorageError, Reason: reason, Message: "Could not use device storage for the offline operation."}
}
