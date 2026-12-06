package chickinfry

import (
	"errors"
	"testing"
	"time"
)

func TestHTTPPersistenceOptions(t *testing.T) {
	for _, options := range []Options{{Timeout: -time.Second}, {Persist: Persist{Disabled: true, Dir: "unused"}}} {
		if _, err := NewHTTPWithOptions("https://example.test", options); err == nil {
			t.Fatal("invalid options accepted")
		}
	}
	transport, err := NewHTTPWithOptions("https://example.test", Options{})
	if err != nil {
		t.Fatal("default options rejected")
	}
	if transport.client.Timeout != 30*time.Second || transport.device == nil {
		t.Fatal("zero options did not select default device and timeout")
	}
	off, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Disabled: true}})
	if err != nil {
		t.Fatal("disabled persistence rejected")
	}
	if off.device != nil {
		t.Fatal("disabled persistence opened device")
	}
}

func TestWhitespaceDirectoryIsUnavailable(t *testing.T) {
	if _, err := NewHTTPWithOptions("https://example.test", Options{Persist: Persist{Dir: " \t"}}); err == nil {
		t.Fatal("blank directory accepted")
	} else if failure, ok := errors.AsType[*OperationError](err); !ok || failure.Code != "device_storage_unavailable" || failure.Status != 0 {
		t.Fatal("blank directory category lost")
	}
}
