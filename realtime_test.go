package chickinfry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestRealtimeSubscriptionUsesCustomerOperation(t *testing.T) {
	var requests atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/orders.watch" {
			t.Error("subscription did not use the customer operation")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthenticated"}`))
	}))
	t.Cleanup(peer.Close)
	transport, err := NewHTTPTransport(peer.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewRealtimeClient(transport)
	_, err = client.Subscribe(t.Context(), nil, SubscribeOptions{})
	if local, ok := errors.AsType[*ClientError](err); !ok || local.Code != CodeInvalidArgument || requests.Load() != 0 {
		t.Fatalf("missing operation reached transport: %v", err)
	}
	_, err = client.Subscribe(t.Context(), func(ctx context.Context, output any) error {
		return transport.Invoke(ctx, "orders.watch", struct{}{}, output)
	}, SubscribeOptions{})
	if remote, ok := errors.AsType[*OperationError](err); !ok || remote.Code != "unauthenticated" ||
		remote.Status != http.StatusUnauthorized || requests.Load() != 1 {
		t.Fatalf("ticket failure lost its HTTP identity: %v", err)
	}
}

func TestRealtimeBackoffResetsOnlyAfterMatchingReady(t *testing.T) {
	var mu sync.Mutex
	var opened []time.Time
	peer := httptest.NewUnstartedServer(nil)
	peer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orders.watch" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"channel": "orders", "ticket": newRealtimeID(), "endpoint": "ws" + strings.TrimPrefix(peer.URL, "http") + "/realtime"})
			return
		}
		upgrader := websocket.Upgrader{}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("could not upgrade: %v", err)
			return
		}
		defer ws.Close()

		mu.Lock()
		opened = append(opened, time.Now())
		n := len(opened)
		mu.Unlock()
		var frame map[string]string
		ready := func(confirmation string) {
			out := map[string]string{"type": "ready", "channel": "orders", "cursor": ""}
			if confirmation != "" {
				out["confirmation"] = confirmation
			}
			_ = ws.WriteJSON(out)
		}
		_ = ws.ReadJSON(&frame) // subscribe
		if n == 5 {
			_ = ws.ReadJSON(&frame)
			return
		}
		ready("")
		_ = ws.ReadJSON(&frame) // confirm
		switch n {
		case 1, 4:
			ready(frame["confirmation"])
		case 3:
			ready(newRealtimeID())
		}
		time.Sleep(50 * time.Millisecond)
	})
	peer.Start()
	t.Cleanup(peer.Close)
	transport, err := NewHTTPTransport(peer.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), realtimeProbeKey{}, &realtimeProbe{
		endpoint: func(v string) (string, error) { return v, nil },
		point:    func(string) {},
		dispatch: func(_ string, f func()) { f() },
		inspect:  func(func() map[string]int) {},
	}))
	defer cancel()
	if _, err := NewRealtimeClient(transport).Subscribe(ctx, func(ctx context.Context, output any) error {
		return transport.Invoke(ctx, "orders.watch", struct{}{}, output)
	}, SubscribeOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		n := len(opened)
		mu.Unlock()
		if n == 5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("opened %d connections", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	gap := func(i int) time.Duration { return opened[i].Sub(opened[i-1]) }
	// Socket 2 only had provisional readiness and socket 3 an unmatched confirmation, so the delay keeps doubling.
	if gap(2) < 900*time.Millisecond || gap(3) < 1800*time.Millisecond {
		t.Fatalf("unconfirmed sockets reset the retry delay: %v, %v", gap(2), gap(3))
	}
	if gap(4) > 1500*time.Millisecond {
		t.Fatalf("matching readiness did not reset the retry delay: %v", gap(4))
	}
}

func TestRealtimeNativeSubscriptionOmitsOrigin(t *testing.T) {
	for _, test := range []struct {
		name          string
		authenticated bool
	}{
		{name: "public with empty session store"},
		{name: "authenticated", authenticated: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			testRealtimeNativeSubscription(t, test.authenticated)
		})
	}
}

func testRealtimeNativeSubscription(t *testing.T, authenticated bool) {
	t.Helper()
	credentials := newRefreshStore().Credentials()
	wantAuthorization := ""
	if authenticated {
		wantAuthorization = "Bearer " + credentials.AccessToken
	}
	peer := httptest.NewUnstartedServer(nil)
	peer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, present := r.Header["Origin"]; present {
			t.Errorf("unexpected Origin header on %s", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/orders.watch" {
			if r.Header.Get("Authorization") != wantAuthorization {
				t.Error("subscription operation did not use the expected credentials")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"channel": "orders", "ticket": newRealtimeID(), "endpoint": "ws" + strings.TrimPrefix(peer.URL, "http") + "/realtime"})
			return
		}
		upgrader := websocket.Upgrader{}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("could not upgrade: %v", err)
			return
		}
		defer ws.Close()

		var frame map[string]string
		_ = ws.ReadJSON(&frame) // subscribe
		_ = ws.WriteJSON(map[string]string{"type": "ready", "channel": "orders", "cursor": ""})
		_ = ws.ReadJSON(&frame) // confirm
		_ = ws.WriteJSON(map[string]string{"type": "ready", "channel": "orders", "cursor": "", "confirmation": frame["confirmation"]})
		_ = ws.WriteJSON(map[string]any{"type": "event", "channel": "orders", "cursor": newRealtimeID(), "previous": "", "payload": json.RawMessage(`{}`)})
		for ws.ReadJSON(&frame) == nil {
		}
	})
	peer.Start()
	t.Cleanup(peer.Close)
	base, err := NewHTTPTransport(peer.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), realtimeProbeKey{}, &realtimeProbe{
		endpoint: func(v string) (string, error) { return v, nil },
		point:    func(string) {},
		dispatch: func(_ string, f func()) { f() },
		inspect:  func(func() map[string]int) {},
	}), 5*time.Second)
	defer cancel()
	store := &MemoryStore{}
	if authenticated {
		if err := store.Set(credentials); err != nil {
			t.Fatal(err)
		}
	}
	transport, err := base.WithSession(store)
	if err != nil {
		t.Fatal(err)
	}
	invoke := transport.InvokePublic
	if authenticated {
		invoke = transport.Invoke
	}
	subscription, err := NewRealtimeClient(transport).Subscribe(ctx, func(ctx context.Context, output any) error {
		return invoke(ctx, "orders.watch", struct{}{}, output)
	}, SubscribeOptions{})
	if err != nil {
		t.Fatalf("subscription failed before the first event: %+v", err)
	}
	events, failures := make(chan string, 1), make(chan error, 1)
	go func() {
		for event, err := range subscription.Events() {
			if err != nil {
				failures <- err
				return
			}
			events <- string(event.Payload)
			return
		}
	}()
	select {
	case payload := <-events:
		if payload != "{}" {
			t.Fatalf("unexpected first payload: %q", payload)
		}
	case err := <-failures:
		t.Fatalf("subscription failed while waiting for the first event: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the first event")
	}
}
