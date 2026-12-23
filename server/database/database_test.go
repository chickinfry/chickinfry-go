package database

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/chickinfry/chickinfry-go/server/host"
	"github.com/chickinfry/chickinfry-go/server/internal/authhook"
)

func TestTransactionLifetimeAndUnknownCommit(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		operations := []string{}
		connection := New(1)
		connection.call = func(_ string, input any) ([]byte, error) {
			data, _ := json.Marshal(input)
			var frame struct {
				RID   int64
				Op    string
				Lease int64
			}
			_ = json.Unmarshal(data, &frame)
			if frame.RID != 1 || frame.Op != "begin" && frame.Lease != 7 {
				t.Fatal("request/lease lost")
			}
			operations = append(operations, frame.Op)
			switch frame.Op {
			case "begin":
				return []byte(`{"lease":7}`), nil
			case "exec":
				return []byte(`{"rows":[]}`), nil
			case "commit":
				if unknown {
					return []byte(`{"error":"commit_unknown"}`), nil
				}
			}
			return []byte(`{}`), nil
		}
		var saved *Connection
		err := connection.Transaction(func(tx *Connection) error {
			saved = tx
			if tx.Transaction(func(*Connection) error { return nil }) == nil {
				t.Fatal("nested transaction accepted")
			}
			_, err := tx.Query("generated", nil)
			return err
		})
		if unknown {
			failure, ok := errors.AsType[*host.Error](err)
			if !ok || failure.Code != "commit_unknown" {
				t.Fatalf("lost commit uncertainty: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(operations, []string{"begin", "exec", "commit"}) {
			t.Fatalf("unexpected retry/rollback: %v", operations)
		}
		if _, err := saved.Query("generated", nil); err == nil {
			t.Fatal("ended lease reused")
		}
		connection.Close()
		if _, err := connection.Query("generated", nil); err == nil {
			t.Fatal("closed request reused")
		}
	}
}

func TestCallbackFailureRollsBack(t *testing.T) {
	operations := []string{}
	connection := New(2)
	connection.call = func(_ string, input any) ([]byte, error) {
		data, _ := json.Marshal(input)
		var frame struct{ Op string }
		_ = json.Unmarshal(data, &frame)
		operations = append(operations, frame.Op)
		if frame.Op == "begin" {
			return []byte(`{"lease":8}`), nil
		}
		return []byte(`{}`), nil
	}
	failure := errors.New("business failure")
	if !errors.Is(connection.Transaction(func(*Connection) error { return failure }), failure) {
		t.Fatal("business failure lost")
	}
	if !reflect.DeepEqual(operations, []string{"begin", "rollback"}) {
		t.Fatalf("operations: %v", operations)
	}
}

func TestEnqueueCarriesTheRequestAndTheTransactionLease(t *testing.T) {
	const message = `"operation":"catalog.reindex","input":{"item_name":"a"},"retries":2,"delayMs":300000,"idempotencyKey":"k","orderingKey":"o"`
	var frames []string
	connection := New(7)
	connection.call = func(port string, input any) ([]byte, error) {
		if port != "db" {
			t.Fatalf("unexpected host binding %s", port)
		}
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, string(data))
		switch {
		case strings.Contains(string(data), `"op":"begin"`):
			return []byte(`{"lease":9}`), nil
		case strings.Contains(string(data), `"op":"enqueue"`):
			return []byte(`{"id":"message-1"}`), nil
		}
		return []byte(`{}`), nil
	}
	send := func(connection *Connection) {
		t.Helper()
		id, err := connection.Enqueue(QueueMessage{Operation: "catalog.reindex", Input: map[string]any{"item_name": "a"}, Retries: 2, DelayMs: 300000, IdempotencyKey: "k", OrderingKey: "o"})
		if err != nil || id != "message-1" {
			t.Fatalf("enqueue id=%q err=%v", id, err)
		}
	}
	if err := connection.Transaction(func(transaction *Connection) error {
		send(transaction)
		// The request connection stays open during its transaction, so a send on
		// it is independent of that transaction.
		send(connection)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	send(connection)
	if want := []string{
		`{"rid":7,"op":"begin","includeCapabilities":true}`,
		`{"rid":7,"op":"enqueue",` + message + `,"lease":9}`,
		`{"rid":7,"op":"enqueue",` + message + `}`,
		`{"rid":7,"op":"commit","lease":9}`,
		`{"rid":7,"op":"enqueue",` + message + `}`,
	}; !reflect.DeepEqual(frames, want) {
		t.Fatalf("host frames:\n%s", strings.Join(frames, "\n"))
	}
	frames = nil
	if _, err := connection.Enqueue(QueueMessage{Operation: "catalog.ping", Input: map[string]any{}, Retries: 2}); err != nil {
		t.Fatal(err)
	}
	if want := `{"rid":7,"op":"enqueue","operation":"catalog.ping","input":{},"retries":2}`; !reflect.DeepEqual(frames, []string{want}) {
		t.Fatalf("unset options must leave the frame: %v", frames)
	}
	if _, err := connection.Enqueue(QueueMessage{Operation: "catalog.ping", Retries: 2}); err == nil || err.Error() != "queue message input must be an object" {
		t.Fatalf("a missing input must be refused before the host is called: %v", err)
	}
	if len(frames) != 1 {
		t.Fatalf("a refused message reached the host: %v", frames)
	}
}

// enqueueOutcome is what one Enqueue call returns, and whether a transaction
// whose callback returns that result commits or rolls back.
type enqueueOutcome struct {
	id, code string
	unknown  bool
	rollback bool
}

// enqueueScopes holds the outcomes of a send on a request connection and of a
// send on a transaction connection.
type enqueueScopes struct {
	request, lease enqueueOutcome
}

func TestEnqueueReplyContract(t *testing.T) {
	same := func(outcome enqueueOutcome) enqueueScopes { return enqueueScopes{outcome, outcome} }
	answered := func(id, code string) enqueueOutcome {
		return enqueueOutcome{id: id, code: code, rollback: code != ""}
	}
	// A reply that cannot be read leaves an independent message's outcome
	// unknown; inside a transaction the lease is reported unavailable instead.
	lost := func() enqueueScopes {
		return enqueueScopes{enqueueOutcome{unknown: true}, enqueueOutcome{code: "service_unavailable", rollback: true}}
	}
	transportFailure := errors.New("transport failed")
	for _, test := range []struct {
		name, reply string
		failure     error
		enqueueScopes
	}{
		{"message id", `{"id":"message-2"}`, nil, same(answered("message-2", ""))},
		{"conflict", `{"error":"conflict"}`, nil, same(answered("", "conflict"))},
		{"invalid argument", `{"error":"invalid_argument"}`, nil, same(answered("", "invalid_argument"))},
		{"host reports an unknown commit", `{"error":"commit_unknown"}`, nil, same(enqueueOutcome{unknown: true, rollback: true})},
		{"other host error", `{"error":"database_failed"}`, nil, same(answered("", "database_failed"))},
		{"empty message id", `{"id":""}`, nil, same(answered("", "service_unavailable"))},
		{"not JSON", `not json`, nil, lost()},
		{"array", `[]`, nil, lost()},
		{"empty object", `{}`, nil, lost()},
		{"non-string id", `{"id":1}`, nil, lost()},
		{"extra member", `{"id":"message-2","lease":1}`, nil, lost()},
		{"invalid host error", `{"error":"Not A Code"}`, nil, lost()},
		{"duplicate member", `{"id":"a","id":"b"}`, nil, lost()},
		{"transport failure", "", transportFailure, lost()},
	} {
		for _, scope := range []struct {
			name    string
			outcome enqueueOutcome
			inLease bool
		}{{"request connection", test.request, false}, {"transaction connection", test.lease, true}} {
			t.Run(test.name+"/"+scope.name, func(t *testing.T) {
				calls := []string{}
				connection := New(7)
				connection.call = func(_ string, input any) ([]byte, error) {
					data, _ := json.Marshal(input)
					calls = append(calls, string(data))
					switch {
					case strings.Contains(string(data), `"op":"begin"`):
						return []byte(`{"lease":9}`), nil
					case strings.Contains(string(data), `"op":"enqueue"`):
						if test.failure != nil {
							return nil, test.failure
						}
						return []byte(test.reply), nil
					}
					return []byte(`{}`), nil
				}
				var id string
				send := func(connection *Connection) error {
					var err error
					id, err = connection.Enqueue(QueueMessage{Operation: "catalog.ping", Input: map[string]any{}, Retries: 2})
					return err
				}
				var err error
				if scope.inLease {
					err = connection.Transaction(send)
				} else {
					err = send(connection)
				}
				want := scope.outcome
				switch {
				case want.unknown:
					if !errors.Is(err, ErrCommitUnknown) {
						t.Fatalf("err=%v, want ErrCommitUnknown", err)
					}
				case want.code != "":
					if failure, ok := errors.AsType[*host.Error](err); !ok || failure.Code != want.code {
						t.Fatalf("err=%v, want host error %s", err, want.code)
					}
				case err != nil || id != want.id:
					t.Fatalf("id=%q err=%v, want id %q", id, err, want.id)
				}
				frames := []string{`{"rid":7,"op":"enqueue","operation":"catalog.ping","input":{},"retries":2}`}
				if scope.inLease {
					end := `{"rid":7,"op":"commit","lease":9}`
					if want.rollback {
						end = `{"rid":7,"op":"rollback","lease":9}`
					}
					frames = []string{`{"rid":7,"op":"begin","includeCapabilities":true}`, frames[0][:len(frames[0])-1] + `,"lease":9}`, end}
				}
				if !reflect.DeepEqual(calls, frames) {
					t.Fatalf("host calls:\n%s", strings.Join(calls, "\n"))
				}
			})
		}
	}
}

func TestEnqueueRejectsEndedTransactionsAndClosedConnections(t *testing.T) {
	var frames []string
	var saved *Connection
	var duringCommit []error
	connection := New(7)
	connection.call = func(_ string, input any) ([]byte, error) {
		data, _ := json.Marshal(input)
		frames = append(frames, string(data))
		switch {
		case strings.Contains(string(data), `"op":"begin"`):
			return []byte(`{"lease":9}`), nil
		case strings.Contains(string(data), `"op":"commit"`):
			// The lease ends before the commit frame leaves, so work started by
			// the callback cannot reach a transaction that is being committed.
			_, queryErr := saved.Query("select 1", nil)
			_, enqueueErr := saved.Enqueue(QueueMessage{Operation: "catalog.ping", Input: map[string]any{}, Retries: 2})
			duringCommit = []error{queryErr, enqueueErr}
		}
		return []byte(`{}`), nil
	}
	if err := connection.Transaction(func(transaction *Connection) error {
		saved = transaction
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, err := saved.Enqueue(QueueMessage{Operation: "catalog.ping", Input: map[string]any{}, Retries: 2})
	connection.Close()
	_, closedErr := connection.Enqueue(QueueMessage{Operation: "catalog.ping", Input: map[string]any{}, Retries: 2})
	const inactive = "database connection is inactive"
	for _, err := range append(duringCommit, err, closedErr) {
		if err == nil || err.Error() != inactive {
			t.Fatalf("err=%v, want %q", err, inactive)
		}
	}
	if want := []string{`{"rid":7,"op":"begin","includeCapabilities":true}`, `{"rid":7,"op":"commit","lease":9}`}; !reflect.DeepEqual(frames, want) {
		t.Fatalf("an ended connection reached the host: %v", frames)
	}
}

func TestAuthHookTransactionOnlyExecutesAndRevokesCopies(t *testing.T) {
	callbackFailure := errors.New("creating hook failed")
	var saved, copied *Connection
	var operations []string
	err := WithAuthHookTransaction(authhook.NewTransaction(41, 93), func(connection *Connection) error {
		connection.call = func(port string, input any) ([]byte, error) {
			frame, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			if port != "db" || string(frame) != `{"rid":41,"op":"exec","lease":93,"sql":"generated","params":[]}` {
				t.Fatalf("unexpected auth transaction host call: %s %s", port, frame)
			}
			operations = append(operations, port)
			return []byte(`{"rows":[]}`), nil
		}
		if err := connection.Transaction(func(*Connection) error { t.Fatal("nested transaction called"); return nil }); err == nil {
			t.Fatal("borrowed connection accepted a nested transaction")
		}
		if _, err := connection.Query("generated", nil); err != nil {
			t.Fatal(err)
		}
		copy := *connection
		saved, copied = connection, &copy
		*connection = Connection{}
		return callbackFailure
	})
	if !errors.Is(err, callbackFailure) {
		t.Fatalf("callback error=%v", err)
	}
	for _, connection := range []*Connection{saved, copied} {
		if _, err := connection.Query("generated", nil); err == nil {
			t.Fatal("closed auth transaction accepted a query")
		}
	}
	if len(operations) != 1 {
		t.Fatalf("closing a borrowed callback touched the host: %v", operations)
	}
}

func TestTransactionBeginNegotiatesShareLockWithOldHosts(t *testing.T) {
	const optIn, original = `{"rid":1,"op":"begin","includeCapabilities":true}`, `{"rid":1,"op":"begin"}`
	const rollback = `{"rid":1,"op":"rollback","lease":7}`
	transportFailure := errors.New("transport failed")
	for _, test := range []struct {
		name      string
		replies   []string
		begins    []string
		rollbacks []string
		share     bool
		fails     bool
	}{
		{"opted-in host advertises", []string{`{"lease":7,"supportsShareLock":true}`}, []string{optIn}, nil, true, false},
		{"opted-in host declines", []string{`{"lease":7,"supportsShareLock":false}`}, []string{optIn}, nil, false, false},
		{"host ignoring the opt-in", []string{`{"lease":7}`}, []string{optIn}, nil, false, false},
		{"strict old host", []string{`{"error":"invalid_host_call"}`, `{"lease":7}`}, []string{optIn, original}, nil, false, false},
		{"old host retry cannot advertise", []string{`{"error":"invalid_host_call"}`, `{"lease":7,"supportsShareLock":true}`}, []string{optIn, original}, []string{rollback}, false, true},
		{"old host retry fails once", []string{`{"error":"invalid_host_call"}`, `{"error":"invalid_host_call"}`}, []string{optIn, original}, nil, false, true},
		{"database failure", []string{`{"error":"database_failed"}`}, []string{optIn}, nil, false, true},
		{"status-bearing error", []string{`{"error":"invalid_host_call","status":500}`}, []string{optIn}, nil, false, true},
		{"malformed capability", []string{`{"lease":7,"supportsShareLock":"yes"}`}, []string{optIn}, []string{rollback}, false, true},
		{"unknown capability field", []string{`{"lease":7,"other":true}`}, []string{optIn}, []string{rollback}, false, true},
		{"transport failure", []string{""}, []string{optIn}, nil, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			begins := []string{}
			sent := []string{}
			connection := New(1)
			connection.call = func(_ string, input any) ([]byte, error) {
				frame, _ := json.Marshal(input)
				sent = append(sent, string(frame))
				if !strings.Contains(string(frame), `"op":"begin"`) {
					return []byte(`{}`), nil
				}
				begins = append(begins, string(frame))
				reply := test.replies[len(begins)-1]
				if reply == "" {
					return nil, transportFailure
				}
				return []byte(reply), nil
			}
			share := false
			err := connection.Transaction(func(tx *Connection) error {
				share = tx.SupportsShareLock()
				return nil
			})
			var rollbacks []string
			for _, frame := range sent {
				if strings.Contains(frame, `"op":"rollback"`) {
					rollbacks = append(rollbacks, frame)
				}
			}
			if (err != nil) != test.fails || share != test.share || !reflect.DeepEqual(begins, test.begins) || !reflect.DeepEqual(rollbacks, test.rollbacks) {
				t.Fatalf("err=%v share=%v begins=%v rollbacks=%v", err, share, begins, rollbacks)
			}
		})
	}
}
