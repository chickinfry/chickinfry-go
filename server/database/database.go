// Package database owns request and transaction host transport for generated ORM.
package database

import (
	"encoding/json"
	"errors"
	"sync/atomic"

	"github.com/chickinfry/chickinfry-go/server/host"
	"github.com/chickinfry/chickinfry-go/server/internal/authhook"
)

// Connection retains the request and transaction lifetime.
type Connection struct {
	rid        int64
	lease      int64
	shareLock  bool
	ended      bool
	authClosed *atomic.Bool
	split      *atomic.Bool // A reply said that a statement ended the transaction.
	parent     *Connection
	call       func(string, any) ([]byte, error)
}

// New binds a generated database to one active request.
func New(rid int64) *Connection { return &Connection{rid: rid, call: host.Call} }

// WithAuthHookTransaction binds the generated signup hook for one invocation.
func WithAuthHookTransaction(transaction authhook.Transaction, run func(*Connection) error) error {
	rid, lease := transaction.Handles()
	if rid < 1 || rid > host.MaxHandle || lease < 1 || lease > host.MaxHandle {
		return errors.New("invalid authentication transaction")
	}
	closed := new(atomic.Bool)
	split := new(atomic.Bool)
	connection := &Connection{rid: rid, lease: lease, call: host.Call, authClosed: closed, split: split}
	// Revoke copies even when the callback replaces the original connection value.
	defer closed.Store(true)
	if err := run(connection); err != nil {
		return err
	}
	// The hook must not succeed although its transaction is gone.
	if split.Load() {
		return errTransactionControl
	}
	return nil
}

func (connection *Connection) active() error {
	if connection.rid < 1 || connection.rid > host.MaxHandle || connection.ended ||
		connection.parent != nil && connection.parent.ended || connection.authClosed != nil && connection.authClosed.Load() {
		return errors.New("database connection is inactive")
	}
	// What a statement would do now is outside the transaction.
	if connection.split != nil && connection.split.Load() {
		return errTransactionControl
	}
	return nil
}

// Query executes generated SQL with positional parameters on the bound connection.
// Inside a transaction it refuses SQL that would begin, end or split the
// transaction before anything is sent: returning from the Transaction callback
// commits it and returning an error rolls it back.
func (connection *Connection) Query(sql string, params []any) ([]json.RawMessage, error) {
	if err := connection.active(); err != nil {
		return nil, err
	}
	if connection.lease != 0 && hasTransactionControl(sql) {
		return nil, errTransactionControl
	}
	if params == nil {
		params = []any{}
	}
	var frame []byte
	var err error
	if connection.lease == 0 {
		frame, err = connection.call("db", struct {
			RID    int64  `json:"rid"`
			Op     string `json:"op"`
			SQL    string `json:"sql"`
			Params []any  `json:"params"`
		}{connection.rid, "query", sql, params})
	} else {
		frame, err = connection.call("db", struct {
			RID    int64  `json:"rid"`
			Op     string `json:"op"`
			Lease  int64  `json:"lease"`
			SQL    string `json:"sql"`
			Params []any  `json:"params"`
		}{connection.rid, "exec", connection.lease, sql, params})
	}
	if err != nil {
		return nil, err
	}
	var tagged json.RawMessage
	if connection.lease != 0 {
		var command string
		command, tagged = taggedReply(frame)
		if endedTransactionCommand(command, sql) {
			connection.split.Store(true)
			return nil, errTransactionControl
		}
	}
	var rows []json.RawMessage
	if tagged != nil {
		err = host.Decode(tagged, &rows)
	} else {
		err = host.Envelope(frame, "rows", &rows)
	}
	if err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, errors.New("database rows must be an array")
	}
	return rows, nil
}

// SupportsShareLock reports whether this is an active transaction lease whose
// PostgreSQL host advertised that it holds shared row locks until the lease ends.
func (connection *Connection) SupportsShareLock() bool {
	return connection.active() == nil && connection.lease != 0 && connection.shareLock
}

// QueueMessage is one queued server-only operation in wire form. Unset
// optional fields leave the frame.
type QueueMessage struct {
	Operation      string         `json:"operation"`
	Input          map[string]any `json:"input"`
	Retries        int            `json:"retries"`
	DelayMs        int64          `json:"delayMs,omitempty"`
	IdempotencyKey string         `json:"idempotencyKey,omitempty"`
	OrderingKey    string         `json:"orderingKey,omitempty"`
}

// ErrCommitUnknown reports a message sent outside a transaction whose storage
// the host did not confirm. The message may or may not be stored.
var ErrCommitUnknown = errors.New("transaction commit outcome is unknown")

// Enqueue writes one queued message through the database port and returns its
// message ID. Generated server code calls it for an application's queue send;
// applications do not call it directly. On a transaction connection the message
// commits with that transaction, and a reply that is lost fails with
// service_unavailable so the caller can roll back. On any other connection the
// message commits on its own, and a reply that is lost or cannot be read
// returns ErrCommitUnknown rather than guessing.
func (connection *Connection) Enqueue(message QueueMessage) (string, error) {
	if err := connection.active(); err != nil {
		return "", err
	}
	if message.Input == nil {
		return "", errors.New("queue message input must be an object")
	}
	reply, err := connection.call("db", struct {
		RID int64  `json:"rid"`
		Op  string `json:"op"`
		QueueMessage
		Lease int64 `json:"lease,omitempty"`
	}{RID: connection.rid, Op: "enqueue", QueueMessage: message, Lease: connection.lease})
	if err != nil {
		return "", connection.lostReply()
	}
	var id string
	if err := host.Envelope(reply, "id", &id); err != nil {
		if failure, ok := errors.AsType[*host.Error](err); ok {
			if failure.Code == "commit_unknown" {
				return "", ErrCommitUnknown
			}
			return "", failure
		}
		return "", connection.lostReply()
	}
	if id == "" {
		return "", &host.Error{Code: "service_unavailable"}
	}
	return id, nil
}

// lostReply reports a frame the host never answered readably. A transaction
// lease keeps the outcome open for the caller's rollback, so it reports the
// lease unavailable. A request connection commits on its own, so the outcome
// is unknown.
func (connection *Connection) lostReply() error {
	if connection.lease == 0 {
		return ErrCommitUnknown
	}
	return &host.Error{Code: "service_unavailable"}
}

// Transaction runs the callback on the same lease and never retries a commit.
func (connection *Connection) Transaction(run func(*Connection) error) (err error) {
	if err := connection.active(); err != nil {
		return err
	}
	if connection.lease != 0 {
		return errors.New("nested transactions are unsupported")
	}
	frame, err := connection.call("db", struct {
		RID                 int64  `json:"rid"`
		Op                  string `json:"op"`
		IncludeCapabilities bool   `json:"includeCapabilities"`
	}{connection.rid, "begin", true})
	if err != nil {
		return err
	}
	var begun struct {
		Lease             int64 `json:"lease"`
		SupportsShareLock bool  `json:"supportsShareLock"`
	}
	if err := host.Envelope(frame, "lease", &begun.Lease); err != nil {
		failure, failed := errors.AsType[*host.Error](err)
		switch {
		case failed && failure.Code == "invalid_host_call" && failure.Status == 0:
			// Hosts that predate capability negotiation reject the opt-in field before
			// beginning; retry once with the original frame and leave share locks unsupported.
			frame, err = connection.call("db", struct {
				RID int64  `json:"rid"`
				Op  string `json:"op"`
			}{connection.rid, "begin"})
			if err != nil {
				return err
			}
			if err := host.Envelope(frame, "lease", &begun.Lease); err != nil {
				return connection.rejectBegun(frame, err)
			}
		case failed || host.Decode(frame, &begun) != nil:
			// Opted-in PostgreSQL hosts may add supportsShareLock; any other shape is invalid.
			return connection.rejectBegun(frame, err)
		}
	}
	lease := begun.Lease
	if lease < 1 || lease > host.MaxHandle {
		return errors.New("invalid transaction lease")
	}
	transaction := &Connection{rid: connection.rid, lease: lease, shareLock: begun.SupportsShareLock, split: new(atomic.Bool), parent: connection, call: connection.call}
	defer func() {
		if !transaction.ended {
			err = errors.Join(err, transaction.finish("rollback"))
		}
	}()
	if err = run(transaction); err != nil {
		return err
	}
	if transaction.split.Load() {
		// The deferred rollback releases the lease.
		return errTransactionControl
	}
	return transaction.finish("commit")
}

// rejectBegun rolls back a transaction the host already opened before returning
// a rejected begin reply, preserving the original validation error.
func (connection *Connection) rejectBegun(frame []byte, cause error) error {
	var held struct {
		Lease int64 `json:"lease"`
	}
	if json.Unmarshal(frame, &held) != nil || held.Lease < 1 || held.Lease > host.MaxHandle {
		return cause
	}
	transaction := &Connection{rid: connection.rid, lease: held.Lease, parent: connection, call: connection.call}
	_ = transaction.finish("rollback")
	return cause
}

func (connection *Connection) finish(operation string) error {
	connection.ended = true
	frame, err := connection.call("db", struct {
		RID   int64  `json:"rid"`
		Op    string `json:"op"`
		Lease int64  `json:"lease"`
	}{connection.rid, operation, connection.lease})
	if err != nil {
		return err
	}
	return host.Envelope(frame, "", nil)
}

// Close prevents the generated ORM from starting new calls after request completion.
// The host owns cancellation and actual PostgreSQL connection cleanup.
func (connection *Connection) Close() {
	if connection.authClosed != nil {
		connection.authClosed.Store(true)
		return
	}
	connection.ended = true
}
