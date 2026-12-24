package database_test

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/chickinfry/chickinfry-go/server/database"
)

// These tests compare the statement check with a real PostgreSQL 17 and need
// Docker. SQL goes to the server over the simple query protocol, so PostgreSQL
// itself splits it into statements. psql would split it on the client instead.

// wireSession is one server connection.
type wireSession struct {
	connection net.Conn
	reader     *bufio.Reader
}

// wireReply is what PostgreSQL answered to one query string. status is I
// outside a transaction block, T inside one and E inside a failed one.
type wireReply struct {
	rows   []string // The first column of every row.
	tag    string   // The command tag of the last statement that completed.
	err    error
	status byte
}

func (session *wireSession) write(kind byte, body []byte) error {
	var message []byte
	if kind != 0 {
		message = append(message, kind)
	}
	message = binary.BigEndian.AppendUint32(message, uint32(len(body)+4))
	_, err := session.connection.Write(append(message, body...))
	return err
}

func (session *wireSession) read() (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(session.reader, header[:]); err != nil {
		return 0, nil, err
	}
	body := make([]byte, binary.BigEndian.Uint32(header[1:])-4)
	_, err := io.ReadFull(session.reader, body)
	return header[0], body, err
}

// untilReady collects the messages up to the next ReadyForQuery.
func (session *wireSession) untilReady() (wireReply, error) {
	var reply wireReply
	for {
		kind, body, err := session.read()
		if err != nil {
			return reply, err
		}
		switch kind {
		case 'R':
			if binary.BigEndian.Uint32(body) != 0 {
				return reply, errors.New("the server asked for authentication")
			}
		case 'C':
			reply.tag = strings.TrimRight(string(body), "\x00")
		case 'D':
			if len(body) >= 6 && binary.BigEndian.Uint16(body) > 0 {
				if size := int32(binary.BigEndian.Uint32(body[2:])); size >= 0 {
					reply.rows = append(reply.rows, string(body[6:6+size]))
				}
			}
		case 'E':
			reply.err = errors.New(strings.ReplaceAll(string(body), "\x00", " "))
		case 'Z':
			reply.status = body[0]
			return reply, nil
		}
	}
}

// query sends one query string. A failure of the connection ends the test; a
// failed statement is in the reply.
func (session *wireSession) query(t *testing.T, sql string) wireReply {
	t.Helper()
	_ = session.connection.SetDeadline(time.Now().Add(30 * time.Second))
	if err := session.write('Q', append([]byte(sql), 0)); err != nil {
		t.Fatalf("send %q: %v", sql, err)
	}
	reply, err := session.untilReady()
	if err != nil {
		t.Fatalf("read the reply to %q: %v", sql, err)
	}
	return reply
}

// run sends a statement that must succeed.
func (session *wireSession) run(t *testing.T, sql string) []string {
	t.Helper()
	reply := session.query(t, sql)
	if reply.err != nil {
		t.Fatalf("%q: %v", sql, reply.err)
	}
	return reply.rows
}

func dialWire(address string) (*wireSession, error) {
	connection, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		return nil, err
	}
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	session := &wireSession{connection: connection, reader: bufio.NewReader(connection)}
	startup := binary.BigEndian.AppendUint32(nil, 3<<16)
	startup = append(startup, "user\x00postgres\x00database\x00postgres\x00client_encoding\x00UTF8\x00\x00"...)
	reply := wireReply{}
	if err = session.write(0, startup); err == nil {
		reply, err = session.untilReady()
	}
	if err == nil {
		err = reply.err
	}
	if err != nil {
		_ = connection.Close()
		return nil, err
	}
	return session, nil
}

// startWirePostgres starts one disposable container that trusts connections
// from its published loopback port.
func startWirePostgres(t *testing.T, purpose string) *wireSession {
	t.Helper()
	if output, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker is not available in CI: %v %s", err, output)
		}
		t.Skipf("docker is not available: %v %s", err, output)
	}
	container := fmt.Sprintf("chik-orm-go-%s-%d", purpose, os.Getpid())
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", container).CombinedOutput() })
	dockerOutput(t, "run", "-d", "--rm", "--name", container, "--tmpfs", "/var/lib/postgresql/data",
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-p", "127.0.0.1::5432", "postgres:17-alpine")
	address := strings.TrimSpace(strings.Split(dockerOutput(t, "port", container, "5432/tcp"), "\n")[0])
	// The init server of the entrypoint listens on its socket only, so the
	// first connection that succeeds reaches the real server.
	for start := time.Now(); ; {
		session, err := dialWire(address)
		if err == nil {
			t.Cleanup(func() { _ = session.connection.Close() })
			return session
		}
		if time.Since(start) > 90*time.Second {
			logs, _ := exec.Command("docker", "logs", container).CombinedOutput()
			t.Fatalf("PostgreSQL did not start: %v %s", err, logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// wireConnection answers the database calls of one request from the session,
// sending each statement text unchanged. With named, an exec reply carries the
// command name PostgreSQL answered.
func wireConnection(t *testing.T, session *wireSession, named bool) *database.Connection {
	t.Helper()
	return database.NewTestConnection(func(_ string, input any) ([]byte, error) {
		frame, err := json.Marshal(input)
		if err != nil {
			return nil, err
		}
		var request struct {
			Op  string
			SQL string
		}
		if err := json.Unmarshal(frame, &request); err != nil {
			return nil, err
		}
		switch request.Op {
		case "begin":
			if reply := session.query(t, "begin"); reply.err != nil {
				return nil, reply.err
			}
			return []byte(`{"lease":3}`), nil
		case "exec":
			reply := session.query(t, request.SQL)
			if reply.err != nil {
				return nil, reply.err
			}
			if !named {
				return []byte(`{"rows":[]}`), nil
			}
			// A tag ends in row counts, as in INSERT 0 1.
			return fmt.Appendf(nil, `{"rows":[],"command":%q}`, strings.TrimRight(reply.tag, " 0123456789")), nil
		case "commit", "rollback":
			if reply := session.query(t, request.Op); reply.err != nil {
				return nil, reply.err
			}
			return []byte(`{}`), nil
		}
		return nil, fmt.Errorf("unexpected host call %s", frame)
	})
}

// Each statement text hid a COMMIT or a ROLLBACK from the check, so what the
// transaction wrote before and after it was stored although the callback failed.
func TestHiddenTransactionControlOnPostgreSQL(t *testing.T) {
	session := startWirePostgres(t, "hidden")
	t.Log(session.run(t, "show server_version"))
	session.run(t, "create table marks (name text); create domain atomic as int")
	ctxDB := wireConnection(t, session, false)
	failure := errors.New("the callback failed")
	for _, test := range []struct{ name, setup, sql string }{
		{"continued escape string, commit", "", "select E''\n'\\''; commit; --'"},
		{"continued escape string, rollback", "", "select E''\n'\\''; rollback; --'"},
		{"continued escape string after a line comment", "", "select E'' -- c\r\n'\\''; commit; --'"},
		{"empty function body", "", "create or replace function zz1() returns void language sql begin atomic end; end"},
		{"empty procedure body", "", "create or replace procedure zz3() language sql begin atomic end; end"},
		{"column and alias in parentheses", "", "create or replace function zz2() returns int return (select begin atomic from (select 1 as begin) t); end"},
		{"argument name and type", "", "create or replace function zz4(begin atomic) returns int language sql as 'select 1'; end"},
		{"nonstandard strings", "set local standard_conforming_strings = off", "select 'a\\''; commit; --'"},
		// JSON replaces each of the two invalid bytes with U+FFFD, so the server
		// sees one dollar quote tag where the text had two.
		{"invalid bytes in a dollar quote tag", "", "select $\x80$ x $\x81$; commit; --"},
	} {
		session.run(t, "truncate marks")
		err := ctxDB.Transaction(func(tx *database.Connection) error {
			if test.setup != "" {
				if _, err := tx.Query(test.setup, nil); err != nil {
					return err
				}
			}
			if _, err := tx.Query("insert into marks values ('before')", nil); err != nil {
				return err
			}
			if _, err := tx.Query(test.sql, nil); err == nil || err.Error() != transactionControlMessage {
				t.Errorf("%s: Query(%q) returned %v, want the transaction control error", test.name, test.sql, err)
			}
			if _, err := tx.Query("insert into marks values ('after')", nil); err != nil {
				return err
			}
			return failure
		})
		if !errors.Is(err, failure) {
			t.Errorf("%s: the transaction returned %v", test.name, err)
		}
		if stored := session.run(t, "select name from marks order by name desc"); len(stored) != 0 {
			t.Errorf("%s: a rolled back transaction stored %v", test.name, stored)
		}
	}
}

// A host may name the command in a reply. Ordinary statements and savepoint
// recovery must still answer and commit.
func TestNamedCommandRepliesOnPostgreSQL(t *testing.T) {
	session := startWirePostgres(t, "named")
	session.run(t, "create table marks (name text)")
	err := wireConnection(t, session, true).Transaction(func(tx *database.Connection) error {
		for _, statement := range []string{
			"insert into marks values ('kept')", "select 1", "savepoint s", "insert into marks values ('undone')",
			"rollback to savepoint s", "release savepoint s", "set transaction read write",
		} {
			if _, err := tx.Query(statement, nil); err != nil {
				return fmt.Errorf("%s: %w", statement, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Errorf("a transaction with named replies returned %v", err)
	}
	if stored := session.run(t, "select name from marks"); strings.Join(stored, ",") != "kept" {
		t.Errorf("a transaction with named replies stored %v, want kept", stored)
	}
}

// endsTransaction runs SQL inside a transaction and reports whether that
// transaction is gone afterwards, and whether the SQL ran without an error.
func endsTransaction(t *testing.T, session *wireSession, sql string, standardStrings bool) (ended, succeeded bool) {
	t.Helper()
	const current = "select pg_current_xact_id()::text"
	setting := ""
	if !standardStrings {
		setting = "set local standard_conforming_strings = off; "
	}
	before := session.run(t, "begin; "+setting+current+"; savepoint chik_probe")
	reply := session.query(t, sql)
	ended = reply.status == 'I'
	if !ended {
		// Without the savepoint this is a later transaction.
		probe := session.query(t, "rollback to savepoint chik_probe; "+current)
		ended = probe.err != nil || probe.rows[0] != before[0]
	}
	session.run(t, "rollback; deallocate all")
	return ended, reply.err == nil
}

// sqlGenerator puts SQL together out of the parts the lexer of PostgreSQL
// treats specially.
type sqlGenerator struct{ *rand.Rand }

func (random sqlGenerator) pick(values ...string) string { return values[random.IntN(len(values))] }

func (random sqlGenerator) repeat(most int, part func() string) string {
	var built strings.Builder
	for range random.IntN(most + 1) {
		built.WriteString(part())
	}
	return built.String()
}

// content is text for the inside of a literal, a comment or an identifier.
func (random sqlGenerator) content() string {
	return random.repeat(4, func() string {
		return random.pick("a", " ", "e", "''", `\'`, `\\`, `\`, ";", " commit", "; commit; ", "; rollback; ",
			"; end; ", "end", "--", "/*", "*/", "$$", "$t$", `"`, `""`, "\n", "\r", "'", "\uac00", "1", "\x80")
	})
}

func (random sqlGenerator) gap() string {
	return random.pick(" ", "\n", "\r\n", "\r", " -- c\n", "--\n", "\f\n", "\v\n", "\t", "/* c */\n", "\n/**/", "\n -- x\r ", "\n\n", "")
}

func (random sqlGenerator) literal() string {
	switch random.IntN(8) {
	case 0:
		tag := random.pick("$$", "$t$", "$_1$", "$\u00e9$", "$\x80$")
		closing := tag
		if tag == "$\x80$" {
			closing = random.pick(tag, "$\x81$")
		}
		return tag + random.content() + closing
	default:
		built := random.pick("", "", "E", "e", "E", "B", "X", "N", "U&") + "'" + random.content() + "'"
		return built + random.repeat(2, func() string { return random.gap() + "'" + random.content() + "'" })
	}
}

func (random sqlGenerator) expression() string {
	switch random.IntN(10) {
	case 0:
		return `1 as "` + random.content() + `"`
	case 1:
		return "1 " + random.pick("as commit", "as end", "as begin", "as atomic", "begin", "atomic")
	case 2:
		return "case when true then 1 end"
	case 3:
		return "1 -- " + random.content() + "\n"
	case 4:
		return "1 /* " + random.content() + " */"
	default:
		return random.literal()
	}
}

func (random sqlGenerator) statement() string {
	create := random.pick("create ", "create or replace ", "CREATE OR REPLACE ")
	body := func() string {
		return random.pick("begin atomic", "BEGIN ATOMIC", "begin /*c*/ atomic", "begin--c\natomic") + " " +
			random.repeat(2, func() string {
				return random.pick("select 1; ", "; ", "select case when true then 1 end; ", "select "+random.literal()+"; ",
					"select begin atomic from (select 1 as begin) t; ")
			}) + random.pick("end", "END", "end ")
	}
	switch random.IntN(12) {
	case 0:
		return random.pick("commit", "end", "rollback", "abort", "begin", "COMMIT WORK", "rollback and chain", "start transaction")
	case 1:
		return random.pick("savepoint s", "rollback to savepoint s", "release s", "savepoint savepoint",
			"rollback to savepoint", "rollback to s", "set transaction read write", "prepare transaction as select 1",
			"prepare transaction (int) as select $1", "prepare s as select 1", "")
	case 2:
		return create + "function fz() returns void language sql " + body()
	case 3:
		return create + "procedure pz() language sql " + body()
	case 4:
		return create + random.pick(
			"function fy() returns int return (select begin atomic from (select 1 as begin) t)",
			"function fx(begin atomic) returns int language sql as 'select 1'",
			"function fw(a int default (select 1 as begin)) returns int language sql as 'select 1'")
	case 5:
		return "select begin atomic from (select 1 as begin) t"
	default:
		built := "select " + random.expression()
		return built + random.repeat(2, func() string { return ", " + random.expression() })
	}
}

// next is a chain of statements, sometimes damaged, or now and then a plain
// run of fragments without any structure.
func (random sqlGenerator) next() string {
	if random.IntN(5) == 0 {
		return random.repeat(12, func() string {
			return random.pick("select ", "1", " ", "'", "E'", "e", `\`, `\'`, "''", ";", "commit", "end", "rollback",
				"\n", "\r", "--", "/*", "*/", "$", "$$", "$t$", `"`, "(", ")", "u&", "b", "x", "n", " as ", ",", ".",
				"begin atomic ", "create function f() returns int ", "+", "-", "*", "/", "0x", "_", "\v", "\f", "\uac00",
				"beg\u0130n atom\u0130c ", "\u212a", "\x80")
		})
	}
	built := random.statement()
	built += random.repeat(3, func() string {
		return random.pick("; ", ";\n", " ; -- c\n", ";/* ; */", ";;", ";") + random.statement()
	})
	for random.IntN(4) == 0 && built != "" {
		at := random.IntN(len(built))
		switch random.IntN(3) {
		case 0:
			built = built[:at] + built[at+1:]
		case 1:
			built = built[:at] + random.pick("'", `\`, `"`, "$$", "--", "/*", "*/", "\n", ";", "E", "(", ")") + built[at:]
		default:
			built = built[:at] + random.gap() + built[at:]
		}
	}
	return built
}

// SQL the check lets through must leave the transaction it ran in alone,
// whichever way the server reads a plain string literal.
func TestAcceptedSQLKeepsTheTransactionOnPostgreSQL(t *testing.T) {
	session := startWirePostgres(t, "lexer")
	const reset = "drop schema if exists public cascade; create schema public; create domain atomic as int"
	session.run(t, reset)
	const rounds = 4000
	for _, standardStrings := range []bool{true, false} {
		random := sqlGenerator{rand.New(rand.NewPCG(1, 2))}
		var accepted, ran, endedByServer, refusedHarmless, bypassed int
		var examples []string
		for range rounds {
			sql := random.next()
			refused := database.HasTransactionControl(sql)
			// The call frame is JSON, so the server gets the text with every
			// invalid byte replaced.
			ended, succeeded := endsTransaction(t, session, string([]rune(sql)), standardStrings)
			if !refused {
				accepted++
				if succeeded {
					ran++
				}
			}
			if ended {
				endedByServer++
				session.run(t, reset)
				if !refused {
					bypassed++
					if bypassed <= 5 {
						t.Errorf("standard_conforming_strings %v: %q was accepted and ended the transaction", standardStrings, sql)
					}
				}
			} else if refused && succeeded {
				refusedHarmless++
				if len(examples) < 5 {
					examples = append(examples, fmt.Sprintf("%q", sql))
				}
			}
		}
		t.Logf("standard_conforming_strings %v: %d inputs, %d accepted, %d of them ran, %d ended the transaction, %d accepted ones ended it, %d refused ones ran and kept it",
			standardStrings, rounds, accepted, ran, endedByServer, bypassed, refusedHarmless)
		for _, example := range examples {
			t.Log("refused although it kept the transaction: " + example)
		}
		// Without both kinds of input the comparison would show nothing.
		if ran < rounds/10 || endedByServer < rounds/40 {
			t.Errorf("only %d accepted inputs ran and %d ended the transaction", ran, endedByServer)
		}
	}
}
