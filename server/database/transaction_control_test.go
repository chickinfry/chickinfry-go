package database_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/chickinfry/chickinfry-go/server/database"
	"github.com/chickinfry/chickinfry-go/server/orm"
)

// Transaction control sent inside a transaction by raw SQL is refused before it
// reaches the host, so a transaction can no longer be committed or rolled back
// half way and still report success.

const transactionControlMessage = "Transaction control statements are not allowed inside a transaction. Return from the transaction callback to commit, or throw an error to roll back."

// controlHost answers database calls from functions and records what was sent.
type controlHost struct {
	operations []string
	statements []string
	answer     func(sql string) string
}

func (host *controlHost) call(_ string, input any) ([]byte, error) {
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
	host.operations = append(host.operations, request.Op)
	switch request.Op {
	case "begin":
		return []byte("{\"lease\":3}"), nil
	case "exec", "query":
		host.statements = append(host.statements, request.SQL)
		if request.Op == "query" {
			return []byte("{\"rows\":[]}"), nil
		}
		if host.answer != nil {
			return []byte(host.answer(request.SQL)), nil
		}
		return []byte("{\"rows\":[]}"), nil
	}
	return []byte("{}"), nil
}

func TestTransactionControlInsideTransactionIsRefused(t *testing.T) {
	const insert = "insert into members (id, organization_id, email) values ('11111111-1111-4111-8111-111111111111', '21111111-1111-4111-8111-111111111111', 'lee@example.com')"
	refused := []string{
		"commit",
		// BEGIN ATOMIC opens a body only after CREATE FUNCTION or CREATE PROCEDURE.
		// Here begin is a column and atomic its alias, so END ends the transaction.
		"select begin atomic from organizations; end",
		"insert into organizations (id, name, weight) select '11111111-1111-4111-8111-111111111111', 'begin atomic', 3; commit",
		"select 1 begin atomic; rollback",
		"select 1; end; create function weight_of(target uuid) returns integer language sql begin atomic select weight from organizations where id = target; end",
		"commit and chain",
		"COMMIT WORK",
		"end",
		"abort",
		"begin",
		"start transaction read only",
		"prepare transaction 'offline'",
		"rollback",
		"rollback work",
		"rollback transaction",
		"rollback to",
		"rollback to savepoint 'checkpoint'",
		"rollback to 'checkpoint'",
		insert + "; commit",
		insert + "; ROLLBACK; " + insert,
		insert + ";; end",
		"/* commit */ abort",
		"-- commit\n\t commit",
		"select 1;; ; end",
		"select 1 /* ; */ ; rollback to savepoint before_duplicate; commit",
		"insert into organizations (id, name, weight) values ('11111111-1111-4111-8111-111111111111', 'a'';b', 3); begin",
		"select $note$;$note$; start transaction",
		"select $tag$;$$; end$tag$; rollback",
		"create function weight_of(target uuid) returns integer language sql begin atomic select weight from organizations where id = target; end; commit",
		"create procedure add_weight(target uuid) language sql begin atomic update organizations set weight = weight + 1 where id = target; end; rollback",
		"insert into organizations (id, name, weight) values ('11111111-1111-4111-8111-111111111111', 'acme', 3); start transaction",
		// A continued part of an escape string is still one, so the COMMIT is
		// outside it.
		"select E''\n'\\''; commit; --'",
		"select E''\n'\\''; rollback; --'",
		"select E'' -- c\r\n'\\''; commit; --'",
		// A block comment does not continue a string.
		"select E'' /*\n*/ '\\'; commit",
		// An empty body closes where it opens.
		"create or replace function weight_of() returns void language sql begin atomic end; end",
		"create procedure touch() language sql begin atomic /* empty */ end; end",
		// Inside parentheses the two words are names.
		"create function weight_of() returns integer return (select begin atomic from (select 1 as begin) t); end",
		"create function weight_of(begin atomic) returns integer language sql as 'select 1'; end",
		// Refused as the server may run with standard_conforming_strings off.
		"select 'a\\''; commit; --'",
		// The price of that: with the setting on, this only stores two values.
		"update organizations set note = 'C:\\temp\\', name = 'done; end of day'",
		// A bit string has no escapes, so the quote behind it starts a new one.
		"select b'\\'; commit",
		// JSON turns both invalid bytes into the same character.
		"select $\x80$ x $\x81$; commit; --",
		"prepare transaction E'offline'",
		"prepare transaction $$offline$$",
	}
	for _, sql := range refused {
		host := &controlHost{}
		ctxDB := database.NewTestConnection(host.call)
		err := ctxDB.Transaction(func(tx *database.Connection) error {
			_, err := tx.Query(sql, nil)
			return err
		})
		if err == nil || err.Error() != transactionControlMessage {
			t.Errorf("Query(%q) inside a transaction returned %v, want the transaction control error", sql, err)
		}
		if len(host.statements) != 0 {
			t.Errorf("Query(%q) sent %q to the host", sql, host.statements)
		}
		if strings.Join(host.operations, " ") != "begin rollback" {
			t.Errorf("Query(%q) produced %v, want begin then rollback", sql, host.operations)
		}
	}
}

func TestOrdinaryStatementsInsideTransactionAreSent(t *testing.T) {
	const member = "insert into members (id, organization_id, email) values ('11111111-1111-4111-8111-111111111111', '21111111-1111-4111-8111-111111111111', 'lee@example.com')"
	allowed := []string{
		"",
		"   ",
		"-- nothing to run",
		"savepoint before_duplicate",
		"SAVEPOINT \"before duplicate\"",
		"rollback to savepoint before_duplicate",
		"ROLLBACK TO SAVEPOINT \"before duplicate\"",
		"rollback to before_duplicate",
		"rollback TO \"before duplicate\"",
		"rollback to savepoint",
		"rollback work to savepoint",
		"rollback to savepoint savepoint",
		"prepare transaction as select 1",
		"prepare transaction (integer) as select $1",
		"select E'a'\n'b\\'; commit'",
		"select E'a' -- c\n  'b\\'; commit'",
		"select 'C:\\temp\\'; select 'commit'",
		"release savepoint before_duplicate",
		"release before_duplicate",
		"set transaction isolation level serializable",
		"SET TRANSACTION READ ONLY, DEFERRABLE",
		"select begin atomic from organizations",
		"select \"begin atomic\" from organizations",
		"select begin /* atomic */ from organizations",
		"prepare weight_statement (target uuid) as select weight from organizations where id = target",
		"select 1; rollback to savepoint before_duplicate; select 2",
		member,
		"insert into organizations (id, name, note, weight) values ('11111111-1111-4111-8111-111111111111', 'commit; rollback; end', 'begin', 3)",
		"insert into organizations (id, name, note, weight) values ('11111111-1111-4111-8111-111111111111', 'it''s the end', E'commit\\'rollback', 3)",
		"insert into organizations (id, name, note, weight) values ('11111111-1111-4111-8111-111111111111', $note$begin; commit; end$note$, $$rollback$$, 3)",
		"-- commit\n/* rollback\n/* begin */ end */ " + member,
		"select \"commit\", \"end\" from organizations",
		"update organizations set \"name\" = 'end' where id = '11111111-1111-4111-8111-111111111111'; -- commit",
		"create function organization_name(target uuid) returns text language sql begin atomic select name from organizations where id = target; end",
		"create function member_count(target uuid) returns bigint language sql begin atomic select count(*) from members where organization_id = target; select case when exists (select 1 from organizations where id = target) then 1 else 0 end from organizations; end",
		"CREATE PROCEDURE touch_organization(target uuid) LANGUAGE SQL BEGIN ATOMIC UPDATE organizations SET weight = weight + 1 WHERE id = target; END",
		"create or replace function weight_of(target uuid) returns integer language sql begin atomic select weight from organizations where id = target; end",
		"CREATE OR REPLACE PROCEDURE touch_organization(target uuid) LANGUAGE SQL BEGIN ATOMIC UPDATE organizations SET weight = weight + 1 WHERE id = target; END",
		"create function is_heavy(target uuid) returns boolean language sql begin atomic select case when weight > 1 then true else false end from organizations where id = target; end",
		"CREATE FUNCTION touch_all() RETURNS void LANGUAGE SQL BEGIN ATOMIC UPDATE organizations SET weight = 0; INSERT INTO members (id, organization_id, email) VALUES ('11111111-1111-4111-8111-111111111111', '11111111-1111-4111-8111-111111111111', 'lee@example.com'); END",
		"select 'open commit",
		"select \"open commit",
		"select $$open ; commit",
		"select $tag$open ; rollback",
		"/* open commit",
		"create function note_of(target uuid) returns text language sql as $$ begin return (select note from organizations where id = target); end $$",
		"create function weight_of(target uuid) returns integer language sql as $body$ select case when weight > 1 then 2 else 1 end from organizations where id = target $body$",
		"insert into organizations (id, name, weight) values ('11111111-1111-4111-8111-111111111111', 'acme', 3); create function weight_of(target uuid) returns integer language sql begin atomic select weight from organizations where id = target; end; select weight_of('11111111-1111-4111-8111-111111111111')",
	}
	for _, sql := range allowed {
		host := &controlHost{}
		ctxDB := database.NewTestConnection(host.call)
		err := ctxDB.Transaction(func(tx *database.Connection) error {
			_, err := tx.Query(sql, nil)
			return err
		})
		if err != nil {
			t.Errorf("Query(%q) inside a transaction returned %v, want success", sql, err)
		}
		if len(host.statements) != 1 || host.statements[0] != sql {
			t.Errorf("Query(%q) sent %q to the host, want the statement unchanged", sql, host.statements)
		}
		if strings.Join(host.operations, " ") != "begin exec commit" {
			t.Errorf("Query(%q) produced %v, want begin, exec and commit", sql, host.operations)
		}
	}
}

func TestTransactionControlOutsideTransactionIsSent(t *testing.T) {
	// ctx.DB outside a transaction runs on a request connection, which commits on its own.
	for _, sql := range []string{"commit", "begin", "rollback", "start transaction", "prepare transaction 'offline'"} {
		host := &controlHost{}
		ctxDB := database.NewTestConnection(host.call)
		if _, err := ctxDB.Query(sql, nil); err != nil {
			t.Errorf("Query(%q) on a request connection returned %v, want success", sql, err)
		}
		if len(host.statements) != 1 || host.statements[0] != sql {
			t.Errorf("Query(%q) sent %q to the host", sql, host.statements)
		}
	}
}

func TestCommandThatEndedTransactionFailsTheQuery(t *testing.T) {
	for _, test := range []struct {
		sql, reply string
		failed     bool
	}{
		{"select 1", `{"rows":[]}`, false},
		{"select 1", `{"rows":[],"command":"SELECT"}`, false},
		{"select 1", `{"command":"INSERT","rows":[{"id":1}]}`, false},
		{"select 1", `{"rows":[],"command":""}`, false},
		{"select 1", `{"rows":[],"command":"COMMIT"}`, true},
		{"select 1", `{"rows":[],"command":"BEGIN"}`, true},
		{"select 1", `{"rows":[],"command":"START TRANSACTION"}`, true},
		{"select 1", `{"rows":[],"command":"PREPARE TRANSACTION"}`, true},
		{"select 1", `{"rows":[],"command":"ROLLBACK"}`, true},
		{"rollback to savepoint before_duplicate", `{"rows":[],"command":"ROLLBACK"}`, false},
		{"select 1; rollback to savepoint before_duplicate", `{"rows":[],"command":"ROLLBACK"}`, false},
	} {
		host := &controlHost{answer: func(string) string { return test.reply }}
		ctxDB := database.NewTestConnection(host.call)
		err := ctxDB.Transaction(func(tx *database.Connection) error {
			_, err := tx.Query(test.sql, nil)
			return err
		})
		if !test.failed && err != nil {
			t.Errorf("Query(%q) with reply %s returned %v, want success", test.sql, test.reply, err)
		}
		if test.failed && (err == nil || err.Error() != transactionControlMessage) {
			t.Errorf("Query(%q) with reply %s returned %v, want the transaction control error", test.sql, test.reply, err)
		}
	}
}

func TestTaggedReplyReturnsItsRows(t *testing.T) {
	for _, test := range []struct {
		reply string
		rows  string // The rows the query answers, or "" when it must fail.
	}{
		{`{"rows":[{"name":"<a>"}],"command":"SELECT"}`, `{"name":"<a>"}`},
		{`{"rows":[{"name":"b"}]}`, `{"name":"b"}`},
		{`{"rows":[],"command":null}`, ""},
		{`{"rows":[],"command":1}`, ""},
		{`{"rows":[],"command":"SELECT","more":1}`, ""},
		{`{"rows":[],"command":"SELECT","command":"SELECT"}`, ""},
		{`{"rows":null,"command":"SELECT"}`, ""},
		{`{"command":"SELECT"}`, ""},
	} {
		host := &controlHost{answer: func(string) string { return test.reply }}
		var got []string
		err := database.NewTestConnection(host.call).Transaction(func(tx *database.Connection) error {
			rows, err := tx.Query("select name from organizations", nil)
			for _, row := range rows {
				got = append(got, string(row))
			}
			return err
		})
		if (err == nil) != (test.rows != "") || strings.Join(got, ",") != test.rows {
			t.Errorf("reply %s answered %q and %v, want %q", test.reply, got, err, test.rows)
		}
	}
}

// Once a reply says that the transaction ended, nothing more may be sent on it,
// and a callback that drops the error must not report success.
func TestEndedTransactionSendsNothingMore(t *testing.T) {
	host := &controlHost{answer: func(string) string { return `{"rows":[],"command":"COMMIT"}` }}
	err := database.NewTestConnection(host.call).Transaction(func(tx *database.Connection) error {
		_, _ = tx.Query("select 1", nil)
		for _, next := range []func() error{
			func() error { _, err := tx.Query("select 2", nil); return err },
			func() error { _, err := tx.Enqueue(database.QueueMessage{Input: map[string]any{}}); return err },
		} {
			if err := next(); err == nil || err.Error() != transactionControlMessage {
				t.Errorf("a later call returned %v, want the transaction control error", err)
			}
		}
		if tx.SupportsShareLock() {
			t.Error("an ended transaction still reports share locks")
		}
		return nil
	})
	if err == nil || err.Error() != transactionControlMessage {
		t.Errorf("the transaction returned %v, want the transaction control error", err)
	}
	if got := strings.Join(host.operations, " "); got != "begin exec rollback" {
		t.Errorf("host calls were %q, want begin, exec and rollback", got)
	}
}

// The scenarios below run against a real PostgreSQL 17 and need Docker.

// controlStatements run inside ctx.DB.Transaction and what each must leave.
func TestTransactionControlOnPostgreSQL(t *testing.T) {
	if output, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker is not available in CI: %v %s", err, output)
		}
		t.Skipf("docker is not available: %v %s", err, output)
	}
	container := fmt.Sprintf("chik-orm-go-control-%d", os.Getpid())
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", container).CombinedOutput() })
	dockerOutput(t, "run", "-d", "--rm", "--name", container, "--tmpfs", "/var/lib/postgresql/data",
		"-e", "POSTGRES_PASSWORD=disposable", "postgres:17-alpine")
	// The entrypoint first runs an init server on the socket psql uses and then restarts.
	// The log reports "ready to accept connections" once for each, so wait for the second.
	for start := time.Now(); ; {
		logs, _ := exec.Command("docker", "logs", container).CombinedOutput()
		if strings.Count(string(logs), "ready to accept connections") >= 2 {
			if probe := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-At", "-c", "select 1"); probe.Run() == nil {
				break
			}
		}
		if time.Since(start) > 90*time.Second {
			t.Fatal("PostgreSQL did not start: " + string(logs))
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Log(strings.TrimSpace(dockerOutput(t, "exec", container, "psql", "-U", "postgres", "-At", "-c", "show server_version")))

	const acme = "21111111-1111-4111-8111-111111111111"
	const first = "11111111-1111-4111-8111-111111111111"
	const second = "11111111-1111-4111-8111-111111111112"
	organizationInsert := "insert into organizations (id, name, weight) values ('" + acme + "', 'acme', 3)"
	memberInsert := func(id, email string) string {
		return "insert into members (id, organization_id, email) values ('" + id + "', '" + acme + "', '" + email + "')"
	}
	clear := func(session *controlSession) {
		session.run(t, "drop table if exists members; drop table if exists organizations; drop function if exists member_count(uuid)"+
			"; create table organizations (id uuid primary key, name text not null, note text null, weight integer not null)"+
			"; create table members (id uuid primary key, organization_id uuid not null references organizations(id), email text not null, nickname text null)")
	}
	names := func(session *controlSession) []string {
		return session.run(t, "select name from organizations order by name")
	}
	emails := func(session *controlSession) []string {
		return session.run(t, "select email from members order by email")
	}

	// A commit half way through the statements stored everything before it and
	// reported success, although the statements after it ran outside the transaction.
	session := startControlSession(t, container)
	clear(session)
	ctxDB := controlConnection(t, session)
	err := ctxDB.Transaction(func(tx *database.Connection) error {
		if _, err := (orm.Repository{Connection: tx, Table: organizationsTable}).Insert(organizationValues(organization{acme, "acme", nil, 3})); err != nil {
			return err
		}
		if _, err := tx.Query(memberInsert(first, "first@example.test")+"; commit", nil); err != nil {
			return err
		}
		_, err := tx.Query(memberInsert(second, "second@example.test"), nil)
		return err
	})
	if err == nil || err.Error() != transactionControlMessage {
		t.Errorf("commit inside a transaction returned %v, want the transaction control error", err)
	}
	if got := append(names(session), emails(session)...); len(got) != 0 {
		t.Errorf("a refused commit still stored %v", got)
	}

	// A rollback half way through the statements discarded everything before it,
	// and the statements after it were stored although the transaction reported success.
	clear(session)
	err = ctxDB.Transaction(func(tx *database.Connection) error {
		if _, err := tx.Query(organizationInsert+"; rollback", nil); err != nil {
			return err
		}
		_, err := tx.Query("insert into organizations (id, name, weight) values ('"+second+"', 'later', 1)", nil)
		return err
	})
	if err == nil || err.Error() != transactionControlMessage {
		t.Errorf("rollback inside a transaction returned %v, want the transaction control error", err)
	}
	if got := names(session); len(got) != 0 {
		t.Errorf("a refused rollback still stored %v", got)
	}

	// BEGIN ATOMIC opens a body only after CREATE FUNCTION or CREATE PROCEDURE:
	// with begin as a column and atomic as its alias, the END behind it is refused.
	clear(session)
	session.run(t, "alter table organizations add column begin text")
	err = ctxDB.Transaction(func(tx *database.Connection) error {
		if _, err := tx.Query("insert into organizations (id, name, weight, begin) values ('"+acme+"', 'acme', 3, 'first')", nil); err != nil {
			return err
		}
		if _, err := tx.Query("select begin atomic from organizations; end", nil); err != nil {
			return err
		}
		_, err := tx.Query("insert into organizations (id, name, weight, begin) values ('"+second+"', 'later', 1, 'second')", nil)
		return err
	})
	if err == nil || err.Error() != transactionControlMessage {
		t.Errorf("end behind a column named begin returned %v, want the transaction control error", err)
	}
	if got := names(session); len(got) != 0 {
		t.Errorf("an end that was not a body still stored %v", got)
	}

	// Words that only look like transaction control stay ordinary statement text.
	clear(session)
	err = ctxDB.Transaction(func(tx *database.Connection) error {
		statements := []string{
			"insert into organizations (id, name, note, weight) values ('" + first + "', 'commit; rollback; end', 'begin', 3)",
			"insert into organizations (id, name, note, weight) values ('" + second + "', E'it\\'s the end', $note$begin; commit; end$note$, 1)",
			"-- commit\n/* rollback\n/* begin */ end */ insert into organizations (id, name, weight) values ('" + acme + "', $body$rollback$$body$ || $$begin$$, 2)",
			"update organizations set \"name\" = 'end' where id = '" + acme + "'; -- commit",
		}
		for _, statement := range statements {
			if _, err := tx.Query(statement, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("statement text that looks like transaction control returned %v", err)
	}
	if got := names(session); strings.Join(got, ",") != "commit; rollback; end,end,it's the end" {
		t.Errorf("stored names %v", got)
	}

	// A savepoint recovers from a failed statement and keeps the outer transaction.
	clear(session)
	recovered := ctxDB.Transaction(func(tx *database.Connection) error {
		if _, err := tx.Query(organizationInsert, nil); err != nil {
			return err
		}
		if _, err := tx.Query(memberInsert(first, "first@example.test"), nil); err != nil {
			return err
		}
		if _, err := tx.Query("savepoint before_duplicate", nil); err != nil {
			return err
		}
		if _, err := tx.Query(memberInsert(first, "duplicate@example.test"), nil); err == nil {
			return fmt.Errorf("the duplicate insert succeeded")
		}
		for _, statement := range []string{"rollback to savepoint before_duplicate", "release savepoint before_duplicate"} {
			if _, err := tx.Query(statement, nil); err != nil {
				return err
			}
		}
		_, err := tx.Query(memberInsert(second, "second@example.test"), nil)
		return err
	})
	if recovered != nil {
		t.Fatalf("savepoint recovery returned %v", recovered)
	}
	if got := names(session); len(got) != 1 || got[0] != "acme" {
		t.Errorf("after savepoint recovery the organizations are %v", got)
	}
	if got := emails(session); strings.Join(got, ",") != "first@example.test,second@example.test" {
		t.Errorf("after savepoint recovery the members are %v", got)
	}
}

// The body of CREATE FUNCTION and CREATE PROCEDURE is ordinary SQL. PostgreSQL
// itself may refuse to create it inside a transaction block; the runtime must
// not be the one that refuses it.
func TestStandardFunctionBodyInsideTransactionOnPostgreSQL(t *testing.T) {
	session := startControlPostgres(t)
	session.run(t, "create table organizations (id uuid primary key, name text not null, note text null, weight integer not null)"+
		"; create table members (id uuid primary key, organization_id uuid not null references organizations(id), email text not null)"+
		"; insert into organizations (id, name, weight) values ('21111111-1111-4111-8111-111111111111', 'acme', 3)")
	ctxDB := controlConnection(t, session)
	for _, statement := range []string{
		"create function member_count(target uuid) returns bigint language sql begin atomic select count(*) from members where organization_id = target; end",
		"create function organization_name(target uuid) returns text language sql begin atomic select name from organizations where id = target; end",
		"create function is_heavy(target uuid) returns boolean language sql begin atomic select case when weight > 1 then true else false end from organizations where id = target; end",
		"create procedure add_weight(target uuid) language sql begin atomic update organizations set weight = weight + 1 where id = target; end",
		"create or replace function member_count(target uuid) returns bigint language sql begin atomic select count(*) from members where organization_id = target; end",
		"CREATE OR REPLACE PROCEDURE add_weight(target uuid) LANGUAGE SQL BEGIN ATOMIC UPDATE organizations SET weight = weight + 1 WHERE id = target; END",
		"create function has_case(target uuid) returns boolean language sql begin atomic select case when weight > 1 then true else false end from organizations where id = target; end",
	} {
		err := ctxDB.Transaction(func(tx *database.Connection) error {
			_, err := tx.Query(statement, nil)
			return err
		})
		if err != nil && err.Error() == transactionControlMessage {
			t.Errorf("Query(%q) was refused as transaction control", statement)
		}
		if err != nil {
			t.Errorf("Query(%q) inside a transaction returned %v", statement, err)
		}
	}
}

// controlSession runs statements on one psql session that keeps going after a
// failed statement, as a PostgreSQL connection does inside a transaction.
type controlSession struct {
	input  io.WriteCloser
	output *bufio.Reader
}

func startControlSession(t *testing.T, container string) *controlSession {
	t.Helper()
	// Errors go to the same stream as the rows, so each statement reports its own.
	command := exec.Command("docker", "exec", "-i", container, "sh", "-c",
		"psql -U postgres -d postgres -X -q -A -t 2>&1")
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	session := &controlSession{input: input, output: bufio.NewReader(output)}
	t.Cleanup(func() {
		_ = input.Close()
		_ = command.Wait()
	})
	return session
}

// send runs one or more semicolon separated statements and returns the output
// lines. A failed statement is reported to the caller.
func (session *controlSession) send(statement string) ([]string, error) {
	const marker = "__CHIK_CONTROL_END__"
	if _, err := io.WriteString(session.input, statement+";\n\\echo "+marker+"\n"); err != nil {
		return nil, fmt.Errorf("psql input closed: %w", err)
	}
	lines := []string{}
	for {
		line, err := session.output.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("psql stopped on %s: %w", statement, err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == marker {
			for _, reported := range lines {
				if strings.HasPrefix(reported, "ERROR:") {
					return lines, fmt.Errorf("%s on %s", reported, statement)
				}
			}
			return lines, nil
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
}

func (session *controlSession) run(t *testing.T, statement string) []string {
	t.Helper()
	lines, err := session.send(statement)
	if err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
	return lines
}

// controlConnection answers the database calls of one request from the session.
// A failed statement comes back as the error of the call that sent it.
func controlConnection(t *testing.T, session *controlSession) *database.Connection {
	t.Helper()
	return database.NewTestConnection(func(_ string, input any) ([]byte, error) {
		frame, err := json.Marshal(input)
		if err != nil {
			return nil, err
		}
		var request struct {
			Op     string
			SQL    string
			Params []any
		}
		if err := json.Unmarshal(frame, &request); err != nil {
			return nil, err
		}
		switch request.Op {
		case "begin":
			if _, err := session.send("begin"); err != nil {
				return nil, err
			}
			return []byte("{\"lease\":3,\"supportsShareLock\":true}"), nil
		case "query", "exec":
			rows, err := session.query(t, request.SQL, request.Params)
			if err != nil {
				return nil, err
			}
			return json.Marshal(struct {
				Rows []json.RawMessage `json:"rows"`
			}{rows})
		case "commit", "rollback":
			if _, err := session.send(request.Op); err != nil {
				return nil, err
			}
			return []byte("{}"), nil
		}
		return nil, fmt.Errorf("unexpected host call %s", frame)
	})
}

// query returns the rows a statement selects, or nothing for a write, as the
// host frame does.
func (session *controlSession) query(t *testing.T, sql string, params []any) ([]json.RawMessage, error) {
	bound, err := literalSQLErr(sql, params)
	if err != nil {
		return nil, err
	}
	first := leading(bound)
	returning := first == "insert" && strings.Contains(strings.ToLower(bound), "returning")
	// A chain of statements answers no rows.
	chained := strings.Contains(bound, ";")
	if chained || !reading(first) || first == "insert" && !returning {
		if _, err := session.send(bound); err != nil {
			return nil, err
		}
		return []json.RawMessage{}, nil
	}
	// An insert answers its rows the way the generated ORM reads them back.
	wrapper := "select coalesce(jsonb_agg(t), '[]'::jsonb) from (" + bound + ") t"
	if returning {
		wrapper = "with added as (" + bound + ") select coalesce(jsonb_agg(t), '[]'::jsonb) from added t"
	}
	lines, err := session.send(wrapper)
	if err != nil {
		return nil, err
	}
	if len(lines) != 1 {
		return nil, fmt.Errorf("statement returned %q: %s", lines, bound)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal([]byte(lines[0]), &rows); err != nil || rows == nil {
		return nil, fmt.Errorf("rows are not JSON: %q %v", lines[0], err)
	}
	return rows, nil
}

// startControlPostgres starts one disposable container for a single scenario.
func startControlPostgres(t *testing.T) *controlSession {
	t.Helper()
	if output, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker is not available in CI: %v %s", err, output)
		}
		t.Skipf("docker is not available: %v %s", err, output)
	}
	container := fmt.Sprintf("chik-orm-go-control-body-%d", os.Getpid())
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", container).CombinedOutput() })
	dockerOutput(t, "run", "-d", "--rm", "--name", container, "--tmpfs", "/var/lib/postgresql/data",
		"-e", "POSTGRES_PASSWORD=disposable", "postgres:17-alpine")
	for start := time.Now(); ; {
		logs, _ := exec.Command("docker", "logs", container).CombinedOutput()
		if strings.Count(string(logs), "ready to accept connections") >= 2 {
			if probe := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-At", "-c", "select 1"); probe.Run() == nil {
				break
			}
		}
		if time.Since(start) > 90*time.Second {
			t.Fatal("PostgreSQL did not start: " + string(logs))
		}
		time.Sleep(500 * time.Millisecond)
	}
	return startControlSession(t, container)
}

// leading is the first word of a statement. Leading comments, blanks and
// semicolons are skipped first, as PostgreSQL does.
func leading(statement string) string {
	for {
		trimmed := strings.TrimLeft(statement, " \t\r\n;")
		if strings.HasPrefix(trimmed, "--") {
			if index := strings.IndexAny(trimmed, "\r\n"); index >= 0 {
				statement = trimmed[index:]
				continue
			}
			return ""
		}
		if strings.HasPrefix(trimmed, "/*") {
			if index := strings.Index(trimmed[2:], "*/"); index >= 0 {
				statement = trimmed[index+4:]
				continue
			}
			return ""
		}
		return strings.ToLower(strings.Fields(trimmed)[0])
	}
}

// reading reports whether a statement answers rows.
func reading(first string) bool {
	return first == "select" || first == "with" || first == "values" || first == "show" || first == "table" || first == "insert"
}
