package database_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chickinfry/chickinfry-go/server/database"
	"github.com/chickinfry/chickinfry-go/server/orm"
)

// This suite runs findFirst, text search and bulk changes against a real PostgreSQL 17
// and needs Docker. It starts one throwaway container and removes it. The rows and
// expected values are the ones test/verify-orm-pg.ts runs in chickinfry-js, so both
// runtimes are checked against one set of results.

type organization struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Note   *string `json:"note"`
	Weight int32   `json:"weight"`
}

type member struct {
	ID             string  `json:"id"`
	OrganizationID string  `json:"organization_id"`
	Email          string  `json:"email"`
	Nickname       *string `json:"nickname"`
}

type idOnly struct {
	ID string `json:"id"`
}

var organizationsTable = orm.Table{Name: "organizations", Primary: []string{"id"}, Columns: []orm.Column{
	{Name: "id", Kind: "id", Primary: true}, {Name: "name", Kind: "string"},
	{Name: "note", Kind: "string", Nullable: true}, {Name: "weight", Kind: "integer"},
}}
var membersTable = orm.Table{Name: "members", Primary: []string{"id"}, Columns: []orm.Column{
	{Name: "id", Kind: "id", Primary: true}, {Name: "organization_id", Kind: "id"},
	{Name: "email", Kind: "string"}, {Name: "nickname", Kind: "string", Nullable: true},
}}

func text(value string) *string { return &value }

// Shared data. Each id ends in the number the expected lists below use.
var organizationRows = []organization{
	{"11111111-1111-4111-8111-111111111111", "Acme", nil, 3},
	{"22222222-2222-4222-8222-222222222222", "acme corp", text("100%_done"), 1},
	{"33333333-3333-4333-8333-333333333333", "Bob's Bar", text("back\\slash"), 2},
	{"44444444-4444-4444-8444-444444444444", "\uac00\uac8c", text("\uc774\ubaa8\uc9c0 \U0001f414"), 5},
	{"55555555-5555-4555-8555-555555555555", "Zoo", nil, 4},
	{"66666666-6666-4666-8666-666666666666", "50_off", text(""), 1},
}
var memberRows = []member{
	{"aaaaaaaa-0000-4000-8000-000000000001", organizationRows[0].ID, "lee@example.com", text("chickinfry")},
	{"aaaaaaaa-0000-4000-8000-000000000002", organizationRows[0].ID, "kim@example.com", nil},
	{"aaaaaaaa-0000-4000-8000-000000000003", organizationRows[1].ID, "LEE@example.com", text("hen")},
	{"aaaaaaaa-0000-4000-8000-000000000004", organizationRows[2].ID, "park@example.com", text("")},
	{"aaaaaaaa-0000-4000-8000-000000000005", organizationRows[2].ID, "choi@example.com", text("50%pig")},
	{"aaaaaaaa-0000-4000-8000-000000000006", organizationRows[3].ID, "\ud55c\uae00@\uc608\uc2dc.\ud55c\uad6d", text("\ub2ed\U0001f414")},
}
var originalNicknames = []*string{text("chickinfry"), nil, text("hen"), text(""), text("50%pig"), text("\ub2ed\U0001f414")}

func organizationValues(row organization) map[string]any {
	var note any
	if row.Note != nil {
		note = *row.Note
	}
	return map[string]any{"id": row.ID, "name": row.Name, "note": note, "weight": row.Weight}
}

func memberValues(row member) map[string]any {
	var nickname any
	if row.Nickname != nil {
		nickname = *row.Nickname
	}
	return map[string]any{"id": row.ID, "organization_id": row.OrganizationID, "email": row.Email, "nickname": nickname}
}

// idNumber reads the last two digits of an id as the expected lists below spell them.
func idNumber(id string) int {
	value, err := strconv.Atoi(id[len(id)-2:])
	if err != nil {
		panic(err)
	}
	return value % 10
}

// Shared search cases: name, column, operator, search text, expected ids.
var searchCases = []struct {
	name, column, operator, value string
	expected                      []int
}{
	{"case matters", "name", "contains", "acme", []int{2}},
	{"case matters upper", "name", "contains", "Acme", []int{1}},
	{"starts with", "name", "startsWith", "Acme", []int{1}},
	{"starts with lower", "name", "startsWith", "acme", []int{2}},
	{"ends with", "name", "endsWith", "corp", []int{2}},
	{"percent inside", "note", "contains", "%", []int{2}},
	{"underscore inside", "note", "contains", "_", []int{2}},
	{"percent and underscore", "note", "contains", "100%_done", []int{2}},
	{"percent at the start", "note", "startsWith", "100%", []int{2}},
	{"underscore at the end", "note", "endsWith", "_done", []int{2}},
	{"percent that is not at the end", "note", "endsWith", "%done", []int{}},
	{"underscore in a name", "name", "contains", "0_o", []int{6}},
	{"underscore prefix", "name", "startsWith", "_", []int{}},
	{"underscore suffix", "name", "endsWith", "_off", []int{6}},
	{"backslash inside", "note", "contains", "\\", []int{3}},
	{"backslash before a letter", "note", "contains", "k\\s", []int{3}},
	{"backslash at the start", "note", "startsWith", "back\\", []int{3}},
	{"empty text skips null", "note", "contains", "", []int{2, 3, 4, 6}},
	{"empty text at the end", "note", "endsWith", "", []int{2, 3, 4, 6}},
	{"empty text on members", "nickname", "contains", "", []int{1, 3, 4, 5, 6}},
	{"hangul", "name", "contains", "\uac00\uac8c", []int{4}},
	{"hangul and emoji", "note", "contains", "\uc774\ubaa8\uc9c0 \U0001f414", []int{4}},
	{"emoji at the end", "nickname", "endsWith", "\U0001f414", []int{6}},
	{"hangul email", "email", "contains", "\uc608\uc2dc", []int{6}},
	{"email suffix", "email", "endsWith", "@example.com", []int{1, 2, 3, 4, 5}},
	{"email case", "email", "contains", "EXAMPLE", []int{}},
	{"quote in text", "name", "contains", "Bob's", []int{3}},
	{"sql injection", "name", "contains", "' or 1=1 --", []int{}},
	{"sql injection at the start", "name", "startsWith", "'; drop table organizations; --", []int{}},
	{"sql injection at the end", "name", "endsWith", "' or ''='", []int{}},
	{"nothing matches", "name", "contains", "zzz", []int{}},
	{"every o", "name", "contains", "o", []int{2, 3, 5, 6}},
}

// pgSession runs statements on one psql session inside the disposable container.
type pgSession struct {
	last    string
	input   io.WriteCloser
	output  *bufio.Reader
	failure *bytes.Buffer
}

func startSession(t *testing.T, container string) *pgSession {
	t.Helper()
	command := exec.Command("docker", "exec", "-i", container, "psql", "-U", "postgres", "-d", "postgres", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1")
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	failure := &bytes.Buffer{}
	command.Stderr = failure
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	session := &pgSession{input: input, output: bufio.NewReader(output), failure: failure}
	t.Cleanup(func() {
		_ = input.Close()
		_ = command.Wait()
	})
	return session
}

// runErr sends one statement and returns its output lines or an error without
// calling testing.T methods, so concurrent workers can report safely.
func (session *pgSession) runErr(statement string) ([]string, error) {
	const marker = "__CHIK_END__"
	if _, err := io.WriteString(session.input, statement+";\n\\echo "+marker+"\n"); err != nil {
		return nil, fmt.Errorf("psql input closed: %w %s", err, session.failure.String())
	}
	lines := []string{}
	for {
		line, err := session.output.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("psql stopped on %s: %w %s", statement, err, session.failure.String())
		}
		line = strings.TrimRight(line, "\r\n")
		if line == marker {
			return lines, nil
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
}

// run sends one statement and returns its output lines. A failed statement ends
// psql, which the next read reports.
func (session *pgSession) run(t *testing.T, statement string) []string {
	t.Helper()
	lines, err := session.runErr(statement)
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

var placeholder = regexp.MustCompile(`\$[0-9]+`)

// literalSQLErr binds parameters as quoted literals without calling testing.T methods.
func literalSQLErr(sql string, params []any) (string, error) {
	var bound strings.Builder
	last := 0
	for _, match := range placeholder.FindAllStringIndex(sql, -1) {
		index, err := strconv.Atoi(sql[match[0]+1 : match[1]])
		if err != nil || index < 1 || index > len(params) {
			return "", fmt.Errorf("statement %s has no value for %s", sql, sql[match[0]:match[1]])
		}
		var literal string
		switch value := params[index-1].(type) {
		case nil:
			literal = "null"
		case string:
			literal = "'" + strings.ReplaceAll(value, "'", "''") + "'"
		case int32:
			literal = strconv.FormatInt(int64(value), 10)
		case float64:
			// The host frame carries numbers as JSON, which brings integers back as float64.
			literal = strconv.FormatInt(int64(value), 10)
		default:
			return "", fmt.Errorf("unsupported test parameter %T", value)
		}
		bound.WriteString(sql[last:match[0]])
		bound.WriteString(literal)
		last = match[1]
	}
	bound.WriteString(sql[last:])
	return bound.String(), nil
}

// literalSQL binds parameters the way a driver would, as quoted literals with
// doubled quotes. PostgreSQL keeps standard_conforming_strings on, so a backslash
// stays an ordinary character inside a literal.
func literalSQL(t *testing.T, sql string, params []any) string {
	t.Helper()
	bound, err := literalSQLErr(sql, params)
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

// query returns the rows a statement selects, or its count, as the host frame does.
func (session *pgSession) query(t *testing.T, sql string, params []any) []json.RawMessage {
	t.Helper()
	session.last = sql
	bound := literalSQL(t, sql, params)
	if strings.HasPrefix(bound, "insert ") {
		session.run(t, bound)
		return []json.RawMessage{}
	}
	if strings.HasPrefix(bound, "with updated as (") || strings.HasPrefix(bound, "with deleted as (") {
		lines := session.run(t, bound)
		if len(lines) != 1 {
			t.Fatalf("count statement returned %q: %s", lines, bound)
		}
		return []json.RawMessage{json.RawMessage(`{"count":"` + lines[0] + `"}`)}
	}
	statement := "select coalesce(jsonb_agg(t), '[]'::jsonb) from (" + bound + ") t"
	if strings.HasPrefix(bound, "update ") {
		statement = "with changed as (" + bound + ") select coalesce(jsonb_agg(t), '[]'::jsonb) from changed t"
	}
	lines := session.run(t, statement)
	if len(lines) != 1 {
		t.Fatalf("statement returned %q: %s", lines, bound)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal([]byte(lines[0]), &rows); err != nil || rows == nil {
		t.Fatalf("rows are not JSON: %q %v", lines[0], err)
	}
	return rows
}

// pgConnection binds the ORM to the session. It counts statements apart from
// begin, commit and rollback, and advertises shared row locks inside a transaction.
func pgConnection(t *testing.T, session *pgSession) (*database.Connection, *int) {
	t.Helper()
	statements := new(int)
	connection := database.NewTestConnection(func(name string, input any) ([]byte, error) {
		frame, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		var request struct {
			Op     string
			SQL    string
			Params []any
		}
		if err := json.Unmarshal(frame, &request); err != nil {
			t.Fatal(err)
		}
		switch request.Op {
		case "begin":
			session.run(t, "begin")
			return []byte(`{"lease":3,"supportsShareLock":true}`), nil
		case "query", "exec":
			*statements++
			stored, err := json.Marshal(struct {
				Rows []json.RawMessage `json:"rows"`
			}{session.query(t, request.SQL, request.Params)})
			if err != nil {
				t.Fatal(err)
			}
			return stored, nil
		case "commit", "rollback":
			session.run(t, request.Op)
			return []byte("{}"), nil
		}
		return nil, fmt.Errorf("unexpected host call %s", frame)
	})
	return connection, statements
}

func dockerOutput(t *testing.T, args ...string) string {
	t.Helper()
	output, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s failed: %v %s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

func decodeRows[Row any](t *testing.T, rows []json.RawMessage, table orm.Table) []Row {
	t.Helper()
	decoded := []Row{}
	for _, row := range rows {
		value, err := orm.DecodeRow[Row](row, table)
		if err != nil {
			t.Fatalf("row %s: %v", row, err)
		}
		decoded = append(decoded, value)
	}
	return decoded
}

// idsOf reads the ids of rows without the strict row decoding, which needs every column.
// sameTexts compares nullable text columns by value; the pointers differ.
func sameTexts(left, right []*string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if (left[index] == nil) != (right[index] == nil) || left[index] != nil && *left[index] != *right[index] {
			return false
		}
	}
	return true
}

func idsOf(t *testing.T, rows []json.RawMessage) []string {
	t.Helper()
	ids := []string{}
	for _, row := range rows {
		var key idOnly
		if err := json.Unmarshal(row, &key); err != nil || key.ID == "" {
			t.Fatalf("row without an id: %s %v", row, err)
		}
		ids = append(ids, key.ID)
	}
	return ids
}

func TestORMFindFirstTextSearchAndManyChangesOnPostgreSQL(t *testing.T) {
	if output, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker is not available in CI: %v %s", err, output)
		}
		t.Skipf("docker is not available: %v %s", err, output)
	}
	container := fmt.Sprintf("chik-orm-go-%d", os.Getpid())
	// Record the name first so the cleanup removes the container even if docker
	// run creates it and then fails.
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", container).CombinedOutput() })
	// go test defaults to a 10-minute package timeout and this test finishes in
	// well under a minute, so 15 minutes outlasts a normal run without leaving a
	// container behind long if it panics, times out, or is signalled.
	const postgresContainerLifetime = 15 * time.Minute
	// The trailing "; exit $?" keeps sh as PID 1 so busybox timeout does not exec
	// PostgreSQL as PID 1, where SIGKILL from inside the PID namespace is ignored.
	expiryCommand := fmt.Sprintf("timeout -s KILL %d docker-entrypoint.sh postgres; exit $?", int(postgresContainerLifetime/time.Second))
	dockerOutput(t, "run", "-d", "--rm", "--name", container, "--tmpfs", "/var/lib/postgresql/data",
		"-e", "POSTGRES_PASSWORD=disposable", "--entrypoint", "sh", "postgres:17-alpine", "-c", expiryCommand)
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
	session := startSession(t, container)
	session.run(t, `drop table if exists members; drop table if exists organizations;
create table organizations (id uuid primary key, name text not null, note text null, weight integer not null);
create table members (id uuid primary key, organization_id uuid not null references organizations(id), email text not null, nickname text null)`)
	t.Log(strings.TrimSpace(dockerOutput(t, "exec", container, "psql", "-U", "postgres", "-At", "-c", "show server_version")))
	connection, statements := pgConnection(t, session)
	organizations := orm.Repository{Connection: connection, Table: organizationsTable}
	members := orm.Repository{Connection: connection, Table: membersTable}
	id, name, note, weight := orm.Field[string]{Name: "id"}, orm.TextField{Field: orm.Field[string]{Name: "name"}}, orm.TextField{Field: orm.Field[string]{Name: "note"}}, orm.Field[int32]{Name: "weight"}
	email, nickname := orm.TextField{Field: orm.Field[string]{Name: "email"}}, orm.TextField{Field: orm.Field[string]{Name: "nickname"}}
	before := func() int { return *statements }
	sent := func(start int) int { return *statements - start }
	mustFail := func(label string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s was accepted", label)
		}
	}
	seed := func() {
		t.Helper()
		session.run(t, "truncate members, organizations")
		organizationInserts, memberInserts := []map[string]any{}, []map[string]any{}
		for _, row := range organizationRows {
			organizationInserts = append(organizationInserts, organizationValues(row))
		}
		for _, row := range memberRows {
			memberInserts = append(memberInserts, memberValues(row))
		}
		if err := organizations.InsertMany(organizationInserts); err != nil {
			t.Fatal(err)
		}
		if err := members.InsertMany(memberInserts); err != nil {
			t.Fatal(err)
		}
	}
	nicknames := func() []*string {
		t.Helper()
		rows, err := members.FindMany(orm.FindMany{OrderBy: []orm.Order{id.Asc()}})
		if err != nil {
			t.Fatal(err)
		}
		found := []*string{}
		for _, row := range decodeRows[member](t, rows, membersTable) {
			found = append(found, row.Nickname)
		}
		return found
	}
	peek := startSession(t, container)
	peekNicknames := func() []*string {
		t.Helper()
		lines := peek.run(t, "select jsonb_agg(nickname order by id) from members")
		var found []*string
		if len(lines) != 1 || json.Unmarshal([]byte(lines[0]), &found) != nil {
			t.Fatalf("another connection could not read the nicknames: %q", lines)
		}
		return found
	}
	seed()

	// 1. Text search against PostgreSQL.
	search := func(label, column, operator, value string, expected []int, descending bool) {
		t.Helper()
		repository, field := organizations, orm.TextField{Field: orm.Field[string]{Name: column}}
		if column == "email" || column == "nickname" {
			repository, field = members, orm.TextField{Field: orm.Field[string]{Name: column}}
		}
		var filter orm.Filter
		switch operator {
		case "contains":
			filter = field.Contains(value)
		case "startsWith":
			filter = field.StartsWith(value)
		case "endsWith":
			filter = field.EndsWith(value)
		}
		order := id.Asc()
		if descending {
			order = id.Desc()
		}
		rows, err := repository.FindMany(orm.FindMany{Where: filter, OrderBy: []orm.Order{order}})
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		found := []int{}
		for _, id := range idsOf(t, rows) {
			found = append(found, idNumber(id))
		}
		if descending {
			slices.Reverse(found)
		}
		if !slices.Equal(found, expected) {
			t.Fatalf("%s: %s %s %q = %v; want %v", label, column, operator, value, found, expected)
		}
		if count, err := repository.Count(filter); err != nil || count != int64(len(expected)) {
			t.Fatalf("%s count = %d, %v; want %d", label, count, err, len(expected))
		}
		first, err := repository.FindFirst(orm.FindFirst{Where: filter, OrderBy: []orm.Order{id.Asc()}})
		if len(expected) == 0 {
			if err != nil || first != nil {
				t.Fatalf("%s first = %s, %v; want none", label, first, err)
			}
		} else {
			ids := idsOf(t, []json.RawMessage{first})
			if err != nil || len(ids) != 1 || idNumber(ids[0]) != expected[0] {
				t.Fatalf("%s first = %s, %v", label, first, err)
			}
		}
	}
	for _, test := range searchCases {
		search(test.name, test.column, test.operator, test.value, test.expected, false)
		search(test.name, test.column, test.operator, test.value, test.expected, true)
	}
	for _, test := range []struct {
		name   string
		filter orm.Filter
		expect []int
	}{
		{"not", orm.Not(name.Contains("o")), []int{1, 4}},
		{"and", orm.And(name.Contains("c"), name.EndsWith("e")), []int{1}},
		{"or", orm.Or(name.StartsWith("\uac00"), name.Contains("Zoo")), []int{4, 5}},
		{"not of or", orm.Not(orm.Or(name.Contains("o"), name.Contains("c"))), []int{4}},
		{"with a comparison", orm.And(name.Contains("a"), weight.Lte(2)), []int{2, 3}},
		{"null stays out", orm.And(note.Contains(""), name.Contains("o")), []int{2, 3, 6}},
	} {
		rows, err := organizations.FindMany(orm.FindMany{Where: test.filter, OrderBy: []orm.Order{id.Asc()}})
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		found := []int{}
		for _, id := range idsOf(t, rows) {
			found = append(found, idNumber(id))
		}
		count, err := organizations.Count(test.filter)
		if err != nil || !slices.Equal(found, test.expect) || count != int64(len(test.expect)) {
			t.Fatalf("%s = %v, %d, %v; want %v", test.name, found, count, err, test.expect)
		}
	}
	t.Logf("text search: %d cases match PostgreSQL", len(searchCases)+6)

	// Text search under a table alias must produce the same rows on PostgreSQL.
	for _, test := range []struct {
		label  string
		filter orm.Filter
		expect []int
	}{
		{"aliased contains", name.Contains("o"), []int{2, 3, 5, 6}},
		{"aliased startsWith", note.StartsWith("100%"), []int{2}},
		{"aliased endsWith", note.EndsWith("_done"), []int{2}},
		{"aliased composed", orm.And(note.Contains(""), orm.Not(name.EndsWith("f"))), []int{2, 3, 4}},
	} {
		params := []any{}
		predicate, err := organizations.CompileFilter(test.filter, "o", &params)
		if err != nil {
			t.Fatalf("%s compile: %v", test.label, err)
		}
		order, err := organizations.CompileOrderBy([]orm.Order{id.Asc()}, "o")
		if err != nil {
			t.Fatalf("%s order: %v", test.label, err)
		}
		aliasedRows := session.query(t, `select "o"."id" from "organizations" as "o" where `+predicate+` order by `+order, params)
		found := []int{}
		for _, rowID := range idsOf(t, aliasedRows) {
			found = append(found, idNumber(rowID))
		}
		if !slices.Equal(found, test.expect) {
			t.Fatalf("%s = %v; want %v", test.label, found, test.expect)
		}
	}
	t.Log("aliased text search: CompileFilter and CompileOrderBy match PostgreSQL")

	// 2. findFirst.
	start := before()
	first, err := organizations.FindFirst()
	if err != nil || first == nil {
		t.Fatalf("first row without a condition = %s, %v", first, err)
	}
	if firstID := idsOf(t, []json.RawMessage{first})[0]; !slices.ContainsFunc(organizationRows, func(row organization) bool { return firstID == row.ID }) {
		t.Fatalf("first row without a condition is not a stored row: %s", first)
	}
	if sent(start) != 1 || session.last != `select "id", "name", "note", "weight" from "organizations" limit $1` {
		t.Fatalf("findFirst sent %d statements, last %s", sent(start), session.last)
	}
	lightest := func(option orm.FindFirst) string {
		t.Helper()
		row, err := organizations.FindFirst(option)
		if err != nil {
			t.Fatal(err)
		}
		if row == nil {
			return ""
		}
		return idsOf(t, []json.RawMessage{row})[0]
	}
	ordered := []orm.Order{weight.Asc(), id.Asc()}
	offset := func(value int32) *int32 { return &value }
	for _, test := range []struct {
		option  orm.FindFirst
		want    string
		missing bool
	}{
		{orm.FindFirst{OrderBy: ordered}, organizationRows[1].ID, false},
		{orm.FindFirst{OrderBy: ordered, Offset: offset(1)}, organizationRows[5].ID, false},
		{orm.FindFirst{OrderBy: ordered, Offset: offset(2)}, organizationRows[2].ID, false},
		{orm.FindFirst{OrderBy: ordered, Offset: offset(6)}, "", true},
		{orm.FindFirst{OrderBy: []orm.Order{weight.Desc()}}, organizationRows[3].ID, false},
		{orm.FindFirst{Where: name.Contains("zzz")}, "", true},
	} {
		if got := lightest(test.option); got != test.want {
			t.Fatalf("findFirst %+v = %q; want %q", test.option, got, test.want)
		}
	}
	if sent(start) != 7 || session.last != `select "id", "name", "note", "weight" from "organizations" where "name" like $1 escape '\' limit $2` {
		t.Fatalf("findFirst sent %d statements, last %s", sent(start), session.last)
	}
	rows, err := organizations.FindMany(orm.FindMany{Where: name.Contains("acme"), OrderBy: []orm.Order{weight.Desc()}})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows for the order check = %d, %v", len(rows), err)
	}
	acme, err := organizations.FindFirst(orm.FindFirst{Where: name.Contains("acme"), OrderBy: []orm.Order{weight.Desc()}})
	if err != nil || !strings.HasSuffix(session.last, ` where "name" like $1 escape '\' order by "weight" desc limit $2`) {
		t.Fatalf("ordered find first = %s, %v, %s", acme, err, session.last)
	}
	stored := decodeRows[organization](t, []json.RawMessage{acme}, organizationsTable)[0]
	if err != nil || !reflect.DeepEqual(stored, organizationRows[1]) {
		t.Fatalf("findFirst row = %+v, %v; want %+v", stored, err, organizationRows[1])
	}
	acme, err = organizations.FindFirst(orm.FindFirst{Where: name.Eq("Acme")})
	stored = decodeRows[organization](t, []json.RawMessage{acme}, organizationsTable)[0]
	if err != nil || !reflect.DeepEqual(stored, organizationRows[0]) || stored.Note != nil {
		t.Fatalf("a NULL column must stay null: %+v, %v", stored, err)
	}
	var locked string
	err = connection.Transaction(func(tx *database.Connection) error {
		row, err := (orm.Repository{Connection: tx, Table: organizationsTable}).FindFirst(orm.FindFirst{Where: name.Contains("acme"), Lock: orm.LockShare})
		if err != nil {
			return err
		}
		locked = idsOf(t, []json.RawMessage{row})[0]
		return nil
	})
	if err != nil || locked != organizationRows[1].ID || !strings.HasSuffix(session.last, " limit $2 for share") || sent(start) != 11 {
		t.Fatalf("locked find first: %q, %v, %d statements, last %s", locked, err, sent(start), session.last)
	}
	start = before()
	_, err = organizations.FindFirst(orm.FindFirst{Lock: orm.LockShare})
	mustFail("a shared lock outside a transaction", err)
	_, err = members.FindFirst(orm.FindFirst{Where: orm.TextField{Field: id}.Contains("aaaa")})
	mustFail("text search on an id column", err)
	_, err = members.FindFirst(orm.FindFirst{Where: email.Contains("a\x00b")})
	mustFail("a NUL in the search text", err)
	if sent(start) != 0 {
		t.Fatalf("rejected reads reached PostgreSQL: %d", sent(start))
	}
	t.Log("findFirst: order, offset, lock, empty result and NULL columns match")

	// 3. updateMany and deleteMany.
	if !sameTexts(nicknames(), originalNicknames) {
		t.Fatalf("seed nicknames = %v", nicknames())
	}
	// A missing condition is refused before any SQL, so it cannot change the whole table.
	start = before()
	if count, err := members.UpdateMany(orm.Filter{}, map[string]any{"nickname": "x"}); err == nil || count != 0 {
		t.Fatal("UpdateMany accepted a missing condition")
	}
	if count, err := members.DeleteMany(orm.Filter{}); err == nil || count != 0 {
		t.Fatal("DeleteMany accepted a missing condition")
	}
	for _, patch := range []map[string]any{nil, {}, {"unknown": "x"}, {"id": "bbbbbbbb-0000-4000-8000-000000000001"}} {
		_, err := members.UpdateMany(email.Contains("lee"), patch)
		mustFail("an invalid patch", err)
	}
	for _, where := range []orm.Filter{orm.TextField{Field: id}.Contains("aaaa"), email.Contains("a\x00b")} {
		_, err := members.UpdateMany(where, map[string]any{"nickname": "x"})
		mustFail("an invalid condition", err)
		_, err = members.DeleteMany(where)
		mustFail("an invalid condition", err)
	}
	if sent(start) != 0 || !sameTexts(nicknames(), originalNicknames) {
		t.Fatalf("refused input reached PostgreSQL or changed rows: %d %v", sent(start), nicknames())
	}
	if count, err := members.UpdateMany(nickname.Contains("50%pig"), map[string]any{"nickname": "percent"}); err != nil || count != 1 {
		t.Fatalf("percent updateMany = %d, %v", count, err)
	}
	start = before()
	if count, err := members.UpdateMany(email.EndsWith("@example.com"), map[string]any{"nickname": "bulk"}); err != nil || count != 5 {
		t.Fatalf("updateMany = %d, %v", count, err)
	}
	if sent(start) != 1 || !strings.HasPrefix(session.last, "with updated as (update \"members\" set \"nickname\" = $1 where \"email\" like $2 escape '\\' returning 1)") {
		t.Fatalf("updateMany sent %d statements, last %s", sent(start), session.last)
	}
	if !sameTexts(nicknames(), []*string{text("bulk"), text("bulk"), text("bulk"), text("bulk"), text("bulk"), text("\ub2ed\U0001f414")}) {
		t.Fatalf("after updateMany: %v", nicknames())
	}
	start = before()
	if count, err := members.UpdateMany(email.StartsWith("LEE"), map[string]any{"nickname": "upper"}); err != nil || count != 1 || sent(start) != 1 {
		t.Fatalf("case-sensitive updateMany = %d, %v, %d statements", count, err, sent(start))
	}
	lee, err := members.FindFirst(orm.FindFirst{Where: email.Eq("lee@example.com")})
	if err != nil || decodeRows[member](t, []json.RawMessage{lee}, membersTable)[0].Nickname == nil || *decodeRows[member](t, []json.RawMessage{lee}, membersTable)[0].Nickname != "bulk" {
		t.Fatalf("startsWith LEE also changed lee@example.com: %s", lee)
	}
	if count, err := members.UpdateMany(email.Contains("nobody"), map[string]any{"nickname": "x"}); err != nil || count != 0 {
		t.Fatalf("updateMany with no match = %d, %v", count, err)
	}
	if count, err := members.UpdateMany(email.Contains("' or 1=1 --"), map[string]any{"nickname": "pwned"}); err != nil || count != 0 {
		t.Fatalf("injection updateMany = %d, %v", count, err)
	}
	if count, err := members.Count(nickname.Contains("pwned")); err != nil || count != 0 {
		t.Fatalf("an injection text changed rows: %d, %v", count, err)
	}
	if count, err := members.UpdateMany(orm.And(email.Contains("example.com"), nickname.Contains("upper")), map[string]any{"nickname": "third"}); err != nil || count != 1 {
		t.Fatalf("composed updateMany = %d, %v", count, err)
	}
	if !sameTexts(nicknames(), []*string{text("bulk"), text("bulk"), text("third"), text("bulk"), text("bulk"), text("\ub2ed\U0001f414")}) {
		t.Fatalf("after the second round: %v", nicknames())
	}

	seed()
	// Inside a transaction the change runs on that transaction and disappears when it rolls back.
	rollback := errors.New("roll it back")
	err = connection.Transaction(func(tx *database.Connection) error {
		count, err := (orm.Repository{Connection: tx, Table: membersTable}).UpdateMany(email.EndsWith("@example.com"), map[string]any{"nickname": "rolled back"})
		if err != nil || count != 5 {
			t.Fatalf("updateMany in a transaction = %d, %v", count, err)
		}
		if !strings.HasPrefix(session.last, "with updated as (update \"members\" set \"nickname\" = $1 where \"email\" like $2 escape '\\' returning 1)") {
			t.Fatalf("statement in a transaction: %s", session.last)
		}
		return rollback
	})
	if !errors.Is(err, rollback) || !sameTexts(nicknames(), originalNicknames) {
		t.Fatalf("a rolled back change was stored: %v %v", err, nicknames())
	}
	if !sameTexts(peekNicknames(), originalNicknames) {
		t.Fatalf("another connection read uncommitted rows: %v", peekNicknames())
	}
	committed := []*string{text("committed"), text("committed"), text("committed"), text("committed"), text("committed"), text("\ub2ed\U0001f414")}
	if err := connection.Transaction(func(tx *database.Connection) error {
		count, err := (orm.Repository{Connection: tx, Table: membersTable}).UpdateMany(email.EndsWith("@example.com"), map[string]any{"nickname": "committed"})
		if err != nil || count != 5 {
			t.Fatalf("updateMany in a transaction = %d, %v", count, err)
		}
		if !sameTexts(nicknames(), committed) {
			t.Fatalf("the transaction does not read its own change: %v", nicknames())
		}
		if !sameTexts(peekNicknames(), originalNicknames) {
			t.Fatalf("another connection read an uncommitted change: %v", peekNicknames())
		}
		return nil
	}); err != nil || !sameTexts(nicknames(), committed) || !sameTexts(peekNicknames(), committed) {
		t.Fatalf("a committed change was not stored: %v %v %v", err, nicknames(), peekNicknames())
	}

	seed()
	start = before()
	if count, err := members.DeleteMany(email.Contains("example.com")); err != nil || count != 5 || sent(start) != 1 {
		t.Fatalf("deleteMany = %d, %v, %d statements", count, err, sent(start))
	}
	if !strings.HasPrefix(session.last, "with deleted as (delete from \"members\" where \"email\" like $1 escape '\\' returning 1)") {
		t.Fatalf("deleteMany statement: %s", session.last)
	}
	if !sameTexts(nicknames(), []*string{text("\ub2ed\U0001f414")}) {
		t.Fatalf("deleteMany removed other rows: %v", nicknames())
	}
	if count, err := members.DeleteMany(email.Contains("\uc5c6\uc74c")); err != nil || count != 0 {
		t.Fatalf("deleteMany with no match = %d, %v", count, err)
	}
	if count, err := members.DeleteMany(email.Contains("'; drop table members; --")); err != nil || count != 0 {
		t.Fatalf("injection deleteMany = %d, %v", count, err)
	}
	if count, err := members.Count(); err != nil || count != 1 {
		t.Fatalf("rows left after deleteMany = %d, %v", count, err)
	}
	seed()
	failure := connection.Transaction(func(tx *database.Connection) error {
		count, err := (orm.Repository{Connection: tx, Table: membersTable}).DeleteMany(email.EndsWith("@example.com"))
		if err != nil || count != 5 {
			t.Fatalf("deleteMany in a transaction = %d, %v", count, err)
		}
		return rollback
	})
	count, err := members.Count()
	if !errors.Is(failure, rollback) || count != 6 || !sameTexts(nicknames(), originalNicknames) {
		t.Fatalf("a rolled back delete removed rows: %d %v %v", count, failure, nicknames())
	}
	t.Log("updateMany and deleteMany: counts, one statement each, transactions and refused input match")

	// 4. IncrementIf without a patch, including concurrent updates across separate connections.
	seed()
	orgKey := map[string]any{"id": organizationRows[0].ID}
	readOrg := func() organization {
		t.Helper()
		row, err := organizations.FindByID(orgKey)
		if err != nil || row == nil {
			t.Fatalf("FindByID = %s, %v", row, err)
		}
		return decodeRows[organization](t, []json.RawMessage{row}, organizationsTable)[0]
	}

	// Empty and nil patches increment only and preserve other columns.
	for _, patch := range []map[string]any{nil, {}} {
		beforeRow := readOrg()
		start = before()
		updated, err := organizations.IncrementIf(orgKey, weight.Lt(10), map[string]int32{"weight": 1}, patch)
		if err != nil || updated == nil || sent(start) != 1 {
			t.Fatalf("IncrementIf(patch=%v) = %s, %v, %d statements", patch, updated, err, sent(start))
		}
		if session.last != `update "organizations" set "weight" = "weight" + $1 where "id" = $2 and ("weight" < $3) returning "id", "name", "note", "weight"` {
			t.Fatalf("IncrementIf statement: %s", session.last)
		}
		got := decodeRows[organization](t, []json.RawMessage{updated}, organizationsTable)[0]
		if got.Weight != beforeRow.Weight+1 || got.Name != beforeRow.Name || got.Note != nil {
			t.Fatalf("IncrementIf(patch=%v) row = %+v; before = %+v", patch, got, beforeRow)
		}
	}

	// Non-empty patch increments and sets disjoint columns together.
	updated, err := organizations.IncrementIf(orgKey, weight.Lt(10), map[string]int32{"weight": 2}, map[string]any{"name": "Acme Updated"})
	if err != nil || updated == nil {
		t.Fatalf("IncrementIf with patch = %s, %v", updated, err)
	}
	got := decodeRows[organization](t, []json.RawMessage{updated}, organizationsTable)[0]
	if got.Weight != 7 || got.Name != "Acme Updated" {
		t.Fatalf("IncrementIf with patch row = %+v", got)
	}

	// Unmatched condition returns nil and leaves the row unchanged for every patch form.
	for _, patch := range []map[string]any{nil, {}, {"name": "Should Not Change"}} {
		row, err := organizations.IncrementIf(orgKey, weight.Lt(7), map[string]int32{"weight": 1}, patch)
		if err != nil || row != nil {
			t.Fatalf("unmatched IncrementIf(patch=%v) = %s, %v; want nil, nil", patch, row, err)
		}
	}
	if after := readOrg(); after.Weight != 7 || after.Name != "Acme Updated" {
		t.Fatalf("unmatched IncrementIf modified row: %+v", after)
	}

	// Rejected inputs send no SQL.
	start = before()
	for _, bad := range []struct {
		label string
		run   func() error
	}{
		{"nil amounts", func() error { _, err := organizations.IncrementIf(orgKey, weight.Lt(10), nil, nil); return err }},
		{"empty amounts", func() error {
			_, err := organizations.IncrementIf(orgKey, weight.Lt(10), map[string]int32{}, map[string]any{})
			return err
		}},
		{"overlap", func() error {
			_, err := organizations.IncrementIf(orgKey, weight.Lt(10), map[string]int32{"weight": 1}, map[string]any{"weight": int32(9)})
			return err
		}},
		{"empty condition", func() error {
			_, err := organizations.IncrementIf(orgKey, orm.Filter{}, map[string]int32{"weight": 1}, nil)
			return err
		}},
		{"unknown patch column", func() error {
			_, err := organizations.IncrementIf(orgKey, weight.Lt(10), map[string]int32{"weight": 1}, map[string]any{"missing": "x"})
			return err
		}},
		{"primary key patch column", func() error {
			_, err := organizations.IncrementIf(orgKey, weight.Lt(10), map[string]int32{"weight": 1}, map[string]any{"id": organizationRows[1].ID})
			return err
		}},
		{"Update nil patch", func() error { _, err := organizations.Update(orgKey, nil); return err }},
		{"Update empty patch", func() error { _, err := organizations.Update(orgKey, map[string]any{}); return err }},
		{"UpdateIf nil patch", func() error { _, err := organizations.UpdateIf(orgKey, weight.Lt(10), nil); return err }},
		{"UpdateIf empty patch", func() error { _, err := organizations.UpdateIf(orgKey, weight.Lt(10), map[string]any{}); return err }},
	} {
		mustFail(bad.label, bad.run())
	}
	if sent(start) != 0 {
		t.Fatalf("rejected IncrementIf/Update calls reached PostgreSQL: %d", sent(start))
	}

	// 20 concurrent calls on separate connections must never exceed limit 5.
	seed()
	if _, err := organizations.Update(orgKey, map[string]any{"weight": int32(0)}); err != nil {
		t.Fatal(err)
	}
	const workers = 20
	const limit int32 = 5
	sessions := make([]*pgSession, workers)
	for i := range sessions {
		sessions[i] = startSession(t, container)
	}
	type workerResult struct {
		row json.RawMessage
		err error
	}
	results := make([]workerResult, workers)
	ready := make(chan struct{})
	var wait sync.WaitGroup
	wait.Add(workers)
	for i := range workers {
		s := sessions[i]
		var patch map[string]any
		if i%2 == 1 {
			patch = map[string]any{}
		}
		conn := database.NewTestConnection(func(_ string, input any) ([]byte, error) {
			frame, err := json.Marshal(input)
			if err != nil {
				return nil, err
			}
			var request struct {
				SQL    string
				Params []any
			}
			if err := json.Unmarshal(frame, &request); err != nil {
				return nil, err
			}
			bound, err := literalSQLErr(request.SQL, request.Params)
			if err != nil {
				return nil, err
			}
			lines, err := s.runErr("with changed as (" + bound + ") select coalesce(jsonb_agg(t), '[]'::jsonb) from changed t")
			if err != nil {
				return nil, err
			}
			if len(lines) != 1 {
				return nil, fmt.Errorf("statement returned %q", lines)
			}
			var rows []json.RawMessage
			if err := json.Unmarshal([]byte(lines[0]), &rows); err != nil || rows == nil {
				return nil, fmt.Errorf("rows are not JSON: %q %v", lines[0], err)
			}
			return json.Marshal(struct {
				Rows []json.RawMessage `json:"rows"`
			}{rows})
		})
		repo := orm.Repository{Connection: conn, Table: organizationsTable}
		go func(index int) {
			defer wait.Done()
			<-ready
			row, err := repo.IncrementIf(orgKey, weight.Lt(limit), map[string]int32{"weight": 1}, patch)
			results[index] = workerResult{row: row, err: err}
		}(i)
	}
	// Hold the row on locker before releasing the workers, then poll
	// pg_stat_activity from a separate non-transactional observer connection
	// (a transaction would return a cached snapshot) until all 20 statements
	// are waiting for the row lock.
	locker := startSession(t, container)
	observer := startSession(t, container)
	locker.run(t, "begin")
	locker.run(t, "select weight from organizations where id = '"+organizationRows[0].ID+"' for update")
	close(ready)
	lockWaitDeadline := time.Now().Add(30 * time.Second)
	for {
		lines := observer.run(t, "select count(*) from pg_stat_activity where datname = current_database() and state = 'active' and wait_event_type = 'Lock' and query like '%organizations%' and pid <> pg_backend_pid()")
		if len(lines) == 1 && lines[0] == strconv.Itoa(workers) {
			break
		}
		if time.Now().After(lockWaitDeadline) {
			_, _ = locker.runErr("rollback")
			t.Fatalf("waiting for %d lock waits in pg_stat_activity, got %q", workers, lines)
		}
	}
	locker.run(t, "commit")
	wait.Wait()

	var weights []int32
	missed := 0
	for i, result := range results {
		if result.err != nil {
			t.Fatalf("worker %d failed: %v", i, result.err)
		}
		if result.row == nil {
			missed++
			continue
		}
		row, err := orm.DecodeRow[organization](result.row, organizationsTable)
		if err != nil {
			t.Fatalf("worker %d decode failed: %v", i, err)
		}
		weights = append(weights, row.Weight)
	}
	slices.Sort(weights)
	if !slices.Equal(weights, []int32{1, 2, 3, 4, 5}) || missed != workers-int(limit) {
		t.Fatalf("concurrent IncrementIf weights=%v missed=%d; want [1 2 3 4 5], %d", weights, missed, workers-int(limit))
	}
	if final := readOrg(); final.Weight != limit || final.Name != organizationRows[0].Name || final.Note != nil {
		t.Fatalf("final row after concurrent IncrementIf = %+v; want weight %d and name %q", final, limit, organizationRows[0].Name)
	}
	t.Logf("incrementIf: empty/nil patch, unmatched, rejected inputs and %d concurrent connections (limit %d) match PostgreSQL", workers, limit)
}
