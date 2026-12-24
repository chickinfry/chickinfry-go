package orm

import (
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

var keysetTable = Table{Name: "keyset_probe", Columns: []Column{
	{Name: "a", Kind: "integer"}, {Name: "b", Kind: "integer"}, {Name: "c", Kind: "integer"},
	{Name: "stamp", Kind: "timestamp"}, {Name: "label", Kind: "string"},
}}

func TestKeysetRowComparison(t *testing.T) {
	repository := Repository{Table: keysetTable}
	a, b, c := Field[int32]{Name: "a"}, Field[int32]{Name: "b"}, Field[int32]{Name: "c"}
	left := Field[string]{Name: "label"}
	stamp := Field[string]{Name: "stamp"}
	for _, test := range []struct {
		name   string
		filter Filter
		want   string
		params []any
	}{
		{"two columns", Or(a.Gt(4), And(a.Eq(4), b.Gt(7))), `("a", "b") > ($1, $2)`, []any{int32(4), int32(7)}},
		{"three columns nested", Or(a.Gt(4), And(a.Eq(4), Or(b.Gt(7), And(b.Eq(7), c.Gt(9))))), `("a", "b", "c") > ($1, $2, $3)`, []any{int32(4), int32(7), int32(9)}},
		{"three columns flat", Or(a.Gt(4), And(a.Eq(4), b.Gt(7)), And(a.Eq(4), b.Eq(7), c.Gt(9))), `("a", "b", "c") > ($1, $2, $3)`, []any{int32(4), int32(7), int32(9)}},
		{"three columns flat any order", Or(And(a.Eq(4), b.Eq(7), c.Gt(9)), a.Gt(4), And(a.Eq(4), b.Gt(7))), `("a", "b", "c") > ($1, $2, $3)`, []any{int32(4), int32(7), int32(9)}},
		{"descending", Or(a.Lt(4), And(a.Eq(4), b.Lt(7))), `("a", "b") < ($1, $2)`, []any{int32(4), int32(7)}},
		{"inclusive last column", Or(a.Gt(4), And(a.Eq(4), b.Gte(7))), `("a", "b") >= ($1, $2)`, []any{int32(4), int32(7)}},
		{"inclusive last of three", Or(a.Gt(4), And(a.Eq(4), b.Gt(7)), And(a.Eq(4), b.Eq(7), c.Gte(9))), `("a", "b", "c") >= ($1, $2, $3)`, []any{int32(4), int32(7), int32(9)}},
		{"mixed direction in nested form", Or(a.Gt(4), And(a.Eq(4), Or(b.Lt(7), And(b.Eq(7), c.Gt(9))))), "", nil},
		{"nested page with extra unequal pair", Or(a.Gt(4), And(a.Eq(4), Or(b.Gt(7), And(b.Eq(8), c.Gt(9))))), "", nil},
		{"equalities in any order", Or(a.Gt(4), And(b.Eq(7), a.Eq(4), c.Gte(9)), And(b.Eq(7), a.Eq(4), b.Gt(7))), "", nil},
		{"string and timestamp columns", Or(left.Gt("m"), And(left.Eq("m"), stamp.Gt("2026-10-14T00:00:00Z"))), `("label", "stamp") > ($1, $2)`, []any{"m", "2026-10-14T00:00:00Z"}},
		{"nested inside and", And(c.Eq(1), Or(a.Gt(4), And(a.Eq(4), b.Gt(7)))), `("c" = $1 and ("a", "b") > ($2, $3))`, []any{int32(1), int32(4), int32(7)}},
		{"nested inside not", Not(Or(a.Gt(4), And(a.Eq(4), b.Gt(7)))), `not (("a", "b") > ($1, $2))`, []any{int32(4), int32(7)}},
		{"nested or terms", Or(Or(a.Gt(4), And(a.Eq(4), b.Gt(7))), And(a.Eq(4), b.Eq(7), c.Gt(9))), `("a", "b", "c") > ($1, $2, $3)`, []any{int32(4), int32(7), int32(9)}},
		{"and inside and", Or(Or(a.Gt(4), And(a.Eq(4), b.Gt(7))), And(And(a.Eq(4), b.Eq(7)), c.Gt(9))), `(("a", "b") > ($1, $2) or (("a" = $3 and "b" = $4) and "c" > $5))`, []any{int32(4), int32(7), int32(4), int32(7), int32(9)}},

		{"mixed direction", Or(a.Gt(4), And(a.Eq(4), b.Lt(7))), "", nil},
		{"mixed direction three columns", Or(a.Gt(4), And(a.Eq(4), b.Lt(7)), And(a.Eq(4), b.Eq(7), c.Gt(9))), "", nil},
		{"inclusive first column", Or(a.Gte(4), And(a.Eq(4), b.Gt(7))), "", nil},
		{"inclusive middle column", Or(a.Gt(4), And(a.Eq(4), b.Gte(7)), And(a.Eq(4), b.Eq(7), c.Gte(9))), "", nil},
		{"different values", Or(a.Gt(4), And(a.Eq(5), b.Gt(7))), "", nil},
		{"different values three columns", Or(a.Gt(4), And(a.Eq(4), b.Gt(7)), And(a.Eq(4), b.Eq(8), c.Gt(9))), "", nil},
		{"different columns", Or(a.Gt(4), And(c.Eq(4), b.Gt(7))), "", nil},
		{"different timestamp instants", Or(stamp.Gt("2026-10-14T00:00:00Z"), And(stamp.Eq("2026-10-14T09:00:00+09:00"), a.Gt(1))), "", nil},
		{"missing middle term", Or(a.Gt(4), And(a.Eq(4), b.Eq(7), c.Gt(9))), "", nil},
		{"duplicate term length", Or(a.Gt(4), c.Gt(9), And(a.Eq(4), b.Gt(7))), "", nil},
		{"extra unrelated term", Or(a.Gt(4), And(a.Eq(4), b.Gt(7)), c.Gt(9)), "", nil},
		{"inclusive unrelated", Or(a.Gt(4), And(a.Eq(4), b.Gte(7)), And(a.Eq(4), b.Eq(7), c.Lt(9))), "", nil},
		{"membership child", Or(a.IsIn([]int32{4}), And(a.Eq(4), b.Gt(7))), "", nil},
		{"nested not child", Or(a.Gt(4), And(Not(a.Ne(4)), b.Gt(7))), "", nil},
		{"single term", Or(a.Gt(4)), "", nil},
		{"plain comparison", a.Gt(4), "", nil},
		{"plain disjunction", Or(a.Gt(4), b.Gt(7)), "", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			var legacy, params []any
			before, err := repository.render(test.filter, &legacy, 0, false)
			if err != nil {
				t.Fatal(err)
			}
			after, err := repository.filter(test.filter, &params, 0)
			if err != nil {
				t.Fatal(err)
			}
			if test.want == "" {
				if after != before || !reflect.DeepEqual(params, legacy) {
					t.Fatalf("filter changed: %q became %q", before, after)
				}
				return
			}
			if after != test.want || !reflect.DeepEqual(params, test.params) {
				t.Fatalf("filter = %q, %v; want %q, %v", after, params, test.want, test.params)
			}
			if after == before {
				t.Fatalf("filter was not rewritten: %q", after)
			}
		})
	}
	var params []any
	if _, err := repository.filter(Or(a.Gt(4), And(a.Eq(4), Field[string]{Name: "label"}.Eq("x"))), &params, 0); err != nil {
		t.Fatalf("independent column error: %v", err)
	}
	if _, err := repository.filter(Or(Field[int32]{Name: "a"}.Gt(4), And(Field[string]{Name: "label"}.Eq("\xff"), a.Gt(1))), &params, 0); err == nil {
		t.Fatal("invalid value skipped column type validation")
	}
}

// keysetCases are run against PostgreSQL through both shapes.
var keysetCases = []struct {
	name     string
	filter   Filter
	params   []any
	legacy   string
	legacyTo []any
}{
	{"two columns", Or(Field[int32]{Name: "a"}.Gt(2), And(Field[int32]{Name: "a"}.Eq(2), Field[int32]{Name: "b"}.Gt(20))), []any{int32(2), int32(20)}, "", nil},
	{"two columns inclusive", Or(Field[int32]{Name: "a"}.Gt(2), And(Field[int32]{Name: "a"}.Eq(2), Field[int32]{Name: "b"}.Gte(20))), []any{int32(2), int32(20)}, "", nil},
	{"three columns", Or(Field[int32]{Name: "a"}.Gt(2), And(Field[int32]{Name: "a"}.Eq(2), Or(Field[int32]{Name: "b"}.Gt(20), And(Field[int32]{Name: "b"}.Eq(20), Field[int32]{Name: "c"}.Gt(200))))), []any{int32(2), int32(20), int32(200)}, "", nil},
	{"three columns inclusive", Or(Field[int32]{Name: "a"}.Gt(2), And(Field[int32]{Name: "a"}.Eq(2), Field[int32]{Name: "b"}.Gt(20)), And(Field[int32]{Name: "a"}.Eq(2), Field[int32]{Name: "b"}.Eq(20), Field[int32]{Name: "c"}.Gte(200))), []any{int32(2), int32(20), int32(200)}, "", nil},
	{"descending", Or(Field[int32]{Name: "a"}.Lt(2), And(Field[int32]{Name: "a"}.Eq(2), Field[int32]{Name: "b"}.Lt(20))), []any{int32(2), int32(20)}, "", nil},
	{"null in a", Or(Field[int32]{Name: "a"}.Gt(5), And(Field[int32]{Name: "a"}.Eq(5), Field[int32]{Name: "b"}.Gt(0))), []any{int32(5), int32(0)}, "", nil},
	{"null in b", Or(Field[int32]{Name: "a"}.Gt(1), And(Field[int32]{Name: "a"}.Eq(1), Field[int32]{Name: "b"}.Gt(0))), []any{int32(1), int32(0)}, "", nil},
}

var (
	keysetOnce              sync.Once
	keysetContainer         string
	keysetDockerUnavailable error
	keysetStartErr          error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if keysetContainer != "" {
		_, _ = exec.Command("docker", "rm", "-f", keysetContainer).CombinedOutput()
	}
	os.Exit(code)
}

func startKeysetPostgres() {
	if output, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		keysetDockerUnavailable = fmt.Errorf("%v %s", err, output)
		return
	}
	// Record the name first so TestMain removes the container even if docker run
	// creates it and then fails.
	keysetContainer = fmt.Sprintf("chik-orm-keyset-%d", os.Getpid())
	if output, err := exec.Command("docker", "run", "-d", "--rm", "--name", keysetContainer, "--tmpfs", "/var/lib/postgresql/data",
		"-e", "POSTGRES_PASSWORD=disposable", "--entrypoint", "sh", "postgres:17-alpine", "-c", postgresExpiryCommand).CombinedOutput(); err != nil {
		keysetStartErr = fmt.Errorf("docker run failed: %v %s", err, output)
		return
	}
	// The entrypoint first runs an init server on the socket psql uses and then restarts.
	// The log reports "ready to accept connections" once for each, so wait for the second.
	for start := time.Now(); ; {
		logs, _ := exec.Command("docker", "logs", keysetContainer).CombinedOutput()
		if strings.Count(string(logs), "ready to accept connections") >= 2 {
			if probe := exec.Command("docker", "exec", keysetContainer, "psql", "-U", "postgres", "-At", "-c", "select 1"); probe.Run() == nil {
				return
			}
		}
		if time.Since(start) > 90*time.Second {
			keysetStartErr = fmt.Errorf("PostgreSQL did not start: %s", logs)
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func ensureKeysetPostgres(t *testing.T) {
	t.Helper()
	if os.Getenv("ORM_KEYSET_PSQL") != "" {
		return
	}
	keysetOnce.Do(startKeysetPostgres)
	if keysetDockerUnavailable != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker is not available in CI: %v", keysetDockerUnavailable)
		}
		t.Skipf("docker is not available: %v", keysetDockerUnavailable)
	}
	if keysetStartErr != nil {
		t.Fatalf("failed to start PostgreSQL container: %v", keysetStartErr)
	}
}

// postgresContainerLifetime bounds each disposable PostgreSQL container.
// go test defaults to a 10-minute package timeout and these tests finish in
// well under a minute, so 15 minutes outlasts a normal run without leaving a
// container behind long if a test panics, times out, or is signalled.
const postgresContainerLifetime = 15 * time.Minute

// postgresExpiryCommand runs PostgreSQL under busybox timeout so the container
// stops itself and --rm removes it. The trailing "; exit $?" keeps sh as PID 1;
// without it sh execs timeout, busybox timeout execs PostgreSQL as PID 1, and
// SIGKILL sent from inside the container PID namespace is ignored.
var postgresExpiryCommand = fmt.Sprintf("timeout -s KILL %d docker-entrypoint.sh postgres; exit $?", int(postgresContainerLifetime/time.Second))

// keysetSQL runs one statement and returns its single column of output lines.
func keysetSQL(t *testing.T, sql string) string {
	t.Helper()
	var command *exec.Cmd
	if custom := os.Getenv("ORM_KEYSET_PSQL"); custom != "" {
		command = exec.Command("sh", "-c", custom+" -X -q -A -t -v ON_ERROR_STOP=1")
	} else {
		ensureKeysetPostgres(t)
		command = exec.Command("docker", "exec", "-i", keysetContainer, "psql", "-U", "postgres", "-d", "postgres", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1")
	}
	command.Stdin = strings.NewReader(sql)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("psql failed: %v\n%s\n%s", err, output, sql)
	}
	return string(output)
}

// keysetLiteral replaces placeholders with literals so psql needs no driver.
func keysetLiteral(sql string, params []any) string {
	for index, value := range params {
		sql = strings.ReplaceAll(sql, fmt.Sprintf("$%d", index+1), fmt.Sprintf("%v", value))
	}
	return sql
}

func TestKeysetRowComparisonOnPostgres(t *testing.T) {
	ensureKeysetPostgres(t)
	repository := Repository{Table: keysetTable}
	version := strings.TrimSpace(keysetSQL(t, "show server_version;"))
	if !strings.HasPrefix(version, "17.") {
		t.Fatalf("want PostgreSQL 17, got %q", version)
	}
	keysetSQL(t, `drop table if exists keyset_probe;
create table keyset_probe (a int, b int, c int, id int);
insert into keyset_probe values
	(1, 10, 100, 1), (1, 10, 100, 2), (1, 10, 300, 3), (1, 20, 100, 4), (1, 20, 200, 5), (1, 20, 200, 6), (1, 30, 100, 7),
	(1, null, 100, 8), (1, null, null, 9), (1, 20, null, 10),
	(2, 10, 100, 11), (2, 10, 100, 12), (2, 10, 300, 13), (2, 20, 100, 14), (2, 20, 200, 15), (2, 20, 200, 16), (2, 30, 100, 17),
	(2, null, 100, 18), (2, null, null, 19), (2, 20, null, 20),
	(3, 10, 100, 21), (3, 10, 300, 22), (3, 20, 100, 23), (3, 20, 200, 24),
	(null, 10, 100, 25), (null, null, 100, 26), (null, 20, null, 27), (4, null, 5, 28), (null, null, null, 29),
	(5, 20, 200, 30), (0, 20, 200, 31), (-1, 5, 5, 32), (2, -1, 900, 33), (2, 20, 199, 34), (2, 20, 201, 35), (2, 30, null, 36);
`)
	check := func(name, legacy, current string) {
		t.Helper()
		for _, order := range []string{"a, b, c, id", "a, b, c desc, id", "a desc, b desc, c, id"} {
			before := keysetSQL(t, "select json_agg(t) from (select id, a, b, c from keyset_probe where "+legacy+" order by "+order+" limit 7 offset 2) t;")
			after := keysetSQL(t, "select json_agg(t) from (select id, a, b, c from keyset_probe where "+current+" order by "+order+" limit 7 offset 2) t;")
			if before != after {
				t.Fatalf("%s (%s) differs\n%s\n%s", name, order, before, after)
			}
			if strings.TrimSpace(before) == "null" {
				t.Fatalf("%s (%s) matched no rows", name, order)
			}
		}
		without := keysetSQL(t, "select json_agg(t) from (select id, a, b, c from keyset_probe where not ("+legacy+") order by a, b, c, id) t;")
		withoutAfter := keysetSQL(t, "select json_agg(t) from (select id, a, b, c from keyset_probe where not ("+current+") order by a, b, c, id) t;")
		if without != withoutAfter {
			t.Fatalf("%s under not differs\n%s\n%s", name, without, withoutAfter)
		}
		t.Logf("%s: %s", name, strings.TrimSpace(keysetSQL(t, "select json_agg(t) from (select id from keyset_probe where "+current+" order by a, b, c, id) t;")))
	}
	for _, test := range keysetCases {
		t.Run(test.name, func(t *testing.T) {
			var legacyParams, params []any
			legacy, err := repository.render(test.filter, &legacyParams, 0, false)
			if err != nil {
				t.Fatal(err)
			}
			current, err := repository.filter(test.filter, &params, 0)
			if err != nil {
				t.Fatal(err)
			}
			if legacy == current {
				t.Fatalf("filter was not rewritten: %q", current)
			}
			if !reflect.DeepEqual(params, test.params) {
				t.Fatalf("params = %v, want %v", params, test.params)
			}
			check(test.name, keysetLiteral(legacy, legacyParams), keysetLiteral(current, params))
		})
	}
}

func TestKeysetRowComparisonWithNullValues(t *testing.T) {
	ensureKeysetPostgres(t)
	keysetSQL(t, `drop table if exists null_probe;
create table null_probe (a int, b int, id int);
insert into null_probe values (1, 10, 1), (1, null, 2), (null, 10, 3), (null, null, 4), (2, null, 5), (null, 1, 6), (2, 5, 7);
`)
	for _, pair := range [][2]string{
		{`("a" > 1 or ("a" = 1 and "b" > NULL))`, `("a", "b") > (1, NULL)`},
		{`("a" > NULL or ("a" = NULL and "b" > 10))`, `("a", "b") > (NULL, 10)`},
		{`("a" > 1 or ("a" = 1 and "b" >= NULL))`, `("a", "b") >= (1, NULL)`},
		{`("a" < 2 or ("a" = 2 and "b" < NULL))`, `("a", "b") < (2, NULL)`},
	} {
		legacy := keysetSQL(t, "select json_agg(t) from (select id, a, b from null_probe where "+pair[0]+" order by id) t;\nselect json_agg(t) from (select id, a, b from null_probe where not ("+pair[0]+") order by id) t;")
		current := keysetSQL(t, "select json_agg(t) from (select id, a, b from null_probe where "+pair[1]+" order by id) t;\nselect json_agg(t) from (select id, a, b from null_probe where not ("+pair[1]+") order by id) t;")
		if legacy != current {
			t.Fatalf("%s differs from %s\n%s\n%s", pair[0], pair[1], legacy, current)
		}
		if strings.TrimSpace(legacy) == "null\nnull" {
			t.Fatalf("%s matched no rows", pair[0])
		}
	}
}

func TestKeysetRowComparisonUsesIndexCondition(t *testing.T) {
	ensureKeysetPostgres(t)
	repository := Repository{Table: keysetTable}
	keysetSQL(t, `drop table if exists keyset_index;
create table keyset_index (a int, b int, c int, id int);
insert into keyset_index select g / 50, g % 50, g, g from generate_series(1, 300000) g;
create index keyset_index_page on keyset_index (a, b, c, id);
analyze keyset_index;
`)
	a, b, c := Field[int32]{Name: "a"}, Field[int32]{Name: "b"}, Field[int32]{Name: "c"}
	for _, test := range []struct {
		name   string
		filter Filter
	}{
		{"two columns", Or(a.Gt(3000), And(a.Eq(3000), b.Gt(20)))},
		{"three columns", Or(a.Gt(3000), And(a.Eq(3000), Or(b.Gt(20), And(b.Eq(20), c.Gt(150020)))))},
	} {
		t.Run(test.name, func(t *testing.T) {
			var legacyParams, params []any
			legacy, err := repository.render(test.filter, &legacyParams, 0, false)
			if err != nil {
				t.Fatal(err)
			}
			current, err := repository.filter(test.filter, &params, 0)
			if err != nil {
				t.Fatal(err)
			}
			plans := []string{}
			for _, shape := range []string{keysetLiteral(legacy, legacyParams), keysetLiteral(current, params)} {
				rows := keysetSQL(t, "select json_agg(t) from (select id from keyset_index where "+shape+" order by a, b, c, id limit 20) t;")
				plan := keysetSQL(t, "explain (format text, costs off, timing off, analyze) select id from keyset_index where "+shape+" order by a, b, c, id limit 20;")
				plans = append(plans, plan)
				t.Logf("plan:\n%srows: %s", plan, strings.TrimSpace(rows))
			}
			if !strings.Contains(plans[1], "Index Cond: (ROW(a, b") {
				t.Fatalf("row comparison is not an index condition:\n%s", plans[1])
			}
			if strings.Contains(plans[0], "Index Cond:") {
				t.Fatalf("disjunction unexpectedly became an index condition:\n%s", plans[0])
			}
			if !strings.Contains(plans[0], "Filter:") {
				t.Fatalf("disjunction is not a filter:\n%s", plans[0])
			}
		})
	}
}
