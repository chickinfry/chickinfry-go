package database_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/chickinfry/chickinfry-go/server/database"
	"github.com/chickinfry/chickinfry-go/server/host"
	"github.com/chickinfry/chickinfry-go/server/orm"
)

func repositoryForTest(t *testing.T, query func(string, []any) ([]json.RawMessage, error)) orm.Repository {
	t.Helper()
	connection := database.NewTestConnection(func(name string, input any) ([]byte, error) {
		frame, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		var request struct {
			SQL    string
			Params []any
			RID    int64
			Op     string
		}
		if err := json.Unmarshal(frame, &request); err != nil {
			t.Fatal(err)
		}
		if name != "db" || request.RID != 1 || request.Op != "query" {
			t.Fatalf("unexpected host call: %s %s", name, frame)
		}
		rows, err := query(request.SQL, request.Params)
		if err != nil {
			return nil, err
		}
		return json.Marshal(struct {
			Rows []json.RawMessage `json:"rows"`
		}{rows})
	})
	return orm.Repository{Connection: connection, Table: orm.Table{Name: "items", Primary: []string{"tenant", "id"}, Columns: []orm.Column{
		{Name: "tenant", Kind: "string", Primary: true}, {Name: "id", Kind: "integer", Primary: true},
		{Name: "name", Kind: "string"}, {Name: "count", Kind: "integer", Optional: true},
		{Name: "created_at", Kind: "timestamp", Optional: true},
	}}}
}

func TestORMUpsertUsesCompleteConflictKeyAndOnlySuppliedMutableValues(t *testing.T) {
	want := json.RawMessage(`{"tenant":"t","id":1,"name":"new","count":3,"created_at":"2026-10-26T00:00:00.000Z"}`)
	calls := 0
	repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
		calls++
		if !strings.Contains(sql, `on conflict ("tenant", "id") do update set "name" = excluded."name", "count" = excluded."count" returning `) || strings.Contains(sql, `"created_at" =`) {
			t.Fatalf("incorrect upsert: %s", sql)
		}
		if !reflect.DeepEqual(params, []any{"t", float64(1), "new", float64(3)}) {
			t.Fatalf("incorrect upsert values: %v", params)
		}
		return []json.RawMessage{want}, nil
	})
	row, err := repository.Upsert(map[string]any{"tenant": "t", "id": int32(1), "name": "new", "count": int32(3)})
	if err != nil || string(row) != string(want) {
		t.Fatalf("upsert result = %s, %v", row, err)
	}
	for _, values := range []map[string]any{
		{"tenant": "t", "name": "missing key"},
		{"tenant": "t", "id": int32(1)},
		{"tenant": "t", "id": int32(1), "name": "n", "unknown": "x"},
	} {
		if _, err := repository.Upsert(values); err == nil {
			t.Fatal("invalid upsert accepted")
		}
	}
	repository.Table.Columns[2].Optional = true
	if _, err := repository.Upsert(map[string]any{"tenant": "t", "id": int32(1)}); err == nil {
		t.Fatal("upsert without mutable values accepted")
	}
	if calls != 1 {
		t.Fatalf("invalid upsert reached I/O: %d", calls)
	}
}

func TestORMFindManyRendersKeysetPageAsRowComparison(t *testing.T) {
	limit := int32(25)
	tenant, name, count := orm.Field[string]{Name: "tenant"}, orm.Field[string]{Name: "name"}, orm.Field[int32]{Name: "count"}
	for _, test := range []struct {
		name   string
		where  orm.Filter
		want   string
		params []any
	}{
		{"two columns", orm.Or(count.Gt(7), orm.And(count.Eq(7), name.Gt("m"))),
			`where ("count", "name") > ($1, $2) order by "count" desc, "name" desc limit $3`, []any{float64(7), "m", float64(25)}},
		{"three columns", orm.Or(tenant.Gt("t"), orm.And(tenant.Eq("t"), orm.Or(count.Gt(7), orm.And(count.Eq(7), name.Gt("m"))))),
			`where ("tenant", "count", "name") > ($1, $2, $3) order by "count" desc, "name" desc limit $4`, []any{"t", float64(7), "m", float64(25)}},
		{"mixed direction stays", orm.Or(count.Gt(7), orm.And(count.Eq(7), name.Lt("m"))),
			`where ("count" > $1 or ("count" = $2 and "name" < $3)) order by "count" desc, "name" desc limit $4`, []any{float64(7), float64(7), "m", float64(25)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
				if !strings.HasSuffix(sql, test.want) || !reflect.DeepEqual(params, test.params) {
					t.Fatalf("find many: %s %v", sql, params)
				}
				return []json.RawMessage{json.RawMessage(`{"tenant":"t","id":1,"name":"n","count":1}`)}, nil
			})
			rows, err := repository.FindMany(orm.FindMany{Where: test.where,
				OrderBy: []orm.Order{count.Desc(), name.Desc()}, Limit: &limit})
			if err != nil || len(rows) != 1 {
				t.Fatalf("find result: %v %v", rows, err)
			}
		})
	}
}

func TestORMFindManyOrdersFilteredRowsWithBoundPagination(t *testing.T) {
	repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
		if !strings.Contains(sql, `where ("count" in ($1, $2) and "name" <> $3) order by "count" desc, "id" asc limit $4 offset $5`) || !reflect.DeepEqual(params, []any{float64(1), float64(2), "excluded", float64(3), float64(4)}) {
			t.Fatalf("find many: %s %v", sql, params)
		}
		return []json.RawMessage{}, nil
	})
	rows, err := repository.FindMany(orm.FindMany{
		Where:   orm.And(orm.Field[int32]{Name: "count"}.IsIn([]int32{1, 2}), orm.Field[string]{Name: "name"}.Ne("excluded")),
		OrderBy: []orm.Order{orm.Field[int32]{Name: "count"}.Desc(), orm.Field[int32]{Name: "id"}.Asc()},
		Limit:   new(int32(3)), Offset: new(int32(4)),
	})
	if err != nil || len(rows) != 0 {
		t.Fatalf("empty find result: %v %v", rows, err)
	}
}

func TestORMIncrementCombinesAtomicAdditionAndConditionalPatch(t *testing.T) {
	want := json.RawMessage(`{"count":4}`)
	calls := 0
	repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
		calls++
		if calls == 1 {
			if !strings.Contains(sql, `set "count" = "count" + $1 where "tenant" = $2 and "id" = $3 returning `) || !reflect.DeepEqual(params, []any{float64(1), "t", float64(1)}) {
				t.Fatalf("increment: %s %v", sql, params)
			}
		} else {
			if !strings.Contains(sql, `set "count" = "count" + $1, "name" = $2 where "tenant" = $3 and "id" = $4 and ("count" < $5) returning `) || !reflect.DeepEqual(params, []any{float64(-1), "changed", "t", float64(1), float64(5)}) {
				t.Fatalf("conditional increment: %s %v", sql, params)
			}
		}
		return []json.RawMessage{want}, nil
	})
	key := map[string]any{"tenant": "t", "id": int32(1)}
	if row, err := repository.Increment(key, map[string]int32{"count": 1}); err != nil || string(row) != string(want) {
		t.Fatalf("increment = %s, %v", row, err)
	}
	if row, err := repository.IncrementIf(key, orm.Field[int32]{Name: "count"}.Lt(5), map[string]int32{"count": -1}, map[string]any{"name": "changed"}); err != nil || string(row) != string(want) {
		t.Fatalf("conditional increment = %s, %v", row, err)
	}
	for _, amounts := range []map[string]int32{nil, {}, {"count": 0}, {"id": 1}, {"name": 1}, {"unknown": 1}} {
		if _, err := repository.Increment(key, amounts); err == nil {
			t.Fatalf("invalid increment accepted: %v", amounts)
		}
	}
	for _, test := range []struct {
		condition orm.Filter
		patch     map[string]any
	}{
		{orm.Filter{}, map[string]any{"name": "n"}},
		{orm.Filter{}, nil},
		{orm.Filter{}, map[string]any{}},
		{orm.Field[int32]{Name: "count"}.Lt(5), map[string]any{"count": int32(2)}},
	} {
		if _, err := repository.IncrementIf(key, test.condition, map[string]int32{"count": 1}, test.patch); err == nil {
			t.Fatal("invalid conditional increment accepted")
		}
	}
	if calls != 2 {
		t.Fatalf("invalid increment reached I/O: %d", calls)
	}
}

func TestORMIncrementIfWithoutPatch(t *testing.T) {
	want := json.RawMessage(`{"count":2}`)
	var statements []string
	var paramsList [][]any
	var reply []json.RawMessage
	var hostErr error
	repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
		statements = append(statements, sql)
		paramsList = append(paramsList, params)
		return reply, hostErr
	})
	key := map[string]any{"tenant": "t", "id": int32(1)}
	condition := orm.Field[int32]{Name: "count"}.Lt(5)
	amounts := map[string]int32{"count": 1}

	reply = []json.RawMessage{want}
	for _, patch := range []map[string]any{nil, {}} {
		row, err := repository.IncrementIf(key, condition, amounts, patch)
		if err != nil || string(row) != string(want) {
			t.Fatalf("IncrementIf(patch=%v) = %s, %v; want %s", patch, row, err, want)
		}
	}
	wantSQL := `update "items" set "count" = "count" + $1 where "tenant" = $2 and "id" = $3 and ("count" < $4) returning "tenant", "id", "name", "count", "created_at"::text as "created_at"`
	wantParams := []any{float64(1), "t", float64(1), float64(5)}
	if len(statements) != 2 || statements[0] != wantSQL || statements[1] != wantSQL || !reflect.DeepEqual(paramsList[0], wantParams) || !reflect.DeepEqual(paramsList[1], wantParams) {
		t.Fatalf("statements = %q params = %v; want %q %v", statements, paramsList, wantSQL, wantParams)
	}

	reply = []json.RawMessage{}
	for _, patch := range []map[string]any{nil, {}} {
		row, err := repository.IncrementIf(key, condition, amounts, patch)
		if row != nil || err != nil {
			t.Fatalf("unmatched IncrementIf(patch=%v) = %s, %v; want nil, nil", patch, row, err)
		}
	}
	hostErr = &host.Error{Code: "40001"}
	if row, err := repository.IncrementIf(key, condition, amounts, nil); row != nil || !errors.Is(err, hostErr) {
		t.Fatalf("host error lost: %s, %v", row, err)
	}
	hostErr = nil

	sentBefore := len(statements)
	for _, test := range []struct {
		name    string
		amounts map[string]int32
		patch   map[string]any
		wantErr string
	}{
		{"nil amounts nil patch", nil, nil, "increment requires amounts"},
		{"empty amounts empty patch", map[string]int32{}, map[string]any{}, "increment requires amounts"},
		{"empty amounts with patch", map[string]int32{}, map[string]any{"name": "n"}, "increment requires amounts"},
		{"zero amount nil patch", map[string]int32{"count": 0}, nil, "increments require mutable integer columns and nonzero amounts"},
		{"primary key amount nil patch", map[string]int32{"id": 1}, nil, "increments require mutable integer columns and nonzero amounts"},
		{"string amount nil patch", map[string]int32{"name": 1}, nil, "increments require mutable integer columns and nonzero amounts"},
		{"unknown amount nil patch", map[string]int32{"missing": 1}, nil, "unknown ORM column"},
		{"overlap", map[string]int32{"count": 1}, map[string]any{"count": int32(2)}, "column cannot be incremented and set together"},
		{"unknown patch column", amounts, map[string]any{"missing": "x"}, "unknown ORM column"},
		{"primary key patch column", amounts, map[string]any{"id": int32(2)}, "primary key is immutable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := repository.IncrementIf(key, condition, test.amounts, test.patch); err == nil || err.Error() != test.wantErr {
				t.Fatalf("IncrementIf(%s) err = %v; want %q", test.name, err, test.wantErr)
			}
		})
	}
	for _, patch := range []map[string]any{nil, {}} {
		if _, err := repository.Update(key, patch); err == nil {
			t.Fatalf("Update(patch=%v) accepted", patch)
		}
		if _, err := repository.UpdateIf(key, condition, patch); err == nil {
			t.Fatalf("UpdateIf(patch=%v) accepted", patch)
		}
	}
	if len(statements) != sentBefore {
		t.Fatalf("rejected calls reached I/O: %d", len(statements)-sentBefore)
	}
}

func TestORMConditionalMutationsPreserveNestedPredicate(t *testing.T) {
	want := json.RawMessage(`{"tenant":"t","id":1,"name":"changed","count":3,"created_at":"2026-10-26T00:00:00.000Z"}`)
	selection := ` returning "tenant", "id", "name", "count", "created_at"::text as "created_at"`
	key := map[string]any{"tenant": "t", "id": int32(1)}
	patch := map[string]any{"name": "changed"}
	count, name := orm.Field[int32]{Name: "count"}, orm.Field[string]{Name: "name"}
	condition := orm.And(count.Gte(2), orm.Or(name.Eq("old"), orm.Not(count.IsIn([]int32{8, 9}))))
	for _, test := range []struct {
		name      string
		increment bool
		sql       string
		params    []any
	}{
		{
			name:   "UpdateIf",
			sql:    `update "items" set "name" = $1 where "tenant" = $2 and "id" = $3 and (("count" >= $4 and ("name" = $5 or not ("count" in ($6, $7)))))`,
			params: []any{"changed", "t", float64(1), float64(2), "old", float64(8), float64(9)},
		},
		{
			name: "IncrementIf", increment: true,
			sql:    `update "items" set "count" = "count" + $1, "name" = $2 where "tenant" = $3 and "id" = $4 and (("count" >= $5 and ("name" = $6 or not ("count" in ($7, $8)))))`,
			params: []any{float64(1), "changed", "t", float64(1), float64(2), "old", float64(8), float64(9)},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
				calls++
				if sql != test.sql+selection || !reflect.DeepEqual(params, test.params) {
					t.Fatalf("conditional mutation: %s %v; want %s %v", sql, params, test.sql+selection, test.params)
				}
				return []json.RawMessage{want}, nil
			})
			var row json.RawMessage
			var err error
			if test.increment {
				row, err = repository.IncrementIf(key, condition, map[string]int32{"count": 1}, patch)
			} else {
				row, err = repository.UpdateIf(key, condition, patch)
			}
			if err != nil || string(row) != string(want) || calls != 1 {
				t.Fatalf("conditional result = %s, %v; calls = %d", row, err, calls)
			}
		})
	}
}

func TestORMMissingMutationResultsAndHostFailures(t *testing.T) {
	key := map[string]any{"tenant": "t", "id": int32(1)}
	condition := orm.Field[int32]{Name: "count"}.Gt(0)
	patch := map[string]any{"name": "n"}
	for _, failure := range []error{nil, &host.Error{Code: "40001"}, &host.Error{Code: "commit_unknown"}} {
		repository := repositoryForTest(t, func(string, []any) ([]json.RawMessage, error) { return []json.RawMessage{}, failure })
		for _, mutate := range []func() (json.RawMessage, error){
			func() (json.RawMessage, error) { return repository.Update(key, patch) },
			func() (json.RawMessage, error) { return repository.Increment(key, map[string]int32{"count": 1}) },
		} {
			row, err := mutate()
			if row != nil {
				t.Fatal("missing mutation fabricated a row")
			}
			if failure != nil {
				if !errors.Is(err, failure) {
					t.Fatalf("host error lost: %v", err)
				}
				continue
			}
			coded, ok := errors.AsType[*host.Error](err)
			if !ok || coded.Code != "not_found" {
				t.Fatalf("missing mutation must be coded not_found: %v", err)
			}
		}
		for _, mutate := range []func() (json.RawMessage, error){
			func() (json.RawMessage, error) { return repository.UpdateIf(key, condition, patch) },
			func() (json.RawMessage, error) {
				return repository.IncrementIf(key, condition, map[string]int32{"count": 1}, patch)
			},
			func() (json.RawMessage, error) { return repository.Delete(key) },
		} {
			row, err := mutate()
			if row != nil || !errors.Is(err, failure) {
				t.Fatalf("conditional/missing delete result = %s, %v", row, err)
			}
		}
	}
}

func TestORMDeleteReturnsDeletedRow(t *testing.T) {
	want := json.RawMessage(`{"tenant":"t","id":1,"name":"deleted","count":3,"created_at":"2026-10-26T00:00:00.000Z"}`)
	repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
		if !strings.HasPrefix(sql, `delete from "items" where "tenant" = $1 and "id" = $2 returning "tenant", "id", "name", "count", "created_at"::text as "created_at"`) || !reflect.DeepEqual(params, []any{"t", float64(1)}) {
			t.Fatalf("delete: %s %v", sql, params)
		}
		return []json.RawMessage{want}, nil
	})
	row, err := repository.Delete(map[string]any{"tenant": "t", "id": int32(1)})
	if err != nil || string(row) != string(want) {
		t.Fatalf("deleted row = %s, %v", row, err)
	}
}

func transactionRepositoryForTest(t *testing.T, begin string, query func(string, []any)) (orm.Repository, func(func(orm.Repository) error) error) {
	t.Helper()
	connection := database.NewTestConnection(func(_ string, input any) ([]byte, error) {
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
			return []byte(begin), nil
		case "query", "exec":
			query(request.SQL, request.Params)
			return []byte(`{"rows":[]}`), nil
		}
		return []byte(`{}`), nil
	})
	table := orm.Table{Name: "items", Primary: []string{"id"}, Columns: []orm.Column{{Name: "id", Kind: "integer", Primary: true}}}
	run := func(work func(orm.Repository) error) error {
		return connection.Transaction(func(tx *database.Connection) error {
			return work(orm.Repository{Connection: tx, Table: table})
		})
	}
	return orm.Repository{Connection: connection, Table: table}, run
}

func TestORMShareLockRequiresAdvertisingTransaction(t *testing.T) {
	statements := []string{}
	record := func(sql string, _ []any) { statements = append(statements, sql) }
	key := map[string]any{"id": int32(1)}
	limit := int32(2)
	request, supported := transactionRepositoryForTest(t, `{"lease":3,"supportsShareLock":true}`, record)
	if _, err := request.FindByID(key, orm.FindByIDOptions{Lock: orm.LockShare}); err == nil {
		t.Fatal("share lock accepted outside a transaction")
	}
	if _, err := request.FindMany(orm.FindMany{Lock: orm.LockShare}); err == nil {
		t.Fatal("list share lock accepted outside a transaction")
	}
	err := supported(func(tx orm.Repository) error {
		if _, err := tx.FindByID(key, orm.FindByIDOptions{Lock: "update"}); err == nil {
			t.Fatal("unsupported lock mode accepted")
		}
		if _, err := tx.FindByID(key, orm.FindByIDOptions{}, orm.FindByIDOptions{}); err == nil {
			t.Fatal("ambiguous FindByID options accepted")
		}
		if _, err := tx.FindByID(key, orm.FindByIDOptions{Lock: orm.LockShare}); err != nil {
			return err
		}
		if _, err := tx.FindMany(orm.FindMany{Limit: &limit, Lock: orm.LockShare}); err != nil {
			return err
		}
		_, err := tx.FindByID(key)
		return err
	})
	want := []string{
		`select "id" from "items" where "id" = $1 for share`,
		`select "id" from "items" limit $1 for share`,
		`select "id" from "items" where "id" = $1`,
	}
	if err != nil || !reflect.DeepEqual(statements, want) {
		t.Fatalf("statements=%q err=%v", statements, err)
	}
	statements = nil
	_, unsupported := transactionRepositoryForTest(t, `{"lease":3}`, record)
	err = unsupported(func(tx orm.Repository) error {
		_, err := tx.FindByID(key, orm.FindByIDOptions{Lock: orm.LockShare})
		return err
	})
	if err == nil || len(statements) != 0 {
		t.Fatalf("share lock on an unadvertised host: %v %q", err, statements)
	}
}

func TestORMCountUsesExactAggregate(t *testing.T) {
	reply, statements := `{"count":"9007199254740991"}`, []string{}
	repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
		statements = append(statements, sql)
		if strings.Contains(sql, "where") && !reflect.DeepEqual(params, []any{"t"}) {
			t.Fatalf("count params: %v", params)
		}
		return []json.RawMessage{json.RawMessage(reply)}, nil
	})
	if count, err := repository.Count(); err != nil || count != 9007199254740991 {
		t.Fatalf("count = %d, %v", count, err)
	}
	reply = `{"count":"0"}`
	if count, err := repository.Count(orm.Field[string]{Name: "tenant"}.Eq("t")); err != nil || count != 0 {
		t.Fatalf("filtered count = %d, %v", count, err)
	}
	want := []string{`select count(*)::text as count from "items"`, `select count(*)::text as count from "items" where "tenant" = $1`}
	if !reflect.DeepEqual(statements, want) {
		t.Fatalf("statements = %q", statements)
	}
	for _, invalid := range []string{`{"count":"9007199254740992"}`, `{"count":"-1"}`, `{"count":"+1"}`, `{"count":5}`, `{"count":"1","extra":"1"}`} {
		reply = invalid
		if _, err := repository.Count(orm.Filter{}); err == nil {
			t.Fatalf("invalid count accepted: %s", invalid)
		}
	}
	if _, err := repository.Count(orm.Field[string]{Name: "missing"}.Eq("t")); err == nil || len(statements) != 7 {
		t.Fatal("invalid count filter reached I/O")
	}
	if _, err := repository.Count(orm.Filter{}, orm.Filter{}); err == nil || len(statements) != 7 {
		t.Fatal("ambiguous count filters reached I/O")
	}
}

func TestORMInsertManyWritesOneValidatedStatement(t *testing.T) {
	statements, parameters := []string{}, [][]any{}
	repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
		statements, parameters = append(statements, sql), append(parameters, params)
		return []json.RawMessage{}, nil
	})
	repository.Table.Columns[3].Nullable = true
	if err := repository.InsertMany(nil); err != nil || len(statements) != 0 {
		t.Fatal("empty bulk insert reached I/O")
	}
	err := repository.InsertMany([]map[string]any{
		{"tenant": "t", "id": int32(1), "name": "a", "count": nil, "created_at": "2026-11-30T00:00:00.123456Z"},
		{"tenant": "t", "id": int32(2), "name": "b"},
	})
	want := `insert into "items" ("tenant", "id", "name", "count", "created_at") values ($1, $2, $3, $4, $5), ($6, $7, $8, default, default)`
	if err != nil || len(statements) != 1 || statements[0] != want ||
		!reflect.DeepEqual(parameters[0], []any{"t", float64(1), "a", nil, "2026-11-30T00:00:00.123456Z", "t", float64(2), "b"}) {
		t.Fatalf("bulk insert = %q %v %v", statements, parameters, err)
	}
	if err := repository.InsertMany([]map[string]any{{"tenant": "t", "id": int32(3), "name": "c"}, {"tenant": "t", "id": int32(4)}}); err == nil {
		t.Fatal("invalid bulk row accepted")
	}
	row := map[string]any{"tenant": "t", "id": int32(1), "name": "n", "count": int32(1), "created_at": "2026-11-30T00:00:00Z"}
	if err := repository.InsertMany(slices.Repeat([]map[string]any{row}, 65535/5+1)); err == nil {
		t.Fatal("bulk insert over the parameter limit accepted")
	}
	if len(statements) != 1 {
		t.Fatalf("rejected bulk insert reached I/O: %d", len(statements))
	}
	if err := repository.InsertMany(slices.Repeat([]map[string]any{row}, 65535/5)); err != nil || len(parameters[1]) != 65535 {
		t.Fatalf("bulk insert at the parameter limit: %v", err)
	}
}
