package database_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/chickinfry/chickinfry-go/server/orm"
)

var manyChanges = map[string]func(orm.Repository, orm.Filter) (int64, error){
	"UpdateMany": func(repository orm.Repository, where orm.Filter) (int64, error) {
		return repository.UpdateMany(where, map[string]any{"name": "changed"})
	},
	"DeleteMany": func(repository orm.Repository, where orm.Filter) (int64, error) {
		return repository.DeleteMany(where)
	},
}

// A bulk change without a condition is refused before any I/O, so an omitted
// filter cannot change a whole table.
func TestORMManyChangesRequireAConditionBeforeIO(t *testing.T) {
	statements := []string{}
	repository := repositoryForTest(t, func(sql string, _ []any) ([]json.RawMessage, error) {
		statements = append(statements, sql)
		return []json.RawMessage{json.RawMessage(`{"count":"2"}`)}, nil
	})
	for name, change := range manyChanges {
		want := name + " requires a condition"
		if count, err := change(repository, orm.Filter{}); err == nil || err.Error() != want || count != 0 {
			t.Fatalf("%s empty condition = %d, %v; want %q", name, count, err, want)
		}
		if _, err := change(repository, orm.And()); err == nil || err.Error() != "invalid ORM filter" {
			t.Fatalf("%s empty composition = %v; want invalid ORM filter", name, err)
		}
	}
	if len(statements) != 0 {
		t.Fatalf("a missing condition reached I/O: %q", statements)
	}
}

func TestORMManyChangesPreserveFilterErrorsBeforeIO(t *testing.T) {
	statements := 0
	table := orm.Table{
		Name: "organizations",
		Columns: []orm.Column{
			{Name: "id", Kind: "id", Primary: true},
			{Name: "name", Kind: "string"},
			{Name: "weight", Kind: "integer"},
		},
		Primary: []string{"id"},
	}
	repository := repositoryForTest(t, func(string, []any) ([]json.RawMessage, error) {
		statements++
		return []json.RawMessage{json.RawMessage(`{"count":"1"}`)}, nil
	})
	repository.Table = table
	for _, test := range []struct {
		label  string
		filter orm.Filter
		want   string
	}{
		{"invalid uuid", orm.Field[string]{Name: "id"}.Eq("not-a-uuid"), "invalid ORM UUID"},
		{"contains on id column", orm.TextField{Field: orm.Field[string]{Name: "id"}}.Contains("a"), "contains, startsWith and endsWith need a string column"},
		{"contains with string on integer column", orm.TextField{Field: orm.Field[string]{Name: "weight"}}.Contains("1"), "contains, startsWith and endsWith need a string column"},
	} {
		for name, change := range manyChanges {
			if _, err := change(repository, test.filter); err == nil || err.Error() != test.want {
				t.Fatalf("%s %s = %v; want %q", name, test.label, err, test.want)
			}
		}
	}
	if statements != 0 {
		t.Fatalf("invalid filters reached I/O: %d", statements)
	}
	for _, call := range []struct {
		label string
		run   func() error
	}{
		{"UpdateIf invalid uuid", func() error {
			_, err := repository.UpdateIf(map[string]any{"id": "11111111-1111-4111-8111-111111111111"}, orm.Field[string]{Name: "id"}.Eq("not-a-uuid"), map[string]any{"name": "x"})
			return err
		}},
		{"IncrementIf invalid uuid", func() error {
			_, err := repository.IncrementIf(map[string]any{"id": "11111111-1111-4111-8111-111111111111"}, orm.Field[string]{Name: "id"}.Eq("not-a-uuid"), map[string]int32{"weight": 1}, map[string]any{"name": "x"})
			return err
		}},
	} {
		if err := call.run(); err == nil || err.Error() != "invalid ORM UUID" {
			t.Fatalf("%s = %v; want invalid ORM UUID", call.label, err)
		}
	}
	if statements != 0 {
		t.Fatalf("invalid conditional updates reached I/O: %d", statements)
	}
}

func TestORMParameterLimitAcrossStatements(t *testing.T) {
	sent := 0
	countReply := false
	repository := repositoryForTest(t, func(string, []any) ([]json.RawMessage, error) {
		sent++
		if countReply {
			return []json.RawMessage{json.RawMessage(`{"count":"0"}`)}, nil
		}
		return []json.RawMessage{}, nil
	})
	ids := func(size int) []int32 {
		values := make([]int32, size)
		for index := range values {
			values[index] = int32(index)
		}
		return values
	}
	id := orm.Field[int32]{Name: "id"}
	limit := int32(1)
	pk := map[string]any{"tenant": "t", "id": int32(1)}
	patch := map[string]any{"name": "x"}

	check := func(label string, okCall, overCall func() error) {
		t.Helper()
		before := sent
		if err := okCall(); err != nil {
			t.Fatalf("%s at limit failed: %v", label, err)
		}
		if sent != before+1 {
			t.Fatalf("%s at limit sent %d statements; want 1", label, sent-before)
		}
		if err := overCall(); err == nil || !strings.Contains(err.Error(), "database parameter limit") {
			t.Fatalf("%s over limit = %v; want parameter limit error", label, err)
		}
		if sent != before+1 {
			t.Fatalf("%s over limit reached I/O: %d", label, sent-before)
		}
	}

	check("FindMany",
		func() error {
			_, err := repository.FindMany(orm.FindMany{Where: id.IsIn(ids(orm.MaxParameters))})
			return err
		},
		func() error {
			_, err := repository.FindMany(orm.FindMany{Where: id.IsIn(ids(orm.MaxParameters + 1))})
			return err
		},
	)
	check("FindMany with limit",
		func() error {
			_, err := repository.FindMany(orm.FindMany{Where: id.IsIn(ids(orm.MaxParameters - 1)), Limit: &limit})
			return err
		},
		func() error {
			_, err := repository.FindMany(orm.FindMany{Where: id.IsIn(ids(orm.MaxParameters)), Limit: &limit})
			return err
		},
	)
	check("FindFirst",
		func() error {
			_, err := repository.FindFirst(orm.FindFirst{Where: id.IsIn(ids(orm.MaxParameters - 1))})
			return err
		},
		func() error {
			_, err := repository.FindFirst(orm.FindFirst{Where: id.IsIn(ids(orm.MaxParameters))})
			return err
		},
	)
	countReply = true
	check("Count",
		func() error { _, err := repository.Count(id.IsIn(ids(orm.MaxParameters))); return err },
		func() error { _, err := repository.Count(id.IsIn(ids(orm.MaxParameters + 1))); return err },
	)
	check("UpdateMany",
		func() error { _, err := repository.UpdateMany(id.IsIn(ids(orm.MaxParameters-1)), patch); return err },
		func() error { _, err := repository.UpdateMany(id.IsIn(ids(orm.MaxParameters)), patch); return err },
	)
	check("DeleteMany",
		func() error { _, err := repository.DeleteMany(id.IsIn(ids(orm.MaxParameters))); return err },
		func() error { _, err := repository.DeleteMany(id.IsIn(ids(orm.MaxParameters + 1))); return err },
	)
	countReply = false
	check("UpdateIf",
		func() error { _, err := repository.UpdateIf(pk, id.IsIn(ids(orm.MaxParameters-3)), patch); return err },
		func() error { _, err := repository.UpdateIf(pk, id.IsIn(ids(orm.MaxParameters-2)), patch); return err },
	)
	check("IncrementIf",
		func() error {
			_, err := repository.IncrementIf(pk, id.IsIn(ids(orm.MaxParameters-4)), map[string]int32{"count": 1}, patch)
			return err
		},
		func() error {
			_, err := repository.IncrementIf(pk, id.IsIn(ids(orm.MaxParameters-3)), map[string]int32{"count": 1}, patch)
			return err
		},
	)
	check("IncrementIf without patch",
		func() error {
			_, err := repository.IncrementIf(pk, id.IsIn(ids(orm.MaxParameters-3)), map[string]int32{"count": 1}, nil)
			return err
		},
		func() error {
			_, err := repository.IncrementIf(pk, id.IsIn(ids(orm.MaxParameters-2)), map[string]int32{"count": 1}, nil)
			return err
		},
	)
	if err := orm.CheckParameterLimit(make([]any, orm.MaxParameters)); err != nil {
		t.Fatalf("CheckParameterLimit at limit: %v", err)
	}
	if err := orm.CheckParameterLimit(make([]any, orm.MaxParameters+1)); err == nil {
		t.Fatal("CheckParameterLimit over limit accepted")
	}
}

func TestORMManyChangesSendOneCountedStatement(t *testing.T) {
	where := orm.TextField{Field: orm.Field[string]{Name: "name"}}.Contains("50%_off")
	for _, test := range []struct {
		name      string
		statement string
		params    []any
	}{
		{
			"UpdateMany",
			`with updated as (update "items" set "name" = $1 where "name" like $2 escape '\' returning 1) select count(*)::text as count from updated`,
			[]any{"changed", "%50\\%\\_off%"},
		},
		{
			"DeleteMany",
			`with deleted as (delete from "items" where "name" like $1 escape '\' returning 1) select count(*)::text as count from deleted`,
			[]any{"%50\\%\\_off%"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
				calls++
				if sql != test.statement || !reflect.DeepEqual(params, test.params) {
					t.Fatalf("statement: %s %v; want %s %v", sql, params, test.statement, test.params)
				}
				return []json.RawMessage{json.RawMessage(`{"count":"3"}`)}, nil
			})
			count, err := manyChanges[test.name](repository, where)
			if err != nil || count != 3 || calls != 1 {
				t.Fatalf("count = %d, %v after %d statements", count, err, calls)
			}
		})
	}
}

func TestORMManyChangesRejectInvalidInputBeforeIO(t *testing.T) {
	statements := []string{}
	repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
		statements = append(statements, sql)
		return []json.RawMessage{json.RawMessage(`{"count":"1"}`)}, nil
	})
	name := orm.TextField{Field: orm.Field[string]{Name: "name"}}
	for _, patch := range []map[string]any{nil, {}, {"unknown": "x"}, {"id": "other"}, {"tenant": "t"}, {"count": "n"}} {
		if _, err := repository.UpdateMany(name.Contains("a"), patch); err == nil {
			t.Fatalf("invalid patch accepted: %v", patch)
		}
	}
	for _, where := range []orm.Filter{
		orm.TextField{Field: orm.Field[string]{Name: "id"}}.Contains("a"),
		orm.TextField{Field: orm.Field[string]{Name: "created_at"}}.StartsWith("2026"),
		orm.TextField{Field: orm.Field[string]{Name: "created_at"}}.EndsWith("Z"),
		// A number column is also refused by the compiler: Field[int32] has no Contains.
		orm.TextField{Field: orm.Field[string]{Name: "count"}}.Contains("1"),
		orm.TextField{Field: orm.Field[string]{Name: "unknown"}}.Contains("a"),
		name.Contains("a\x00b"),
		name.Contains("\xff"),
	} {
		for _, change := range manyChanges {
			if _, err := change(repository, where); err == nil {
				t.Fatalf("invalid condition accepted: %v", where)
			}
		}
	}
	if len(statements) != 0 {
		t.Fatalf("invalid input reached I/O: %q", statements)
	}
}

func TestORMManyChangesRejectInvalidCounts(t *testing.T) {
	for _, reply := range []string{`{"count":"9007199254740992"}`, `{"count":"-1"}`, `{"count":5}`, `{"count":"1","extra":"1"}`} {
		rows := []json.RawMessage{json.RawMessage(reply)}
		if len(rows) != 1 {
			t.Fatal("one reply row is required")
		}
		repository := repositoryForTest(t, func(string, []any) ([]json.RawMessage, error) { return rows, nil })
		for name, change := range manyChanges {
			if count, err := change(repository, orm.TextField{Field: orm.Field[string]{Name: "name"}}.Contains("a")); err == nil || count != 0 {
				t.Fatalf("%s accepted %s: %d %v", name, reply, count, err)
			}
		}
	}
	for _, rows := range [][]json.RawMessage{nil, {}, {json.RawMessage(`{"count":"1"}`), json.RawMessage(`{"count":"1"}`)}} {
		repository := repositoryForTest(t, func(string, []any) ([]json.RawMessage, error) { return rows, nil })
		for name, change := range manyChanges {
			if _, err := change(repository, orm.TextField{Field: orm.Field[string]{Name: "name"}}.Contains("a")); err == nil {
				t.Fatalf("%s accepted %d reply rows", name, len(rows))
			}
		}
	}
}

var findFirstSelection = `select "tenant", "id", "name", "count", "created_at"::text as "created_at" from "items"`

func TestORMFindFirstReadsOneRowWithLimitOne(t *testing.T) {
	want := json.RawMessage(`{"tenant":"t","id":1,"name":"first","count":null,"created_at":null}`)
	offset := int32(3)
	for _, test := range []struct {
		name   string
		option orm.FindFirst
		sql    string
		params []any
	}{
		{"no options", orm.FindFirst{}, findFirstSelection + ` limit $1`, []any{float64(1)}},
		{"condition", orm.FindFirst{Where: orm.TextField{Field: orm.Field[string]{Name: "name"}}.Contains("a")}, findFirstSelection + ` where "name" like $1 escape '\' limit $2`, []any{"%a%", float64(1)}},
		{
			"condition, order and offset",
			orm.FindFirst{Where: orm.TextField{Field: orm.Field[string]{Name: "name"}}.Contains("a"), OrderBy: []orm.Order{orm.Field[string]{Name: "name"}.Desc(), orm.Field[int32]{Name: "id"}.Asc()}, Offset: &offset},
			findFirstSelection + ` where "name" like $1 escape '\' order by "name" desc, "id" asc limit $2 offset $3`,
			[]any{"%a%", float64(1), float64(3)},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
				calls++
				if sql != test.sql || !reflect.DeepEqual(params, test.params) {
					t.Fatalf("find first: %s %v; want %s %v", sql, params, test.sql, test.params)
				}
				return []json.RawMessage{want}, nil
			})
			row, err := repository.FindFirst(test.option)
			if err != nil || string(row) != string(want) || calls != 1 {
				t.Fatalf("find first = %s, %v after %d statements", row, err, calls)
			}
			empty := repositoryForTest(t, func(string, []any) ([]json.RawMessage, error) { return []json.RawMessage{}, nil })
			if row, err := empty.FindFirst(test.option); err != nil || row != nil {
				t.Fatalf("missing row = %s, %v", row, err)
			}
			if _, err := empty.FindFirst(orm.FindFirst{}, orm.FindFirst{}); err == nil {
				t.Fatal("ambiguous FindFirst options accepted")
			}
		})
	}
	for _, option := range []orm.FindFirst{
		{Where: orm.TextField{Field: orm.Field[string]{Name: "id"}}.Contains("a")},
		{Where: orm.TextField{Field: orm.Field[string]{Name: "unknown"}}.Contains("a")},
		{Where: orm.TextField{Field: orm.Field[string]{Name: "count"}}.StartsWith("1")},
		{Where: orm.TextField{Field: orm.Field[string]{Name: "name"}}.EndsWith("a\x00b")},
		{OrderBy: []orm.Order{{}}},
	} {
		statements := 0
		repository := repositoryForTest(t, func(string, []any) ([]json.RawMessage, error) {
			statements++
			return []json.RawMessage{}, nil
		})
		if _, err := repository.FindFirst(option); err == nil || statements != 0 {
			t.Fatalf("invalid FindFirst accepted: %#v %v %d", option, err, statements)
		}
	}
}

func TestORMFindFirstSharesTheShareLockRules(t *testing.T) {
	statements := []string{}
	record := func(sql string, _ []any) { statements = append(statements, sql) }
	request, supported := transactionRepositoryForTest(t, `{"lease":3,"supportsShareLock":true}`, record)
	for _, lock := range []orm.Lock{orm.LockShare, "update"} {
		if _, err := request.FindFirst(orm.FindFirst{Lock: lock}); err == nil || len(statements) != 0 {
			t.Fatalf("lock %q accepted outside a transaction: %v %q", lock, err, statements)
		}
	}
	err := supported(func(tx orm.Repository) error {
		_, err := tx.FindFirst(orm.FindFirst{Lock: orm.LockShare})
		return err
	})
	if err != nil || !reflect.DeepEqual(statements, []string{`select "id" from "items" limit $1 for share`}) {
		t.Fatalf("statements=%q err=%v", statements, err)
	}
	statements = nil
	_, unsupported := transactionRepositoryForTest(t, `{"lease":3}`, record)
	if err := unsupported(func(tx orm.Repository) error {
		_, err := tx.FindFirst(orm.FindFirst{Lock: orm.LockShare})
		return err
	}); err == nil || len(statements) != 0 {
		t.Fatalf("share lock on an unadvertised host: %v %q", err, statements)
	}
}

func TestORMTextSearchRendersEscapedPatterns(t *testing.T) {
	note, email := orm.TextField{Field: orm.Field[string]{Name: "name"}}, orm.TextField{Field: orm.Field[string]{Name: "tenant"}}
	prefix := `select count(*)::text as count from "items" where `
	for _, test := range []struct {
		name   string
		filter orm.Filter
		want   string
		params []any
	}{
		{"contains", note.Contains("50%_off\\x"), `"name" like $1 escape '\'`, []any{"%50\\%\\_off\\\\x%"}},
		{"starts with", note.StartsWith("a_b"), `"name" like $1 escape '\'`, []any{"a\\_b%"}},
		{"ends with", note.EndsWith("a%b"), `"name" like $1 escape '\'`, []any{"%a\\%b"}},
		{"empty", note.Contains(""), `"name" like $1 escape '\'`, []any{"%%"}},
		{"hangul and emoji", note.Contains("\uac00\uac8c\U0001f414"), `"name" like $1 escape '\'`, []any{"%\uac00\uac8c\U0001f414%"}},
		{"injection", email.EndsWith("' or ''='"), `"tenant" like $1 escape '\'`, []any{"%' or ''='"}},
		{"under not", orm.Not(note.Contains("x")), `not ("name" like $1 escape '\')`, []any{"%x%"}},
		{"under and, or and a comparison", orm.And(note.Contains("x"), orm.Or(email.StartsWith("y"), orm.Field[int32]{Name: "count"}.Lte(2))), `("name" like $1 escape '\' and ("tenant" like $2 escape '\' or "count" <= $3))`, []any{"%x%", "y%", float64(2)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository := repositoryForTest(t, func(sql string, params []any) ([]json.RawMessage, error) {
				if sql != prefix+test.want || !reflect.DeepEqual(params, test.params) {
					t.Fatalf("filter: %s %v; want %s %v", strings.TrimPrefix(sql, prefix), params, test.want, test.params)
				}
				return []json.RawMessage{json.RawMessage(`{"count":"0"}`)}, nil
			})
			if _, err := repository.Count(test.filter); err != nil {
				t.Fatal(err)
			}
		})
	}
}
