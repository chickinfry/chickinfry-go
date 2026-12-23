package orm

import (
	"reflect"
	"testing"
)

// TestCompileFilterWithAlias checks the functions generated code uses to read a
// table through an alias: the same SQL, validation and OR row comparison as
// FindMany, with the alias in front of every column and placeholders that
// continue an existing parameter list.
func TestCompileFilterWithAlias(t *testing.T) {
	repository := Repository{Table: keysetTable}
	a, b := Field[int32]{Name: "a"}, Field[int32]{Name: "b"}
	filter := Or(a.Gt(4), And(a.Eq(4), b.Gt(7)))

	plain := []any{}
	plainSQL, err := repository.CompileFilter(filter, "", &plain)
	if err != nil {
		t.Fatal(err)
	}
	if plainSQL != `("a", "b") > ($1, $2)` || !reflect.DeepEqual(plain, []any{int32(4), int32(7)}) {
		t.Fatalf("without alias = %q %v", plainSQL, plain)
	}

	params := []any{int32(99)}
	sql, err := repository.CompileFilter(filter, "c0", &params)
	if err != nil {
		t.Fatal(err)
	}
	if sql != `("c0"."a", "c0"."b") > ($2, $3)` {
		t.Errorf("with alias = %q", sql)
	}
	if !reflect.DeepEqual(params, []any{int32(99), int32(4), int32(7)}) {
		t.Errorf("params = %v", params)
	}

	extra := []any{}
	if sql, err := repository.CompileFilter(And(a.IsNotNull(), Not(b.IsIn([]int32{}))), "p", &extra); err != nil || sql != `("p"."a" is not null and not (1 = 0))` {
		t.Errorf("null and membership = %q, %v", sql, err)
	}

	if _, err := repository.CompileFilter(Field[string]{Name: "a"}.Eq("x"), "c0", &params); err == nil || err.Error() != "integer must be int32" {
		t.Errorf("a value that FindMany rejects must be rejected here too: %v", err)
	}
	if _, err := repository.CompileFilter(Field[string]{Name: "missing"}.Eq("x"), "c0", &params); err == nil {
		t.Error("an undeclared column must be rejected")
	}
	for _, alias := range []string{"c0; drop table x", "C0", "", "1c"} {
		_, err := repository.CompileFilter(a.Eq(1), alias, &params)
		if alias == "" {
			continue
		}
		if err == nil {
			t.Errorf("alias %q must be rejected", alias)
		}
	}
}

func TestCompileOrderByWithAlias(t *testing.T) {
	repository := Repository{Table: keysetTable}
	a, b := Field[int32]{Name: "a"}, Field[int32]{Name: "b"}
	sql, err := repository.CompileOrderBy([]Order{a.Desc(), b.Asc()}, "c0")
	if err != nil || sql != `"c0"."a" desc, "c0"."b" asc` {
		t.Fatalf("order = %q, %v", sql, err)
	}
	if sql, err := repository.CompileOrderBy(nil, "c0"); err != nil || sql != "" {
		t.Fatalf("no order = %q, %v", sql, err)
	}
	if _, err := repository.CompileOrderBy([]Order{{column: "missing"}}, "c0"); err == nil {
		t.Error("an undeclared column must be rejected")
	}
	if _, err := repository.CompileOrderBy([]Order{a.Asc()}, "c0; drop table x"); err == nil {
		t.Error("an invalid alias must be rejected")
	}
}
