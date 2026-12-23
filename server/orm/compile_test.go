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

func TestCompileTextSearchWithAlias(t *testing.T) {
	repository := Repository{Table: Table{
		Name: "organizations",
		Columns: []Column{
			{Name: "id", Kind: "id", Primary: true},
			{Name: "name", Kind: "string"},
			{Name: "note", Kind: "string", Nullable: true},
			{Name: "weight", Kind: "integer"},
			{Name: "created_at", Kind: "timestamp"},
			{Name: "payload", Kind: "jsonb"},
		},
		Primary: []string{"id"},
	}}
	name, note, weight := TextField{Field: Field[string]{Name: "name"}}, TextField{Field: Field[string]{Name: "note"}}, Field[int32]{Name: "weight"}
	params := []any{int32(7)}
	sql, err := repository.CompileFilter(
		And(
			name.Contains(`50%_off\x`),
			Or(note.StartsWith("a_b"), Not(note.EndsWith("a%b"))),
			weight.Gte(1),
		),
		"o",
		&params,
	)
	if err != nil {
		t.Fatal(err)
	}
	want := `("o"."name" like $2 escape '\' and ("o"."note" like $3 escape '\' or not ("o"."note" like $4 escape '\')) and "o"."weight" >= $5)`
	wantParams := []any{int32(7), `%50\%\_off\\x%`, `a\_b%`, `%a\%b`, int32(1)}
	if sql != want || !reflect.DeepEqual(params, wantParams) {
		t.Fatalf("aliased text search = %q %v; want %q %v", sql, params, want, wantParams)
	}
	emptyParams := []any{}
	if sql, err := repository.CompileFilter(note.Contains(""), "o", &emptyParams); err != nil || sql != `"o"."note" like $1 escape '\'` || !reflect.DeepEqual(emptyParams, []any{"%%"}) {
		t.Fatalf("aliased empty contains = %q %v, %v", sql, emptyParams, err)
	}
	for _, bad := range []Filter{
		TextField{Field: Field[string]{Name: "id"}}.Contains("a"),
		TextField{Field: Field[string]{Name: "created_at"}}.StartsWith("2026"),
		TextField{Field: Field[string]{Name: "payload"}}.EndsWith("x"),
		TextField{Field: Field[string]{Name: "weight"}}.Contains("1"),
		name.Contains("a\x00b"),
	} {
		if _, err := repository.CompileFilter(bad, "o", &emptyParams); err == nil {
			t.Errorf("invalid aliased text search accepted: %#v", bad)
		}
	}
	if _, err := repository.CompileFilter(name.Contains("a"), "o; drop table organizations", &emptyParams); err == nil {
		t.Error("invalid alias must be rejected for text search")
	}
}

func TestCompileFilterParameterLimitAndErrorPreservation(t *testing.T) {
	repository := Repository{Table: Table{
		Name: "organizations",
		Columns: []Column{
			{Name: "id", Kind: "id", Primary: true},
			{Name: "name", Kind: "string"},
			{Name: "weight", Kind: "integer"},
		},
		Primary: []string{"id"},
	}}
	id, name, weight := Field[string]{Name: "id"}, Field[string]{Name: "name"}, Field[int32]{Name: "weight"}
	values := func(size int) []int32 {
		items := make([]int32, size)
		for index := range items {
			items[index] = int32(index)
		}
		return items
	}
	params := []any{}
	if _, err := repository.CompileFilter(weight.IsIn(values(MaxParameters)), "o", &params); err != nil || len(params) != MaxParameters {
		t.Fatalf("at limit = %d, %v", len(params), err)
	}
	if err := CheckParameterLimit(params); err != nil {
		t.Fatalf("CheckParameterLimit at limit: %v", err)
	}
	if err := CheckParameterLimit(append(append([]any{}, params...), int32(1))); err == nil {
		t.Fatal("CheckParameterLimit over limit accepted")
	}
	over := []any{}
	if _, err := repository.CompileFilter(weight.IsIn(values(MaxParameters+1)), "o", &over); err == nil {
		t.Fatal("CompileFilter over limit accepted")
	}
	full := make([]any, MaxParameters)
	if _, err := repository.CompileFilter(name.Eq("x"), "o", &full); err == nil {
		t.Fatal("CompileFilter appending past limit accepted")
	}
	if _, err := repository.CompileFilter(name.Eq("x"), "o", nil); err == nil {
		t.Fatal("CompileFilter with nil params accepted")
	}
	for _, test := range []struct {
		filter Filter
		want   string
	}{
		{And(name.Eq("a"), id.Eq("not-a-uuid")), "invalid ORM UUID"},
		{Or(name.Eq("a"), TextField{Field: id}.Contains("x")), "contains, startsWith and endsWith need a string column"},
		{Not(Filter{column: "weight", operator: "contains", value: int32(1)}), "contains, startsWith and endsWith need a string column"},
	} {
		check := []any{}
		if _, err := repository.CompileFilter(test.filter, "o", &check); err == nil || err.Error() != test.want {
			t.Errorf("error = %v; want %q", err, test.want)
		}
	}
}

func TestTextFieldEmbedsFieldAndRestrictsTextSearch(t *testing.T) {
	textType := reflect.TypeFor[TextField]()
	stringFieldType := reflect.TypeFor[Field[string]]()
	intFieldType := reflect.TypeFor[Field[int32]]()
	for _, method := range []string{"Contains", "StartsWith", "EndsWith"} {
		if _, ok := textType.MethodByName(method); !ok {
			t.Errorf("TextField is missing %s", method)
		}
		if _, ok := stringFieldType.MethodByName(method); ok {
			t.Errorf("Field[string] must not expose %s", method)
		}
		if _, ok := intFieldType.MethodByName(method); ok {
			t.Errorf("Field[int32] must not expose %s", method)
		}
	}

	repository := Repository{Table: Table{
		Name:    "organizations",
		Columns: []Column{{Name: "name", Kind: "string"}},
		Primary: []string{"name"},
	}}
	plain := Field[string]{Name: "name"}
	text := TextField{Field: plain}
	// Shared helpers accepting Field[string] can read text.Field directly.
	var _ Field[string] = text.Field

	for _, pair := range []struct {
		label       string
		plain, text Filter
	}{
		{"Eq", plain.Eq("a"), text.Eq("a")},
		{"Ne", plain.Ne("a"), text.Ne("a")},
		{"Gt", plain.Gt("a"), text.Gt("a")},
		{"Gte", plain.Gte("a"), text.Gte("a")},
		{"Lt", plain.Lt("a"), text.Lt("a")},
		{"Lte", plain.Lte("a"), text.Lte("a")},
		{"IsIn", plain.IsIn([]string{"a", "b"}), text.IsIn([]string{"a", "b"})},
		{"IsNull", plain.IsNull(), text.IsNull()},
		{"IsNotNull", plain.IsNotNull(), text.IsNotNull()},
	} {
		plainParams, textParams := []any{}, []any{}
		plainSQL, plainErr := repository.CompileFilter(pair.plain, "o", &plainParams)
		textSQL, textErr := repository.CompileFilter(pair.text, "o", &textParams)
		if plainErr != nil || textErr != nil || plainSQL != textSQL || !reflect.DeepEqual(plainParams, textParams) {
			t.Errorf("%s: text=%q %v (%v); plain=%q %v (%v)", pair.label, textSQL, textParams, textErr, plainSQL, plainParams, plainErr)
		}
	}
	for _, pair := range []struct {
		label       string
		plain, text Order
	}{
		{"Asc", plain.Asc(), text.Asc()},
		{"Desc", plain.Desc(), text.Desc()},
	} {
		plainSQL, plainErr := repository.CompileOrderBy([]Order{pair.plain}, "o")
		textSQL, textErr := repository.CompileOrderBy([]Order{pair.text}, "o")
		if plainErr != nil || textErr != nil || plainSQL != textSQL {
			t.Errorf("%s: text=%q (%v); plain=%q (%v)", pair.label, textSQL, textErr, plainSQL, plainErr)
		}
	}
}
