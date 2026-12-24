// Package orm executes the schema-bound queries exposed by generated repositories.
package orm

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chickinfry/chickinfry-go/server/database"
	"github.com/chickinfry/chickinfry-go/server/host"
)

// Optional distinguishes omitted values from an explicit SQL null.
type Optional[T any] struct {
	Set   bool
	Null  bool
	Value T
}

// Column describes one generated schema column.
type Column struct {
	Name, Kind                  string
	Nullable, Optional, Primary bool
}

// Table carries generated schema metadata, never customer SQL.
type Table struct {
	Name    string
	Columns []Column
	Primary []string
}

// Field provides typed predicates for one generated column.
type Field[T any] struct{ Name string }

// Eq matches equal values.
func (field Field[T]) Eq(value T) Filter {
	return Filter{column: field.Name, operator: "=", value: value}
}

// Ne matches unequal values.
func (field Field[T]) Ne(value T) Filter {
	return Filter{column: field.Name, operator: "<>", value: value}
}

// Gt matches values greater than value.
func (field Field[T]) Gt(value T) Filter {
	return Filter{column: field.Name, operator: ">", value: value}
}

// Gte matches values greater than or equal to value.
func (field Field[T]) Gte(value T) Filter {
	return Filter{column: field.Name, operator: ">=", value: value}
}

// Lt matches values less than value.
func (field Field[T]) Lt(value T) Filter {
	return Filter{column: field.Name, operator: "<", value: value}
}

// Lte matches values less than or equal to value.
func (field Field[T]) Lte(value T) Filter {
	return Filter{column: field.Name, operator: "<=", value: value}
}

// IsIn matches any supplied value; an empty set matches no rows.
func (field Field[T]) IsIn(values []T) Filter {
	items := make([]any, len(values))
	for index, value := range values {
		items[index] = value
	}
	return Filter{column: field.Name, operator: "in", value: items}
}

// TextField provides typed predicates, including literal text search, for one
// generated string column. Its embedded Field provides Eq, IsIn, Asc, and the
// other operators shared by all column types.
type TextField struct {
	Field[string]
}

// Contains matches rows whose text holds value as written: %, _ and a backslash
// in value are ordinary characters. The match is case-sensitive and needs a string column.
func (field TextField) Contains(value string) Filter {
	return Filter{column: field.Name, operator: "contains", value: value}
}

// StartsWith matches rows whose text begins with value as written; see Contains.
func (field TextField) StartsWith(value string) Filter {
	return Filter{column: field.Name, operator: "startsWith", value: value}
}

// EndsWith matches rows whose text ends with value as written; see Contains.
func (field TextField) EndsWith(value string) Filter {
	return Filter{column: field.Name, operator: "endsWith", value: value}
}

func (field Field[T]) IsNull() Filter    { return Filter{column: field.Name, operator: "is null"} }
func (field Field[T]) IsNotNull() Filter { return Filter{column: field.Name, operator: "is not null"} }
func (field Field[T]) Asc() Order        { return Order{column: field.Name} }
func (field Field[T]) Desc() Order       { return Order{column: field.Name, descending: true} }

// Filter is a generated-column predicate or a composition of predicates.
type Filter struct {
	column, operator string
	value            any
	children         []Filter
}

func And(filters ...Filter) Filter { return Filter{operator: "and", children: filters} }
func Or(filters ...Filter) Filter  { return Filter{operator: "or", children: filters} }
func Not(filter Filter) Filter     { return Filter{operator: "not", children: []Filter{filter}} }

// Order specifies a validated generated column and sort direction.
type Order struct {
	column     string
	descending bool
}

// FindMany defines typed filtering and pagination.
type FindMany struct {
	Where         Filter
	OrderBy       []Order
	Limit, Offset *int32
	Lock          Lock
}

// Lock selects a row lock held until the enclosing transaction ends; the zero value reads without a lock.
type Lock string

// LockShare reads with PostgreSQL FOR SHARE. It requires an active transaction
// whose host advertises shared row locks and is rejected before querying otherwise.
const LockShare Lock = "share"

// FindFirst reads one row. Without OrderBy the database chooses which matching row
// arrives, so the row is not defined until an order is given.
type FindFirst struct {
	Where   Filter
	OrderBy []Order
	Offset  *int32
	Lock    Lock
}

// FindByIDOptions selects optional FindByID behavior.
type FindByIDOptions struct{ Lock Lock }

// MaxParameters is the PostgreSQL wire protocol limit on bound values per statement.
const MaxParameters = 65535

const maxParameters = MaxParameters

// CheckParameterLimit rejects a bound parameter slice that exceeds MaxParameters.
// Generated code that appends values after CompileFilter should call this before sending SQL.
func CheckParameterLimit(params []any) error {
	if len(params) > MaxParameters {
		return errors.New("statement exceeds the database parameter limit")
	}
	return nil
}

func appendParameter(params *[]any, values ...any) error {
	if len(*params)+len(values) > MaxParameters {
		return errors.New("statement exceeds the database parameter limit")
	}
	*params = append(*params, values...)
	return nil
}

func (repository Repository) query(sql string, params []any) ([]json.RawMessage, error) {
	if err := CheckParameterLimit(params); err != nil {
		return nil, err
	}
	return repository.Connection.Query(sql, params)
}

// Repository binds one generated table to a request or transaction connection.
type Repository struct {
	Connection *database.Connection
	Table      Table
}

var identifier = regexp.MustCompile(`^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$`)
var timestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$`)
var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func quote(name string) (string, error) {
	if !identifier.MatchString(name) || len(name) > 63 {
		return "", errors.New("invalid ORM identifier")
	}
	return `"` + name + `"`, nil
}

func (repository Repository) column(name string) (Column, error) {
	for _, column := range repository.Table.Columns {
		if column.Name == name {
			return column, nil
		}
	}
	return Column{}, errors.New("unknown ORM column")
}

func (repository Repository) lock(lock Lock) (string, error) {
	switch lock {
	case "":
		return "", nil
	case LockShare:
		if !repository.Connection.SupportsShareLock() {
			return "", errors.New("shared read locks require an active transaction on a connection that supports them")
		}
		return " for share", nil
	}
	return "", errors.New("unsupported ORM read lock")
}

func validate(column Column, value any) error {
	if value == nil {
		if column.Nullable {
			return nil
		}
		return errors.New("column cannot be null")
	}
	switch column.Kind {
	case "integer":
		if _, ok := value.(int32); !ok {
			return errors.New("integer must be int32")
		}
	case "id", "string", "date", "timestamp":
		text, ok := value.(string)
		if !ok || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
			return errors.New("invalid ORM string")
		}
		switch column.Kind {
		case "id":
			if !uuid.MatchString(text) {
				return errors.New("invalid ORM UUID")
			}
		case "date":
			if value, err := time.Parse("2006-01-02", text); err != nil || value.Year() < 1 {
				return errors.New("invalid ORM date")
			}
		case "timestamp":
			if value, err := time.Parse(time.RFC3339Nano, text); err != nil || !timestamp.MatchString(text) || value.Year() < 1 || value.UTC().Year() < 1 || value.UTC().Year() > 9999 {
				return errors.New("invalid ORM timestamp")
			}
		}
	default:
		return errors.New("unknown ORM type")
	}
	return nil
}

func (repository Repository) selection() (string, error) {
	columns := []string{}
	for _, column := range repository.Table.Columns {
		name, err := quote(column.Name)
		if err != nil {
			return "", err
		}
		if column.Kind == "timestamp" || column.Kind == "date" {
			name = name + "::text as " + name
		}
		columns = append(columns, name)
	}
	if len(columns) == 0 {
		return "", errors.New("empty ORM table")
	}
	return strings.Join(columns, ", "), nil
}

func (repository Repository) values(values map[string]any, insert bool) ([]string, []string, []any, error) {
	if values == nil {
		return nil, nil, nil, errors.New("missing ORM values")
	}
	for name, value := range values {
		column, err := repository.column(name)
		if err != nil {
			return nil, nil, nil, err
		}
		if !insert && column.Primary {
			return nil, nil, nil, errors.New("primary key is immutable")
		}
		if err := validate(column, value); err != nil {
			return nil, nil, nil, err
		}
	}
	columns, placeholders, params := []string{}, []string{}, []any{}
	for _, column := range repository.Table.Columns {
		value, ok := values[column.Name]
		if !ok {
			if insert && !column.Optional {
				return nil, nil, nil, errors.New("missing insert column")
			}
			continue
		}
		name, err := quote(column.Name)
		if err != nil {
			return nil, nil, nil, err
		}
		columns = append(columns, name)
		params = append(params, value)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(params)))
	}
	return columns, placeholders, params, nil
}

// Insert returns the row inserted using validated, parameterized values.
func (repository Repository) Insert(values map[string]any) (json.RawMessage, error) {
	return repository.insert(values, false)
}

// Upsert inserts or updates on the complete primary key, changing only supplied
// mutable columns and preserving defaults for omitted columns.
func (repository Repository) Upsert(values map[string]any) (json.RawMessage, error) {
	return repository.insert(values, true)
}

func (repository Repository) insert(values map[string]any, upsert bool) (json.RawMessage, error) {
	table, err := quote(repository.Table.Name)
	if err != nil {
		return nil, err
	}
	columns, placeholders, params, err := repository.values(values, true)
	if err != nil {
		return nil, err
	}
	selection, err := repository.selection()
	if err != nil {
		return nil, err
	}
	sql := "insert into " + table + " default values"
	if len(columns) > 0 {
		sql = "insert into " + table + " (" + strings.Join(columns, ", ") + ") values (" + strings.Join(placeholders, ", ") + ")"
	}
	if upsert {
		key := map[string]any{}
		primary := []string{}
		for _, name := range repository.Table.Primary {
			if value, ok := values[name]; ok {
				key[name] = value
			}
			quoted, err := quote(name)
			if err != nil {
				return nil, err
			}
			primary = append(primary, quoted)
		}
		if _, err := repository.key(key, new([]any)); err != nil {
			return nil, err
		}
		sets := []string{}
		for _, column := range columns {
			if !slices.Contains(primary, column) {
				sets = append(sets, column+" = excluded."+column)
			}
		}
		if len(sets) == 0 {
			return nil, errors.New("upsert requires mutable values")
		}
		sql += " on conflict (" + strings.Join(primary, ", ") + ") do update set " + strings.Join(sets, ", ")
	}
	rows, err := repository.query(sql+" returning "+selection, params)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, errors.New("insert did not return one row")
	}
	return rows[0], nil
}

func (repository Repository) key(key map[string]any, params *[]any) (string, error) {
	if len(key) != len(repository.Table.Primary) || len(key) == 0 {
		return "", errors.New("complete primary key required")
	}
	conditions := []string{}
	for _, name := range repository.Table.Primary {
		value, ok := key[name]
		if !ok {
			return "", errors.New("complete primary key required")
		}
		column, err := repository.column(name)
		if err != nil {
			return "", err
		}
		if err := validate(column, value); err != nil {
			return "", err
		}
		quoted, err := quote(name)
		if err != nil {
			return "", err
		}
		*params = append(*params, value)
		conditions = append(conditions, fmt.Sprintf("%s = $%d", quoted, len(*params)))
	}
	return strings.Join(conditions, " and "), nil
}

// InsertMany writes every row with one parameterized statement and returns no rows.
// An empty slice is a no-op; an omitted column uses its DEFAULT and a nil value binds SQL null.
func (repository Repository) InsertMany(rows []map[string]any) error {
	if len(rows) == 0 {
		return nil
	}
	table, err := quote(repository.Table.Name)
	if err != nil {
		return err
	}
	names := []string{}
	for _, column := range repository.Table.Columns {
		name, err := quote(column.Name)
		if err != nil {
			return err
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return errors.New("empty ORM table")
	}
	params, tuples := []any{}, []string{}
	for _, row := range rows {
		if _, _, _, err := repository.values(row, true); err != nil {
			return err
		}
		placeholders := []string{}
		for _, column := range repository.Table.Columns {
			value, ok := row[column.Name]
			if !ok {
				placeholders = append(placeholders, "default")
				continue
			}
			if len(params) == maxParameters {
				return errors.New("bulk insert exceeds the database parameter limit")
			}
			params = append(params, value)
			placeholders = append(placeholders, fmt.Sprintf("$%d", len(params)))
		}
		tuples = append(tuples, "("+strings.Join(placeholders, ", ")+")")
	}
	_, err = repository.query("insert into "+table+" ("+strings.Join(names, ", ")+") values "+strings.Join(tuples, ", "), params)
	return err
}

// FindByID returns nil when the complete primary key has no row. At most one options value is accepted.
func (repository Repository) FindByID(key map[string]any, options ...FindByIDOptions) (json.RawMessage, error) {
	if len(options) > 1 {
		return nil, errors.New("FindByID accepts one options value")
	}
	var option FindByIDOptions
	if len(options) == 1 {
		option = options[0]
	}
	lock, err := repository.lock(option.Lock)
	if err != nil {
		return nil, err
	}
	params := []any{}
	where, err := repository.key(key, &params)
	if err != nil {
		return nil, err
	}
	table, err := quote(repository.Table.Name)
	if err != nil {
		return nil, err
	}
	selection, err := repository.selection()
	if err != nil {
		return nil, err
	}
	rows, err := repository.query("select "+selection+" from "+table+" where "+where+lock, params)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	if len(rows) != 1 {
		return nil, errors.New("primary key returned multiple rows")
	}
	return rows[0], nil
}

// keyset recognizes the page predicate
// or(c1 > v1, and(c1 = v1, c2 > v2), ...) and renders it as the row comparison
// (c1, c2, ...) > (v1, v2, ...). Every equal pair must repeat the same column
// and value, and every comparison must point the same way, with >= or <=
// allowed only on the last column. Anything else reports false and stays as is.
func (repository Repository) keyset(filter Filter, params *[]any) (string, bool, error) {
	return repository.keysetAt("", filter, params)
}

func (repository Repository) keysetAt(alias string, filter Filter, params *[]any) (string, bool, error) {
	// terms holds, for every alternative of the disjunction, its comparisons in column order.
	terms := [][]Filter{}
	var split func(Filter, []Filter)
	split = func(node Filter, pairs []Filter) {
		switch node.operator {
		case "or":
			for _, child := range node.children {
				split(child, pairs)
			}
		case "and":
			// A nested page follows the equal pairs it depends on.
			for len(node.children) > 0 && node.children[0].operator != "or" && node.children[0].operator != "and" {
				pairs = append(pairs, node.children[0])
				node.children = node.children[1:]
			}
			if len(node.children) == 1 {
				split(node.children[0], pairs)
				return
			}
			terms = append(terms, append(append([]Filter{}, pairs...), node.children...))
		default:
			terms = append(terms, append(append([]Filter{}, pairs...), node))
		}
	}
	split(filter, nil)
	if len(terms) < 2 {
		return "", false, nil
	}
	byLength := map[int][]Filter{}
	for _, leaves := range terms {
		for _, leaf := range leaves {
			if !slices.Contains([]string{"=", ">", ">=", "<", "<="}, leaf.operator) || leaf.value == nil {
				return "", false, nil
			}
		}
		if _, seen := byLength[len(leaves)]; seen {
			return "", false, nil
		}
		byLength[len(leaves)] = leaves
	}
	count := len(terms)
	for length := 1; length <= count; length++ {
		if _, ok := byLength[length]; !ok {
			return "", false, nil
		}
	}
	direction := ""
	operator := ""
	for length := 1; length <= count; length++ {
		leaves := byLength[length]
		for _, equal := range leaves[:length-1] {
			if equal.operator != "=" {
				return "", false, nil
			}
		}
		last := leaves[length-1]
		way := last.operator
		if way == ">=" || way == "<=" {
			if length != count {
				return "", false, nil
			}
			way = way[:1]
		}
		if direction == "" {
			direction = way
		} else if direction != way {
			return "", false, nil
		}
		if length == count {
			operator = last.operator
		}
	}
	columns := []string{}
	values := []any{}
	for position := 0; position < count; position++ {
		last := byLength[position+1][position]
		for length := position + 2; length <= count; length++ {
			pair := byLength[length][position]
			if pair.column != last.column || !reflect.DeepEqual(pair.value, last.value) {
				return "", false, nil
			}
		}
		column, err := repository.column(last.column)
		if err != nil {
			return "", false, err
		}
		if err := validate(column, last.value); err != nil {
			return "", false, err
		}
		name, err := columnAt(alias, last.column)
		if err != nil {
			return "", false, err
		}
		columns = append(columns, name)
		values = append(values, last.value)
	}
	if err := appendParameter(params, values...); err != nil {
		return "", false, err
	}
	placeholders := []string{}
	for index := range columns {
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(*params)-count+index+1))
	}
	return "(" + strings.Join(columns, ", ") + ") " + operator + " (" + strings.Join(placeholders, ", ") + ")", true, nil
}

func (repository Repository) filter(filter Filter, params *[]any, depth int) (string, error) {
	return repository.renderAt("", filter, params, depth, true)
}

// CompileFilter renders filter as SQL for generated code that reads the table
// under a table alias, appending the bound values to params. It applies the
// validation, the OR row comparison rewrite of FindMany, and MaxParameters.
// If generated code appends more bound values after CompileFilter, call
// CheckParameterLimit on the final slice before executing the statement.
// An empty alias names no table.
func (repository Repository) CompileFilter(filter Filter, alias string, params *[]any) (string, error) {
	if params == nil {
		return "", errors.New("missing ORM parameter slice")
	}
	if err := CheckParameterLimit(*params); err != nil {
		return "", err
	}
	return repository.renderAt(alias, filter, params, 0, true)
}

// CompileOrderBy renders orders as SQL for generated code that reads the table
// under a table alias, or an empty string for no order.
func (repository Repository) CompileOrderBy(orders []Order, alias string) (string, error) {
	rendered, err := repository.orderAt(orders, alias)
	if err != nil {
		return "", err
	}
	return strings.Join(rendered, ", "), nil
}

// columnAt quotes a column of the table reached through alias.
func columnAt(alias, column string) (string, error) {
	name, err := quote(column)
	if err != nil {
		return "", err
	}
	if alias == "" {
		return name, nil
	}
	prefix, err := quote(alias)
	if err != nil {
		return "", err
	}
	return prefix + "." + name, nil
}

func (repository Repository) render(filter Filter, params *[]any, depth int, rewrite bool) (string, error) {
	return repository.renderAt("", filter, params, depth, rewrite)
}

func (repository Repository) renderAt(alias string, filter Filter, params *[]any, depth int, rewrite bool) (string, error) {
	if depth > 64 {
		return "", errors.New("ORM filter too deep")
	}
	if filter.operator == "" {
		return "", nil
	}
	if filter.operator == "and" || filter.operator == "or" || filter.operator == "not" {
		if len(filter.children) == 0 || filter.operator == "not" && len(filter.children) != 1 {
			return "", errors.New("invalid ORM filter")
		}
		if rewrite && filter.operator == "or" {
			if sql, ok, err := repository.keysetAt(alias, filter, params); err != nil || ok {
				return sql, err
			}
		}
		parts := []string{}
		for _, child := range filter.children {
			part, err := repository.renderAt(alias, child, params, depth+1, rewrite)
			if err != nil {
				return "", err
			}
			if part == "" {
				return "", errors.New("invalid ORM filter")
			}
			parts = append(parts, part)
		}
		if filter.operator == "not" {
			return "not (" + parts[0] + ")", nil
		}
		return "(" + strings.Join(parts, " "+filter.operator+" ") + ")", nil
	}
	column, err := repository.column(filter.column)
	if err != nil {
		return "", err
	}
	name, err := columnAt(alias, filter.column)
	if err != nil {
		return "", err
	}
	if filter.operator == "is null" || filter.operator == "is not null" {
		return name + " " + filter.operator, nil
	}
	if filter.operator == "contains" || filter.operator == "startsWith" || filter.operator == "endsWith" {
		if column.Kind != "string" {
			return "", errors.New("contains, startsWith and endsWith need a string column")
		}
		text, ok := filter.value.(string)
		if !ok {
			return "", errors.New("invalid ORM string")
		}
		if err := validate(column, text); err != nil {
			return "", err
		}
		pattern, _ := textPattern(filter.operator, text)
		if err := appendParameter(params, pattern); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s like $%d escape '\\'", name, len(*params)), nil
	}
	if filter.operator == "in" {
		values, ok := filter.value.([]any)
		if !ok {
			return "", errors.New("invalid ORM membership")
		}
		if len(values) == 0 {
			return "1 = 0", nil
		}
		if len(*params)+len(values) > MaxParameters {
			return "", errors.New("statement exceeds the database parameter limit")
		}
		placeholders := []string{}
		for _, value := range values {
			if value == nil {
				return "", errors.New("use a null predicate")
			}
			if err := validate(column, value); err != nil {
				return "", err
			}
			if err := appendParameter(params, value); err != nil {
				return "", err
			}
			placeholders = append(placeholders, fmt.Sprintf("$%d", len(*params)))
		}
		return name + " in (" + strings.Join(placeholders, ", ") + ")", nil
	}
	if !slices.Contains([]string{"=", "<>", ">", ">=", "<", "<="}, filter.operator) {
		return "", errors.New("invalid ORM operator")
	}
	if filter.value == nil {
		return "", errors.New("use a null predicate")
	}
	if err := validate(column, filter.value); err != nil {
		return "", err
	}
	if err := appendParameter(params, filter.value); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %s $%d", name, filter.operator, len(*params)), nil
}

// textPattern builds the LIKE pattern of a text search operator from the value
// as written and reports false for every other operator. An empty value matches
// every row that is not NULL.
func textPattern(operator string, value any) (string, bool) {
	text, ok := value.(string)
	if !ok {
		return "", false
	}
	text = escapeLike(text)
	switch operator {
	case "contains":
		return "%" + text + "%", true
	case "startsWith":
		return text + "%", true
	case "endsWith":
		return "%" + text, true
	}
	return "", false
}

// escapeLike makes %, _ and a backslash ordinary characters. The statement names
// the backslash in its ESCAPE clause.
func escapeLike(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "%", "\\%")
	return strings.ReplaceAll(value, "_", "\\_")
}

// FindMany returns the ordered rows matching typed predicates.
func (repository Repository) FindMany(options FindMany) ([]json.RawMessage, error) {
	return repository.find(options.Where, options.OrderBy, options.Limit, options.Offset, options.Lock)
}

// FindFirst returns the first row matching typed predicates and one optional
// options value, or nil when no row matches. It sends one statement with limit 1.
func (repository Repository) FindFirst(options ...FindFirst) (json.RawMessage, error) {
	if len(options) > 1 {
		return nil, errors.New("FindFirst accepts one options value")
	}
	var option FindFirst
	if len(options) == 1 {
		option = options[0]
	}
	one := int32(1)
	rows, err := repository.find(option.Where, option.OrderBy, &one, option.Offset, option.Lock)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return rows[0], nil
}

func (repository Repository) find(where Filter, orders []Order, limit, offset *int32, lock Lock) ([]json.RawMessage, error) {
	lockClause, err := repository.lock(lock)
	if err != nil {
		return nil, err
	}
	table, err := quote(repository.Table.Name)
	if err != nil {
		return nil, err
	}
	selection, err := repository.selection()
	if err != nil {
		return nil, err
	}
	params := []any{}
	predicate, err := repository.filter(where, &params, 0)
	if err != nil {
		return nil, err
	}
	sql := "select " + selection + " from " + table
	if predicate != "" {
		sql += " where " + predicate
	}
	ordered, err := repository.orderAt(orders, "")
	if err != nil {
		return nil, err
	}
	if len(ordered) > 0 {
		sql += " order by " + strings.Join(ordered, ", ")
	}
	for _, item := range []struct {
		name  string
		value *int32
	}{{"limit", limit}, {"offset", offset}} {
		if item.value != nil {
			if *item.value < 0 {
				return nil, errors.New("negative ORM pagination")
			}
			params = append(params, *item.value)
			sql += fmt.Sprintf(" %s $%d", item.name, len(params))
		}
	}
	return repository.query(sql+lockClause, params)
}

// orderAt renders each order as a column of the table reached through alias
// and its direction.
func (repository Repository) orderAt(orders []Order, alias string) ([]string, error) {
	rendered := []string{}
	for _, order := range orders {
		if _, err := repository.column(order.column); err != nil {
			return nil, err
		}
		name, err := columnAt(alias, order.column)
		if err != nil {
			return nil, err
		}
		if order.descending {
			name += " desc"
		} else {
			name += " asc"
		}
		rendered = append(rendered, name)
	}
	return rendered, nil
}

// Count returns the number of rows matching the optional filter; omitting it,
// or passing the zero Filter, counts every row. At most one filter is accepted.
func (repository Repository) Count(where ...Filter) (int64, error) {
	if len(where) > 1 {
		return 0, errors.New("Count accepts one filter")
	}
	var filter Filter
	if len(where) == 1 {
		filter = where[0]
	}
	table, err := quote(repository.Table.Name)
	if err != nil {
		return 0, err
	}
	params := []any{}
	predicate, err := repository.filter(filter, &params, 0)
	if err != nil {
		return 0, err
	}
	sql := "select count(*)::text as count from " + table
	if predicate != "" {
		sql += " where " + predicate
	}
	rows, err := repository.query(sql, params)
	if err != nil {
		return 0, err
	}
	if len(rows) != 1 {
		return 0, errors.New("count did not return one row")
	}
	return rowCount(rows[0])
}

// rowCount reads the exact count a count statement returns as text.
func rowCount(row json.RawMessage) (int64, error) {
	var result struct {
		Count string `json:"count"`
	}
	if host.Decode(row, &result) != nil {
		return 0, errors.New("invalid ORM row count")
	}
	// Counts stay exact in every SDK language, so they are limited to 2^53-1.
	count, err := strconv.ParseUint(result.Count, 10, 64)
	if err != nil || count > host.MaxHandle {
		return 0, errors.New("invalid ORM row count")
	}
	return int64(count), nil
}

// UpdateMany changes the supplied mutable columns on every row matching where
// with one statement and returns how many rows changed. A missing condition is
// rejected, so an omitted filter cannot change the whole table.
func (repository Repository) UpdateMany(where Filter, patch map[string]any) (int64, error) {
	if where.operator == "" {
		return 0, errors.New("UpdateMany requires a condition")
	}
	table, err := quote(repository.Table.Name)
	if err != nil {
		return 0, err
	}
	columns, _, values, err := repository.values(patch, false)
	if err != nil {
		return 0, err
	}
	sets := []string{}
	params := []any{}
	for index, column := range columns {
		params = append(params, values[index])
		sets = append(sets, fmt.Sprintf("%s = $%d", column, len(params)))
	}
	if len(sets) == 0 {
		return 0, errors.New("empty ORM update")
	}
	predicate, err := repository.filter(where, &params, 0)
	if err != nil {
		return 0, err
	}
	if predicate == "" {
		return 0, errors.New("UpdateMany requires a condition")
	}
	rows, err := repository.query("with updated as (update "+table+" set "+strings.Join(sets, ", ")+" where "+predicate+" returning 1) select count(*)::text as count from updated", params)
	if err != nil {
		return 0, err
	}
	if len(rows) != 1 {
		return 0, errors.New("update count did not return one row")
	}
	return rowCount(rows[0])
}

// DeleteMany removes every row matching where with one statement and returns
// how many rows were deleted. A missing condition is rejected.
func (repository Repository) DeleteMany(where Filter) (int64, error) {
	if where.operator == "" {
		return 0, errors.New("DeleteMany requires a condition")
	}
	table, err := quote(repository.Table.Name)
	if err != nil {
		return 0, err
	}
	params := []any{}
	predicate, err := repository.filter(where, &params, 0)
	if err != nil {
		return 0, err
	}
	if predicate == "" {
		return 0, errors.New("DeleteMany requires a condition")
	}
	rows, err := repository.query("with deleted as (delete from "+table+" where "+predicate+" returning 1) select count(*)::text as count from deleted", params)
	if err != nil {
		return 0, err
	}
	if len(rows) != 1 {
		return 0, errors.New("delete count did not return one row")
	}
	return rowCount(rows[0])
}

// Update changes mutable columns on one primary-key-addressed row or returns not_found.
func (repository Repository) Update(key, patch map[string]any) (json.RawMessage, error) {
	return repository.update(key, Filter{}, patch, nil, false)
}

// UpdateIf returns nil when the addressed row no longer matches the condition.
func (repository Repository) UpdateIf(key map[string]any, condition Filter, patch map[string]any) (json.RawMessage, error) {
	return repository.update(key, condition, patch, nil, true)
}

// Increment atomically adds nonzero amounts to mutable integer columns or returns not_found.
func (repository Repository) Increment(key map[string]any, amounts map[string]int32) (json.RawMessage, error) {
	if len(amounts) == 0 {
		return nil, errors.New("increment requires amounts")
	}
	return repository.update(key, Filter{}, nil, amounts, false)
}

// IncrementIf atomically adds nonzero amounts to mutable integer columns and
// optionally patches disjoint columns, returning nil when the addressed row
// does not match the condition. Amounts must be nonempty; patch may be nil or
// empty to only increment. Example:
//
//	columns := ctx.DB.Organizations.Columns()
//	ctx.DB.Organizations.IncrementIf(key, columns.Weight.Lt(5), OrganizationsIncrement{Weight: orm.Optional[int32]{Set: true, Value: 1}}, OrganizationsUpdate{})
func (repository Repository) IncrementIf(key map[string]any, condition Filter, amounts map[string]int32, patch map[string]any) (json.RawMessage, error) {
	if len(amounts) == 0 {
		return nil, errors.New("increment requires amounts")
	}
	return repository.update(key, condition, patch, amounts, true)
}

func (repository Repository) update(key map[string]any, condition Filter, patch map[string]any, amounts map[string]int32, conditional bool) (json.RawMessage, error) {
	table, err := quote(repository.Table.Name)
	if err != nil {
		return nil, err
	}
	sets := []string{}
	params := []any{}
	for name, amount := range amounts {
		column, err := repository.column(name)
		if err != nil {
			return nil, err
		}
		if column.Primary || column.Kind != "integer" || amount == 0 {
			return nil, errors.New("increments require mutable integer columns and nonzero amounts")
		}
		if _, ok := patch[name]; ok {
			return nil, errors.New("column cannot be incremented and set together")
		}
	}
	for _, column := range repository.Table.Columns {
		if amount, ok := amounts[column.Name]; ok {
			name, err := quote(column.Name)
			if err != nil {
				return nil, err
			}
			params = append(params, amount)
			sets = append(sets, fmt.Sprintf("%s = %s + $%d", name, name, len(params)))
		}
	}
	if patch != nil {
		columns, _, values, err := repository.values(patch, false)
		if err != nil {
			return nil, err
		}
		for index, column := range columns {
			params = append(params, values[index])
			sets = append(sets, fmt.Sprintf("%s = $%d", column, len(params)))
		}
	}
	if len(sets) == 0 {
		return nil, errors.New("empty ORM update")
	}
	where, err := repository.key(key, &params)
	if err != nil {
		return nil, err
	}
	if conditional {
		predicate, err := repository.filter(condition, &params, 0)
		if err != nil {
			return nil, err
		}
		if predicate == "" {
			return nil, errors.New("conditional update requires a predicate")
		}
		where += " and (" + predicate + ")"
	}
	selection, err := repository.selection()
	if err != nil {
		return nil, err
	}
	rows, err := repository.query("update "+table+" set "+strings.Join(sets, ", ")+" where "+where+" returning "+selection, params)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		if conditional {
			return nil, nil
		}
		return nil, &host.Error{Code: "not_found"}
	}
	if len(rows) != 1 {
		return nil, errors.New("update did not return one row")
	}
	return rows[0], nil
}

// Delete returns the deleted row, or nil when the complete primary key has no row.
func (repository Repository) Delete(key map[string]any) (json.RawMessage, error) {
	table, err := quote(repository.Table.Name)
	if err != nil {
		return nil, err
	}
	params := []any{}
	where, err := repository.key(key, &params)
	if err != nil {
		return nil, err
	}
	selection, err := repository.selection()
	if err != nil {
		return nil, err
	}
	rows, err := repository.query("delete from "+table+" where "+where+" returning "+selection, params)
	if err != nil {
		return nil, err
	}
	if len(rows) > 1 {
		return nil, errors.New("delete returned multiple rows")
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return rows[0], nil
}

// DecodeRow rejects missing or null required columns before publishing a typed row.
func DecodeRow[T any](data json.RawMessage, table Table) (T, error) {
	var row T
	var object map[string]json.RawMessage
	if host.Decode(data, &object) != nil || object == nil || len(object) != len(table.Columns) {
		return row, errors.New("invalid ORM row")
	}
	for _, column := range table.Columns {
		raw, ok := object[column.Name]
		if !ok {
			return row, errors.New("missing ORM row column")
		}
		if string(raw) == "null" {
			if !column.Nullable {
				return row, errors.New("null ORM row column")
			}
			continue
		}
		var value any
		if column.Kind == "integer" {
			var integer int32
			if json.Unmarshal(raw, &integer) != nil {
				return row, errors.New("invalid ORM row integer")
			}
			value = integer
		} else {
			var text string
			if json.Unmarshal(raw, &text) != nil {
				return row, errors.New("invalid ORM row string")
			}
			value = text
		}
		if column.Kind == "timestamp" {
			normalized, err := normalizeTimestamp(value.(string))
			if err != nil {
				return row, err
			}
			value = normalized
			object[column.Name], err = json.Marshal(normalized)
			if err != nil {
				return row, err
			}
		}
		if err := validate(column, value); err != nil {
			return row, err
		}
	}
	normalized, err := json.Marshal(object)
	if err != nil {
		return row, err
	}
	return row, host.Decode(normalized, &row)
}

var databaseTimestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}(?::\d{2}(?::\d{2})?)?)$`)

func normalizeTimestamp(text string) (string, error) {
	if !databaseTimestamp.MatchString(text) {
		return "", errors.New("unsupported database timestamp")
	}
	text = strings.Replace(text, " ", "T", 1)
	layout := time.RFC3339Nano
	zone := strings.LastIndexAny(text, "+-")
	if zone > 10 {
		switch len(text) - zone {
		case 3:
			text += ":00"
		case 9:
			layout = "2006-01-02T15:04:05.999999999Z07:00:00"
		}
	}
	value, err := time.Parse(layout, text)
	if err != nil || value.Year() < 1 || value.Year() > 9999 || value.UTC().Year() < 1 || value.UTC().Year() > 9999 {
		return "", errors.New("unsupported database timestamp")
	}
	fraction := strings.TrimRight(fmt.Sprintf("%06d", value.Nanosecond()/1000), "0")
	if len(fraction) < 3 {
		fraction += strings.Repeat("0", 3-len(fraction))
	}
	return value.UTC().Format("2006-01-02T15:04:05") + "." + fraction + "Z", nil
}
