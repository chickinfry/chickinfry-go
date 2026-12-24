package database

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/chickinfry/chickinfry-go/server/host"
)

// errTransactionControl is returned for SQL that would begin, end or split the
// transaction of a Transaction callback. Its outcome belongs to the callback
// alone: returning commits it and returning an error rolls it back.
var errTransactionControl = errors.New("Transaction control statements are not allowed inside a transaction. Return from the transaction callback to commit, or throw an error to roll back.")

// Kinds of the tokens a statement head is made of.
const (
	wordToken  = 'w' // An unquoted word, folded to lower case.
	identToken = 'i' // A double quoted identifier, kept as written.
	otherToken = 'o' // Anything else, such as a literal, a placeholder or punctuation.
)

type sqlToken struct {
	kind  byte
	value string
}

func isWordStart(ch byte) bool {
	return ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch == '_' || ch >= 0x80
}

func isWordPart(ch byte) bool {
	return isWordStart(ch) || ch >= '0' && ch <= '9' || ch == '$'
}

func isTagPart(ch byte) bool {
	return isWordStart(ch) || ch >= '0' && ch <= '9'
}

// How the inside of a quoted literal is read.
const (
	plainLiteral  = iota // A doubled quote is part of the literal.
	escapeLiteral        // So is a doubled quote, and a backslash escapes.
	bitLiteral           // B'...' and X'...' end at the next quote.
)

// continuedLiteral reports whether the literal closed just before index i goes
// on, and returns the index of the quote that reopens it. PostgreSQL joins two
// quoted parts when the blanks and line comments between them hold at least one
// newline. A block comment keeps them apart.
func continuedLiteral(sql string, i int) (int, bool) {
	newline := false
	for i < len(sql) {
		switch ch := sql[i]; {
		case ch == '\n' || ch == '\r':
			newline = true
			i++
		case ch == ' ' || ch == '\t' || ch == '\f' || ch == '\v':
			i++
		case ch == '-' && i+1 < len(sql) && sql[i+1] == '-':
			i = skipLineComment(sql, i)
		default:
			return i, newline && ch == '\''
		}
	}
	return i, false
}

// skipLiteral returns the index after the literal that opens on the quote at
// index i, with the parts that continue it. A continued part is read like the
// first one, so the backslashes of E'...' still escape in it. An open literal
// ends with the input.
func skipLiteral(sql string, i int, reading int) int {
	for i++; i < len(sql); i++ {
		if reading == escapeLiteral && sql[i] == '\\' {
			i++
			continue
		}
		if sql[i] != '\'' {
			continue
		}
		if reading != bitLiteral && i+1 < len(sql) && sql[i+1] == '\'' {
			i++
			continue
		}
		next, continued := continuedLiteral(sql, i+1)
		if !continued {
			return i + 1
		}
		i = next
	}
	return len(sql)
}

// skipLineComment returns the index of the newline that ends the line comment
// at index i, or the end of the input.
func skipLineComment(sql string, i int) int {
	for i < len(sql) && sql[i] != '\n' && sql[i] != '\r' {
		i++
	}
	return i
}

// lowerWord folds the ASCII letters of a word, as PostgreSQL does to match a
// keyword. strings.ToLower would also turn some other letters into ASCII ones.
func lowerWord(word string) string {
	folded := []byte(word)
	for index, ch := range folded {
		if ch >= 'A' && ch <= 'Z' {
			folded[index] = ch + 'a' - 'A'
		}
	}
	return string(folded)
}

// skipQuotedIdentifier returns the index after the double quoted identifier
// that opens on index i, its value, and whether it was closed.
func skipQuotedIdentifier(sql string, i int) (int, string, bool) {
	start := i + 1
	for i++; i < len(sql); i++ {
		if sql[i] == '"' {
			if i+1 < len(sql) && sql[i+1] == '"' {
				i++
				continue
			}
			return i + 1, sql[start:i], true
		}
	}
	return i, "", false
}

// skipDollarQuoted returns the index after the dollar quoted block that opens
// on index i and whether it is one that closes. $$ and $tag$ open a block and
// only the same tag closes it. Anything else after the dollar, such as the $1
// of a bound value, is not a block.
func skipDollarQuoted(sql string, i int) (int, bool) {
	end := i + 1
	if end < len(sql) && isWordStart(sql[end]) {
		for end++; end < len(sql) && isTagPart(sql[end]); end++ {
		}
	}
	if end >= len(sql) || sql[end] != '$' {
		return i, false
	}
	tag := sql[i : end+1]
	close := strings.Index(sql[end+1:], tag)
	if close < 0 {
		return len(sql), false
	}
	return end + 1 + close + len(tag), true
}

// statementHeads collects the tokens of each statement. A semicolon ends a
// statement only outside a comment, a string literal, a quoted identifier and
// a dollar quoted block, so a word inside them is never taken for a statement
// word. SQL that ends inside one of them is left as it is; PostgreSQL reports
// it. standardStrings is the server setting standard_conforming_strings: with
// it off, a backslash escapes in a plain literal too.
func statementHeads(sql string, standardStrings bool) [][]sqlToken {
	plain := plainLiteral
	if !standardStrings {
		plain = escapeLiteral
	}
	var heads [][]sqlToken
	var head []sqlToken
	finish := func() {
		if len(head) > 0 {
			heads = append(heads, head)
			head = nil
		}
	}
	other := func() { head = append(head, sqlToken{otherToken, ""}) }
scan:
	for i := 0; i < len(sql); {
		ch := sql[i]
		switch {
		case ch == ' ' || ch >= '\t' && ch <= '\r':
			i++
		case ch == '-' && i+1 < len(sql) && sql[i+1] == '-':
			// A line comment ends at the end of its line.
			i = skipLineComment(sql, i)
		case ch == '/' && i+1 < len(sql) && sql[i+1] == '*':
			// A block comment nests.
			depth := 1
			for i += 2; i < len(sql) && depth > 0; {
				switch {
				case sql[i] == '/' && i+1 < len(sql) && sql[i+1] == '*':
					depth, i = depth+1, i+2
				case sql[i] == '*' && i+1 < len(sql) && sql[i+1] == '/':
					depth, i = depth-1, i+2
				default:
					i++
				}
			}
			if depth > 0 {
				break scan
			}
		case ch == ';':
			finish()
			i++
		case ch == '\'':
			i = skipLiteral(sql, i, plain)
			other()
		case ch == '"':
			var value string
			var closed bool
			i, value, closed = skipQuotedIdentifier(sql, i)
			if !closed {
				break scan
			}
			head = append(head, sqlToken{identToken, value})
		case ch == '$':
			next, block := skipDollarQuoted(sql, i)
			if next == i {
				head = append(head, sqlToken{otherToken, "$"})
				i++
				continue
			}
			i = next
			if !block {
				break scan
			}
			other()
		case isWordStart(ch):
			start := i
			for i++; i < len(sql) && isWordPart(sql[i]); i++ {
			}
			word := lowerWord(sql[start:i])
			if i < len(sql) && sql[i] == '\'' {
				// A prefix that decides how the literal behind it is read.
				switch word {
				case "e":
					i = skipLiteral(sql, i, escapeLiteral)
					other()
					continue
				case "b", "x":
					i = skipLiteral(sql, i, bitLiteral)
					other()
					continue
				}
			}
			head = append(head, sqlToken{wordToken, word})
		case ch == '(' || ch == ')':
			head = append(head, sqlToken{otherToken, sql[i : i+1]})
			i++
		default:
			other()
			i++
		}
	}
	finish()
	return heads
}

// wordAt is the unquoted word of a head at index, or "" when there is none.
func wordAt(head []sqlToken, index int) string {
	if index >= len(head) || head[index].kind != wordToken {
		return ""
	}
	return head[index].value
}

// isSavepointRollbackHead reports whether a head rolls back to a savepoint,
// which keeps the transaction: ROLLBACK TO SAVEPOINT name and ROLLBACK TO
// name, with or without the word WORK or TRANSACTION. The name is a word or a
// quoted identifier, and savepoint is itself a valid one. A plain ROLLBACK has
// no target and ends the transaction.
func isSavepointRollbackHead(head []sqlToken) bool {
	if wordAt(head, 0) != "rollback" {
		return false
	}
	to := 1
	if wordAt(head, 1) == "work" || wordAt(head, 1) == "transaction" {
		to = 2
	}
	if wordAt(head, to) != "to" {
		return false
	}
	target := to + 1
	if wordAt(head, target) == "savepoint" && target+1 < len(head) {
		target++
	}
	return target < len(head) && (head[target].kind == wordToken || head[target].kind == identToken)
}

// isTransactionControlHead reports whether a statement head begins, commits,
// aborts or prepares a transaction. SAVEPOINT, ROLLBACK TO SAVEPOINT, RELEASE
// SAVEPOINT and SET TRANSACTION keep it and are allowed, and so is PREPARE of
// a statement that is named transaction.
func isTransactionControlHead(head []sqlToken) bool {
	switch wordAt(head, 0) {
	case "begin", "commit", "end", "abort":
		return true
	case "start":
		return wordAt(head, 1) == "transaction"
	case "prepare":
		// PREPARE TRANSACTION takes a string. AS or a list of types follows
		// the name of a prepared statement.
		named := wordAt(head, 2) == "as" || len(head) > 2 && head[2] == (sqlToken{otherToken, "("})
		return wordAt(head, 1) == "transaction" && !named
	case "rollback":
		return !isSavepointRollbackHead(head)
	}
	return false
}

// hasTransactionControl reports whether SQL has a statement that would begin,
// end or split a transaction.
//
// The standard SQL body of CREATE FUNCTION and CREATE PROCEDURE is ordinary
// SQL: its BEGIN ATOMIC opens it and a statement that consists of END alone
// closes it, and neither is transaction control. Only such a statement opens
// a body; the same two words anywhere else are a column and its alias, and
// an END behind them ends the transaction.
//
// The server decides how a backslash in a plain literal is read, so SQL with
// one is read both ways and refused when either has transaction control.
func hasTransactionControl(sql string) bool {
	// The frame is JSON, which replaces each invalid byte with U+FFFD. Read the
	// text the server will get.
	if !utf8.ValidString(sql) {
		sql = string([]rune(sql))
	}
	return controlsTransaction(statementHeads(sql, true)) ||
		strings.Contains(sql, `\`) && controlsTransaction(statementHeads(sql, false))
}

// controlsTransaction applies hasTransactionControl to one reading of the SQL.
func controlsTransaction(heads [][]sqlToken) bool {
	bodies := 0
	for _, head := range heads {
		switch {
		case opensAtomicBody(head):
			bodies++
		case bodies > 0 && len(head) == 1 && wordAt(head, 0) == "end":
			bodies--
		case isTransactionControlHead(head):
			return true
		}
	}
	return false
}

// opensAtomicBody reports whether a statement is a CREATE FUNCTION or CREATE
// PROCEDURE, with or without OR REPLACE, whose BEGIN ATOMIC body is still open
// at its end. The body opens outside parentheses; inside them the two words are
// names. BEGIN ATOMIC END is an empty body that closes where it opens.
func opensAtomicBody(head []sqlToken) bool {
	if wordAt(head, 0) != "create" {
		return false
	}
	kind := 1
	if wordAt(head, 1) == "or" && wordAt(head, 2) == "replace" {
		kind = 3
	}
	if wordAt(head, kind) != "function" && wordAt(head, kind) != "procedure" {
		return false
	}
	depth := 0
	for index := kind + 1; index < len(head); index++ {
		switch {
		case head[index] == (sqlToken{otherToken, "("}):
			depth++
		case head[index] == (sqlToken{otherToken, ")"}):
			depth--
		case depth == 0 && wordAt(head, index) == "begin" && wordAt(head, index+1) == "atomic":
			return wordAt(head, index+2) != "end"
		}
	}
	return false
}

// endedTransactionCommand reports whether the command tag of a reply says that
// the statement it answers ended the transaction or split it in two. A host
// may leave the tag out; then nothing is reported.
func endedTransactionCommand(command string, sql string) bool {
	switch command {
	case "":
		return false
	case "BEGIN", "COMMIT", "START TRANSACTION", "PREPARE TRANSACTION":
		return true
	case "ROLLBACK":
		// Rolling back to a savepoint answers ROLLBACK and keeps the
		// transaction, so it counts only when no statement goes back to one.
		for _, head := range statementHeads(sql, true) {
			if isSavepointRollbackHead(head) {
				return false
			}
		}
		return true
	}
	return false
}

// taggedReply reads the command tag an exec reply may carry and, when the
// reply holds nothing but that string and its rows, the rows.
func taggedReply(frame []byte) (command string, rows json.RawMessage) {
	var reply map[string]json.RawMessage
	if len(frame) > host.MaxFrame || host.Decode(frame, &reply) != nil ||
		string(reply["command"]) == "null" || json.Unmarshal(reply["command"], &command) != nil {
		return "", nil
	}
	if len(reply) == 2 {
		rows = reply["rows"]
	}
	return command, rows
}
