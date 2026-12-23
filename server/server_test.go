package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func resetRuntime(t testing.TB) {
	t.Helper()
	previousHandler, previousStartup, previousInitialized := handler, startup, initialized
	previousInput, previousOutput := input, output
	t.Cleanup(func() {
		handler, startup, initialized = previousHandler, previousStartup, previousInitialized
		input, output = previousInput, previousOutput
	})
	handler, startup = nil, nil
	initialized = sync.OnceValue(initialize)
	input, output = nil, nil
}

func handleFrame(frame []byte) int32 {
	Allocate(int32(len(frame)))
	copy(input, frame)
	return Handle(int32(len(frame)))
}

func requireFailure(t *testing.T, status, want int32, code string) {
	t.Helper()
	var body map[string]string
	if status != want || json.Unmarshal(output, &body) != nil || len(body) != 1 || body["error"] != code {
		t.Fatalf("failure contract mismatch: status=%d body=%s, want status=%d error=%s", status, output, want, code)
	}
}

func TestRequestCredentialBoundary(t *testing.T) {
	resetRuntime(t)
	for _, test := range []struct {
		name, credentials string
		authenticated     bool
		want              map[string]*string
		status            int32
	}{
		{"platform auth", `,"authorization":"Bearer custom","cookie":"session=custom"`, true, map[string]*string{"authorization": nil, "cookie": nil}, 200},
		{"customer auth", `,"authorization":"Bearer custom","cookie":"session=custom"`, false, map[string]*string{"authorization": new("Bearer custom"), "cookie": new("session=custom")}, 200},
		{"missing", "", false, map[string]*string{"authorization": nil, "cookie": nil}, 200},
		{"null", `,"authorization":null,"cookie":null`, false, map[string]*string{"authorization": nil, "cookie": nil}, 200},
		{"empty", `,"authorization":"","cookie":""`, false, map[string]*string{"authorization": new(""), "cookie": new("")}, 200},
		{"unknown field", `,"unknown":true`, false, nil, 400},
		{"duplicate cookie", `,"cookie":"session=first","cookie":"session=second"`, false, nil, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			Register(func(request Request) (any, error) {
				called = true
				if test.authenticated {
					public := request.Public()
					if request.Authorization == nil || request.Cookie == nil {
						t.Fatal("sanitizing the handler request changed the original authentication request")
					}
					request = public
				}
				return map[string]*string{"authorization": request.Authorization, "cookie": request.Cookie}, nil
			})
			frame := []byte(`{"rid":1,"method":"POST","path":"/probe.run","body":{}` + test.credentials + `}`)
			Allocate(int32(len(frame)))
			copy(input, frame)
			if status := Handle(int32(len(frame))); status != test.status {
				t.Errorf("request status=%d, want=%d", status, test.status)
			}
			if test.status == 400 {
				if string(output) != `{"error":"invalid_input"}` {
					t.Error("rejection response contract mismatch")
				}
				if called {
					t.Error("handler called for rejected request")
				}
				return
			}
			var got map[string]*string
			if err := json.Unmarshal(output, &got); err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatal("handler credential boundary mismatch")
			}
		})
	}
}

func TestRequestHeadersAndPath(t *testing.T) {
	resetRuntime(t)
	Register(func(request Request) (any, error) {
		if request.Path != "/probe.run" || request.Headers.Get("X-Trace") != "trace" ||
			request.Headers.Get("Authorization") != "Bearer example" || request.Headers.Get("Cookie") != "session=example" ||
			request.Headers.Get("Proxy-Authorization") != "" {
			t.Fatal("dispatcher lost request metadata")
		}
		public := request.Public()
		if public.Headers.Get("x-trace") != "trace" || public.Headers.Get("Authorization") != "" || public.Headers.Get("Cookie") != "" {
			t.Fatal("public request did not retain only non-credential headers")
		}
		if request.Headers.Get("Authorization") != "Bearer example" {
			t.Fatal("filtering changed the dispatcher's original request")
		}
		return nil, nil
	})
	frame := []byte(`{"rid":1,"method":"POST","path":"/probe.run","headers":{"x-trace":["trace"],"authorization":["Bearer example"],"cookie":["session=example"],"Proxy-Authorization":["proxy"]},"body_size":2,"body":{}}`)
	if status := handleFrame(frame); status != 200 {
		t.Fatalf("request returned %d", status)
	}
}

func TestHostAuthenticationMetadata(t *testing.T) {
	resetRuntime(t)
	const authenticatedAt = "2026-11-29T10:00:00.000Z"
	const legacy = `{"version":1,"session":{"id":"session-id","user":{"id":"user-id","email":"user@example.test"}}}`
	const verified = `{"version":1,"session":{"id":"session-id","user":{"id":"user-id","email":"user@example.test"},"authenticatedAt":"` + authenticatedAt + `"}}`
	for _, test := range []struct {
		name, metadata string
		status         int32
	}{
		{"verified", `"auth":` + verified, 200},
		{"legacy", `"auth":` + legacy, 200},
		{"unknown authentication time", `"auth":` + strings.Replace(verified, `"`+authenticatedAt+`"`, "null", 1), 200},
		{"empty authentication time", `"auth":` + strings.Replace(verified, authenticatedAt, "", 1), 500},
		{"numeric authentication time", `"auth":` + strings.Replace(verified, `"`+authenticatedAt+`"`, "123", 1), 500},
		{"anonymous", `"auth":{"version":1,"session":null}`, 200},
		{"missing session", `"auth":{"version":1}`, 500},
		{"version", `"auth":{"version":2,"session":null}`, 500},
		{"null frame", `"auth":null`, 500},
		{"extra session field", `"auth":{"version":1,"session":{"id":"s","user":{"id":"u","email":"u@example.test"},"expiresAt":"extra"}}`, 500},
		{"empty id", `"auth":{"version":1,"session":{"id":"s","user":{"id":"","email":"u@example.test"}}}`, 500},
		{"invalid email type", `"auth":{"version":1,"session":{"id":"s","user":{"id":"u","email":true}}}`, 500},
		{"duplicate nested key", `"auth":{"version":1,"version":1,"session":null}`, 500},
		{"noncanonical key", `"Auth":` + verified, 500},
		{"noncanonical duplicate", `"auth":` + verified + `,"Auth":` + verified, 500},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			Register(func(request Request) (any, error) {
				called = true
				session, err := AuthenticationSession(request)
				var want *Session
				if test.name == "legacy" || test.name == "verified" || test.name == "unknown authentication time" {
					want = &Session{ID: "session-id", User: User{ID: "user-id", Email: "user@example.test"}}
					if test.name == "verified" {
						want.AuthenticatedAt = new(authenticatedAt)
					}
				}
				if err != nil || !reflect.DeepEqual(session, want) {
					t.Fatal("verified request lost its session identity")
				}
				if session != nil {
					session.User.ID = "changed"
					if session.AuthenticatedAt != nil {
						*session.AuthenticatedAt = "changed"
					}
					again, err := AuthenticationSession(request)
					if err != nil || !reflect.DeepEqual(again, want) {
						t.Fatal("changing the returned session altered the verified identity")
					}
				}
				if _, err := AuthenticationSession(request.Public()); err == nil {
					t.Fatal("public request retains internal authentication metadata")
				}
				if request.Authorization != nil || request.Cookie != nil || request.Authorize != nil {
					t.Fatal("verified request retains credentials")
				}
				for _, name := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
					if request.Headers.Get(name) != "" {
						t.Fatalf("verified request retains %s", name)
					}
				}
				if request.Headers.Get("X-Trace") != "trace" || string(request.Body) != "invalid JSON" {
					t.Fatal("verified request lost an ordinary header or raw body bytes")
				}
				return nil, nil
			})
			frame := []byte(`{"rid":1,"method":"POST","path":"/probe.run","authorization":"Bearer example","cookie":"session=example","authorize":{"id":"foreign"},"headers":{"x-trace":["trace"],"pRoXy-auTHorization":["example"],"authorization":["Bearer example"],"cookie":["session=example"]},"body_size":12,"body":invalid JSON,` + test.metadata + `}`)
			status := handleFrame(frame)
			if test.status == 200 {
				if status != 200 || !called {
					t.Fatalf("verified request status=%d, called=%t", status, called)
				}
				return
			}
			requireFailure(t, status, test.status, "operation_failed")
			if called {
				t.Fatal("handler called for malformed authentication metadata")
			}
		})
	}
}

func TestTruncatedHostAuthenticationMetadata(t *testing.T) {
	resetRuntime(t)
	Register(func(Request) (any, error) {
		t.Fatal("handler called for truncated authentication metadata")
		return nil, nil
	})
	for name, frame := range map[string]string{
		"before body": `{"rid":1,"auth":{"version":`,
		"after body":  `{"rid":1,"body_size":2,"body":{},"auth":{"version":`,
	} {
		t.Run(name, func(t *testing.T) {
			requireFailure(t, handleFrame([]byte(frame)), 500, "operation_failed")
		})
	}
}

func TestAuthenticationSessionRequiresHostMetadata(t *testing.T) {
	resetRuntime(t)
	Register(func(request Request) (any, error) {
		return AuthenticationSession(request)
	})
	status := handleFrame([]byte(`{"rid":1,"authorization":"Bearer example","headers":{"auth":["spoofed"]},"body":{"auth":{"version":1,"session":{"id":"s","user":{"id":"u","email":"u@example.test"}}}}}`))
	requireFailure(t, status, 500, "operation_failed")
}

func TestPublicRequestFiltersManuallyConstructedHeaders(t *testing.T) {
	request := Request{Headers: Headers{"authorization": {"test"}, "COOKIE": {"test"}, "X-Trace": {"test"}}}
	public := request.Public()
	if len(public.Headers) != 1 || public.Headers.Get("X-Trace") != "test" || len(request.Headers) != 3 {
		t.Fatal("direct context exposed credentials or changed the original headers")
	}
	public.Headers["X-Trace"][0] = "changed"
	if request.Headers.Get("x-trace") != "test" {
		t.Fatal("public context shares header values with the original request")
	}
}

// The host marks a server-only call with its own request frame field. Nothing a
// caller sends reaches that field: headers, the path and the body stay data.
func TestInternalCallMarkerComesOnlyFromTheHostFrame(t *testing.T) {
	for _, test := range []struct {
		name, path, fields, body string
		afterBody, internal      bool
		status                   int32
	}{
		{"host marker", "/probe.run", `"internal":true`, `{}`, false, true, 200},
		{"marker after the body", "/probe.run", "", `{}`, true, true, 200},
		{"absent marker", "/probe.run", "", `{}`, false, false, 200},
		{"internal path without the marker", "/__internal/probe.run", "", `{}`, false, false, 200},
		{"false marker", "/probe.run", `"internal":false`, `{}`, false, false, 200},
		{"null marker", "/probe.run", `"internal":null`, `{}`, false, false, 200},
		{"header named internal", "/probe.run", `"headers":{"internal":["true"]}`, `{}`, false, false, 200},
		{"header carrying the marker name", "/probe.run", `"headers":{"x-chik-internal":["true"],"X-Chik-Internal":["1"]}`, `{}`, false, false, 200},
		{"body carrying the marker", "/probe.run", "", `{"internal":true}`, false, false, 200},
		{"body ending like a frame field", "/probe.run", "", `{},"internal":true`, false, false, 200},
		{"string marker", "/probe.run", `"internal":"true"`, `{}`, false, false, 400},
		{"number marker", "/probe.run", `"internal":1`, `{}`, false, false, 400},
		{"object marker", "/probe.run", `"internal":{}`, `{}`, false, false, 400},
		{"duplicate marker", "/probe.run", `"internal":false,"internal":true`, `{}`, false, false, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			resetRuntime(t)
			fields := ""
			if test.fields != "" {
				fields = "," + test.fields
			}
			frame := fmt.Sprintf(`{"rid":1,"method":"POST","path":%q%s,"body_size":%d,"body":%s}`, test.path, fields, len(test.body), test.body)
			if test.afterBody {
				frame = frame[:len(frame)-1] + `,"internal":true}`
			}
			called := false
			Register(func(request Request) (any, error) {
				called = true
				if public := request.Public(); public.Internal != test.internal {
					t.Errorf("public request internal=%t, want %t", public.Internal, test.internal)
				}
				if string(request.Body) != test.body {
					t.Errorf("body %s, want %s", request.Body, test.body)
				}
				return map[string]bool{"internal": request.Internal}, nil
			})
			status := handleFrame([]byte(frame))
			if status != test.status {
				t.Fatalf("status=%d body=%s, want %d", status, output, test.status)
			}
			if test.status == 400 {
				if called || string(output) != `{"error":"invalid_input"}` {
					t.Fatalf("rejected marker reached the dispatcher: called=%t body=%s", called, output)
				}
				return
			}
			if want := fmt.Sprintf(`{"internal":%t}`, test.internal); string(output) != want {
				t.Fatalf("dispatcher saw %s, want %s", output, want)
			}
		})
	}
}

func TestDispatchOperationErrorDetails(t *testing.T) {
	for _, test := range []struct {
		name, code, want   string
		message            *string
		fields             []FieldError
		status, wantStatus int32
	}{
		{"explicit", "invalid_input", `{"error":"invalid_input","message":"","fields":[{"path":"items[0].quantity","code":"too_large"}]}`, new(""), []FieldError{{Path: "items[0].quantity", Code: "too_large"}}, 422, 422},
		{"invalid message", "invalid_input", `{"error":"invalid_input","fields":[{"path":"quantity","code":"too_large"}]}`, new("private\nline"), []FieldError{{Path: "quantity", Code: "too_large"}}, 422, 422},
		{"invalid field", "invalid_input", `{"error":"invalid_input","message":"Check quantity."}`, new("Check quantity."), []FieldError{{Path: "quantity", Code: "too_large"}, {Path: "items[01]", Code: "bad"}}, 422, 422},
		{"other code", "conflict", `{"error":"conflict","message":"Busy."}`, new("Busy."), []FieldError{{Path: "quantity", Code: "bad"}}, 409, 409},
		{"invalid required code", "Private", `{"error":"operation_failed"}`, new("private"), nil, 409, 500},
	} {
		t.Run(test.name, func(t *testing.T) {
			resetRuntime(t)
			Register(func(Request) (any, error) {
				return nil, NewOperationError(test.code, int(test.status), test.message, test.fields)
			})
			if status := handleFrame([]byte(`{"rid":1}`)); status != test.wantStatus || string(output) != test.want {
				t.Fatalf("response %d %s, want %d %s", status, output, test.wantStatus, test.want)
			}
		})
	}
}

func TestDispatchErrors(t *testing.T) {
	log, err := os.CreateTemp(t.TempDir(), "dispatch-log")
	if err != nil {
		t.Fatal("create log capture failed")
	}
	previousOut, previousErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = log, log
	t.Cleanup(func() {
		os.Stdout, os.Stderr = previousOut, previousErr
		log.Close()
	})
	for _, test := range []struct {
		name   string
		run    Handler
		status int32
		code   string
	}{
		{"sentinel", func(Request) (any, error) { return nil, ErrNotImplemented }, 501, "not_implemented"},
		{"wrapped sentinel", func(Request) (any, error) { return nil, fmt.Errorf("private: %w", ErrNotImplemented) }, 501, "not_implemented"},
		{"explicit error", func(Request) (any, error) { return nil, &OperationError{Status: 409, Code: "conflict"} }, 409, "conflict"},
		{"wrapped explicit error", func(Request) (any, error) {
			return nil, fmt.Errorf("private: %w", &OperationError{Status: 403, Code: "forbidden"})
		}, 403, "forbidden"},
		{"ordinary error", func(Request) (any, error) { return nil, errors.New("private failure") }, 500, "operation_failed"},
		{"same error text", func(Request) (any, error) { return nil, errors.New("not_implemented") }, 500, "operation_failed"},
		{"ordinary panic", func(Request) (any, error) { panic("private failure") }, 500, "operation_failed"},
		{"same panic text", func(Request) (any, error) { panic("not_implemented") }, 500, "operation_failed"},
		{"sentinel panic", func(Request) (any, error) { panic(ErrNotImplemented) }, 500, "operation_failed"},
		{"nil explicit error", func(Request) (any, error) { return nil, (*OperationError)(nil) }, 500, "operation_failed"},
		{"invalid status", func(Request) (any, error) { return nil, &OperationError{Status: 200, Code: "private"} }, 500, "operation_failed"},
		{"redirect status", func(Request) (any, error) { return nil, &OperationError{Status: 302, Code: "private"} }, 500, "operation_failed"},
		{"below error status", func(Request) (any, error) { return nil, &OperationError{Status: 399, Code: "private"} }, 500, "operation_failed"},
		{"first error status", func(Request) (any, error) { return nil, &OperationError{Status: 400, Code: "invalid_input"} }, 400, "invalid_input"},
		{"last error status", func(Request) (any, error) { return nil, &OperationError{Status: 599, Code: "operation_failed"} }, 599, "operation_failed"},
		{"above error status", func(Request) (any, error) { return nil, &OperationError{Status: 600, Code: "private"} }, 500, "operation_failed"},
		{"invalid code", func(Request) (any, error) { return nil, &OperationError{Status: 501} }, 500, "operation_failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resetRuntime(t)
			Register(test.run)
			requireFailure(t, handleFrame([]byte(`{"rid":1}`)), test.status, test.code)
		})
	}
	if info, err := log.Stat(); err != nil || info.Size() != 0 {
		t.Fatal("dispatch failure wrote to a process log")
	}
}

func TestInputUnicodeIsNotSilentlyReplaced(t *testing.T) {
	for _, test := range []struct {
		body  string
		valid bool
	}{
		{`{"password":"123456789012345"}`, true},
		{`{"password":"123456789012345\ud83d\ude00"}`, true},
		{`{"password":"123456789012345\ud800"}`, false},
		{`{"password":"123456789012345\udc00"}`, false},
		{`{"password":"123456789012345","\ud800":"value"}`, false},
		{`{"password":"123456789012345\ud800\u0041"}`, false},
		{`{"password":"123456789012345\\ud800"}`, true},
	} {
		var value struct {
			Password string `json:"password"`
		}
		err := DecodeInput([]byte(test.body), []string{"password"}, &value)
		if (err == nil) != test.valid {
			t.Fatalf("Unicode validity mismatch valid=%t", test.valid)
		}
		if !test.valid {
			failure, ok := errors.AsType[*OperationError](err)
			if !ok || failure.Status != 400 || failure.Code != "invalid_input" {
				t.Fatalf("unpaired surrogate failure = %v, want invalid_input / 400", err)
			}
		}
	}
}

func TestRequestBodyStructure(t *testing.T) {
	for _, test := range []struct {
		name, body, extra string
		status            int32
		code              string
	}{
		{"finite", `{"ignored":1.7976931348623157e308}`, "", 200, ""},
		{"overflow", `{"ignored":1e999}`, "", 400, "invalid_input"},
		{"nested overflow", `{"ignored":[{"value":-1e999}]}`, "", 400, "invalid_input"},
		{"depth 64 scalar", `{"ignored":` + strings.Repeat("[", 63) + `null` + strings.Repeat("]", 63) + `}`, "", 200, ""},
		{"depth 64 empty", `{"ignored":` + strings.Repeat("[", 63) + strings.Repeat("]", 63) + `}`, "", 200, ""},
		{"depth 65 empty", `{"ignored":` + strings.Repeat("[", 64) + strings.Repeat("]", 64) + `}`, "", 400, "invalid_input"},
		{"depth 20000", strings.Repeat("[", 20000) + `null` + strings.Repeat("]", 20000), "", 400, "invalid_input"},
		{"duplicate body key", `{"ignored":1,"ignored":2}`, "", 400, "invalid_input"},
		{"overwritten overflow", `{"ignored":1e999,"ignored":0}`, "", 400, "invalid_input"},
		{"escaped duplicate key", `{"ignored":{"na\u006de":0,"name":1}}`, "", 400, "invalid_input"},
		{"same key in separate objects", `{"ignored":[{"name":"a\"}:[{\\\\x"},{"name":"b"}]}`, "", 200, ""},
		{"duplicate key at depth 60", `{"ignored":` + strings.Repeat("[", 58) + `{"value":1,"value":2}` + strings.Repeat("]", 58) + `}`, "", 400, "invalid_input"},
		{"overwritten depth 20000", `{"ignored":` + strings.Repeat("[", 19999) + `null` + strings.Repeat("]", 19999) + `,"ignored":0}`, "", 400, "invalid_input"},
		{"long integer", `{"ignored":` + strings.Repeat("9", 5000) + `}`, "", 400, "invalid_input"},
		{"finite long integer", `{"ignored":` + strings.Repeat("9", 300) + `}`, "", 200, ""},
		{"unpaired high surrogate", `{"ignored":"\ud800"}`, "", 400, "invalid_input"},
		{"unpaired low surrogate", `{"ignored":"\udc00"}`, "", 400, "invalid_input"},
		{"unpaired key surrogate", `{"\ud800":0}`, "", 400, "invalid_input"},
		{"unpaired low key surrogate", `{"\udc00":0}`, "", 400, "invalid_input"},
		{"high surrogate before non-low escape", `{"ignored":"\ud800\u0041"}`, "", 400, "invalid_input"},
		{"duplicate envelope body", `{}`, `,"body":{}`, 400, "invalid_input"},
		{"deep envelope", `{}`, `,"authorization":` + strings.Repeat("[", 65) + `null` + strings.Repeat("]", 65), 400, "invalid_input"},
		{"malformed envelope suffix", `{}`, `,"cookie":`, 400, "invalid_input"},
		{"body string cannot escape envelope", `{"text":"},\"rid\":7"}`, "", 200, ""},
		{"invalid body UTF-8", "{\"text\":\"\xff\"}", "", 400, "invalid_json"},
		{"syntax error", `{"ignored":!}`, "", 400, "invalid_json"},
		{"truncated body", `{"ignored":`, "", 400, "invalid_json"},
		{"truncated string", `{"ignored":"`, "", 400, "invalid_json"},
		{"empty body", ``, "", 400, "invalid_json"},
		{"trailing body data", `{} false`, "", 400, "invalid_json"},
		{"trailing comma", `{},`, "", 400, "invalid_json"},
		{"trailing closing brace", `{} }`, "", 400, "invalid_json"},
		{"body cannot inject cookie", `{},"cookie":42`, "", 400, "invalid_json"},
		{"body cannot inject body", `{},"body":{}`, "", 400, "invalid_json"},
		{"brackets and escapes in string", `{"text":"[{}]\\\"[{}]"}`, "", 200, ""},
		{"unclosed depth 65", strings.Repeat("[", 65), "", 400, "invalid_json"},
		{"invalid token after depth 65", strings.Repeat("[", 65) + `null` + strings.Repeat("]", 65) + `!`, "", 400, "invalid_json"},
		{"syntax after overflow", `{"ignored":1e999,"broken":!}`, "", 400, "invalid_json"},
		{"syntax after depth 20000", strings.Repeat("[", 20000) + `!` + strings.Repeat("]", 20000), "", 400, "invalid_json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resetRuntime(t)
			calls := 0
			Register(func(request Request) (any, error) {
				var input map[string]json.RawMessage
				if err := DecodeInput(request.Body, nil, &input); err != nil {
					return nil, err
				}
				calls++
				return struct{}{}, nil
			})
			frame := []byte(fmt.Sprintf(`{"rid":1,"method":"POST","path":"/probe.run","body_size":%d,"body":`, len(test.body)) + test.body + test.extra + `}`)
			status := handleFrame(frame)
			if test.status != 200 {
				requireFailure(t, status, test.status, test.code)
				if calls != 0 {
					t.Fatal("invalid body reached business handler")
				}
			} else if status != 200 || calls != 1 {
				t.Fatalf("valid body rejected: status=%d calls=%d", status, calls)
			}
		})
	}
}

func TestRequestBodyFraming(t *testing.T) {
	for _, frame := range []string{
		`{"rid":1,"body_size":-1,"body":{}}`,
		`{"rid":1,"body_size":null,"body":{}}`,
		`{"rid":1,"body_size":"2","body":{}}`,
		`{"rid":1,"body_size":2.5,"body":{}}`,
		`{"rid":1,"body_size":100,"body":{}}`,
		`{"rid":1,"body_size":1,"body":{}}`,
		`{"rid":1,"body_size":3,"body":{}}`,
		`{"rid":1,"body_size":2,"body":{}`,
		`{"rid":1,"body_size":1,"body":!,"rid":0}`,
		`{"rid":1,"body_size":1,"body":!,"cookie":42}`,
		`{"rid":1,"body_size":1,"body":!,"unknown":true}`,
		`{"rid":1,"body_size":1,"body_size":1,"body":!}`,
		`{"rid":1,"body":{},"body_size":null}`,
		`{"rid":1,"body":{},"body_size":2}`,
		`{"rid":1,"body":!,"rid":0}`,
		`{"rid":1,"body":{},"cookie":42}`,
	} {
		t.Run(frame, func(t *testing.T) {
			resetRuntime(t)
			Register(func(Request) (any, error) {
				t.Fatal("invalid envelope reached dispatcher")
				return nil, nil
			})
			requireFailure(t, handleFrame([]byte(frame)), 400, "invalid_input")
		})
	}
}

func TestDecodeInputIDs(t *testing.T) {
	for _, test := range []struct {
		name, id string
		valid    bool
	}{
		{"lowercase", "550e8400-e29b-41d4-a716-446655440000", true},
		{"uppercase", "550E8400-E29B-41D4-A716-446655440000", true},
		{"shape only", "00000000-0000-0000-0000-000000000000", true},
		{"malformed", "not-a-uuid", false},
		{"non-hexadecimal", "550g8400-e29b-41d4-a716-446655440000", false},
		{"wrong separator", "550e8400_e29b-41d4-a716-446655440000", false},
		{"empty", "", false},
		{"trailing newline", "550e8400-e29b-41d4-a716-446655440000\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if ValidUUID(test.id) != test.valid {
				t.Fatalf("UUID validity did not match %t", test.valid)
			}
		})
	}
	var value map[string]string
	err := DecodeInput([]byte(`{"id":"opaque","note":""}`), []string{"id", "note"}, &value)
	if err != nil || value["id"] != "opaque" || value["note"] != "" {
		t.Fatal("ordinary string field was rejected or changed")
	}
}

func BenchmarkInputJSONDepth(b *testing.B) {
	for _, depth := range []int{20000, 40000, 80000} {
		b.Run(fmt.Sprint(depth), func(b *testing.B) {
			body := []byte(strings.Repeat("[", depth) + "null" + strings.Repeat("]", depth))
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if !validJSON(body) {
					b.Fatal("valid deep JSON rejected")
				}
			}
		})
	}
}

func BenchmarkInputJSONShape(b *testing.B) {
	for _, size := range []int{100000, 200000, 400000} {
		for _, shape := range []struct{ name, body string }{
			{"wide", `[` + strings.TrimSuffix(strings.Repeat(`{},`, size), ",") + `]`},
			{"escaped", `{"text":"` + strings.Repeat(`[]{}\"\\`, size) + `"}`},
		} {
			b.Run(fmt.Sprintf("%s/%d", shape.name, size), func(b *testing.B) {
				body := []byte(shape.body)
				b.SetBytes(int64(len(body)))
				for b.Loop() {
					if !validJSON(body) {
						b.Fatal("valid JSON rejected")
					}
				}
			})
		}
	}
}
