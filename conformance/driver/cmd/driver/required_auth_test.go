//go:build chik_conformance

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	required "chickinfry-client-required-auth"
	"github.com/chickinfry/chickinfry-go"
)

func TestRequiredSignupBridge(t *testing.T) {
	calls := 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		switch calls {
		case 1, 2:
			if r.URL.Path != "/auth.signup" || body["email"] != "person@example.test" || body["password"] != "example" {
				t.Error("signup request changed")
			}
			attempt := "first"
			if calls == 2 {
				attempt = "second"
			}
			json.NewEncoder(w).Encode(map[string]any{"accepted": true, "attempt": attempt})
		case 3:
			if r.URL.Path != "/auth.send_verification_email" || len(body) != 1 || body["attempt"] != "second" {
				t.Error("resend did not use latest attempt")
			}
			io.WriteString(w, `{"accepted":true}`)
		case 4:
			if r.URL.Path != "/auth.verify_email" || len(body) != 2 || body["attempt"] != "second" || body["code"] != "123456" {
				t.Error("verification request changed")
			}
			io.WriteString(w, `{"access_token":"access","refresh_token":"refresh","expires_at":"later","refresh_expires_at":"later","user_id":"user","session_id":"session","email_verified":true}`)
		case 5:
			if r.URL.Path != "/auth.signin" || body["email"] != "person@example.test" || body["password"] != "example" {
				t.Error("signin request changed")
			}
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"invalid_credentials"}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer peer.Close()
	transport, err := chickinfry.NewHTTPTransport(peer.URL)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		result, err := callRequiredAuth(t.Context(), transport, "auth.signup", json.RawMessage(`{"email":"person@example.test","password":"example"}`))
		output, ok := result.(required.AuthSignupOutput)
		if err != nil || !ok || !output.Accepted || output.Attempt == "" {
			t.Fatal("signup result was not preserved", err)
		}
	}
	if _, err := callRequiredAuth(t.Context(), transport, "auth.verify_email", json.RawMessage(`{"code":"123456","email":"person@example.test","attempt":"second"}`)); err == nil || calls != 2 {
		t.Fatal("verification with both targets was sent")
	}
	result, err := callRequiredAuth(t.Context(), transport, "auth.send_verification_email", json.RawMessage(`{}`))
	resend, ok := result.(required.AuthSendVerificationEmailOutput)
	if err != nil || !ok || !resend.Accepted {
		t.Fatal("resend result was not preserved", err)
	}
	result, err = callRequiredAuth(t.Context(), transport, "auth.verify_email", json.RawMessage(`{"code":"123456"}`))
	verified, ok := result.(required.AuthVerifyEmailOutput)
	if err != nil || !ok || !verified.EmailVerified {
		t.Fatal("verification result was not preserved", err)
	}
	_, err = callRequiredAuth(t.Context(), transport, "auth.signin", json.RawMessage(`{"email":"person@example.test","password":"example"}`))
	failure, ok := errors.AsType[*chickinfry.OperationError](err)
	if !ok || failure.Code != "invalid_credentials" || failure.Status != http.StatusUnauthorized {
		t.Fatal("signin error was not preserved")
	}
}
