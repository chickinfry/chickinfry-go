//go:build chik_conformance

package main

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	required "chickinfry-client-required-auth"
	"github.com/chickinfry/chickinfry-go"
	"github.com/chickinfry/chickinfry-go/conformance/driver"
)

// requiredAuthClients keeps one client per transport because the generated
// client holds the latest signup attempt that later verification calls reuse.
var requiredAuthClients sync.Map

func callRequiredAuth(ctx context.Context, transport *chickinfry.HTTPTransport, operation string, input json.RawMessage) (any, error) {
	value, ok := requiredAuthClients.Load(transport)
	if !ok {
		value, _ = requiredAuthClients.LoadOrStore(transport, required.CreateClient(transport))
	}
	client := value.(*required.Client)
	switch operation {
	case "auth.signup":
		return callTyped(ctx, client.Auth.Signup, input)
	case "auth.send_verification_email":
		// The generated decoder accepts exactly one target like the server does.
		// Decode without it so the SDK itself fills an omitted target or rejects both.
		type targetInput required.AuthSendVerificationEmailInput
		var typed targetInput
		if json.Unmarshal(input, &typed) != nil {
			return nil, errors.New("invalid SDK input")
		}
		return client.Auth.SendVerificationEmail(ctx, required.AuthSendVerificationEmailInput(typed))
	case "auth.verify_email":
		type targetInput required.AuthVerifyEmailInput
		var typed targetInput
		if json.Unmarshal(input, &typed) != nil {
			return nil, errors.New("invalid SDK input")
		}
		return client.Auth.VerifyEmail(ctx, required.AuthVerifyEmailInput(typed))
	case "auth.signin":
		return callTyped(ctx, client.Auth.Signin, input)
	case "auth.logout":
		return callTyped(ctx, client.Auth.Logout, input)
	default:
		return nil, driver.Unimplemented()
	}
}
