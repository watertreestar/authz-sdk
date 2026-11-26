package authn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/credential"
	passwordcrypto "github.com/watertreestar/authz-sdk/credential/password"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type passwordResolverStub struct {
	value PasswordIdentity
	err   error
}

func TestPasswordAuthenticatorFailures(t *testing.T) {
	if _, err := NewPasswordAuthenticator(nil, passwordVerifierStub{}); err == nil {
		t.Fatal("缺少 resolver 应失败")
	}
	now := time.Now()
	base := PasswordIdentity{Principal: Principal{Type: PrincipalUser, ID: "u", TenantID: "t"}, Credential: credential.Record{ID: "c", Kind: credential.KindPassword, Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "u", TenantID: "t"}, Status: credential.StatusActive}}
	newAuth := func(identity PasswordIdentity, resolverErr, errorVerify error, valid bool) *PasswordAuthenticator {
		value, _ := NewPasswordAuthenticator(passwordResolverStub{value: identity, err: resolverErr}, passwordVerifierStub{result: passwordcrypto.Result{Valid: valid}, err: errorVerify}, WithPasswordAssurance(2), WithPasswordClock(func() time.Time { return now }))
		return value
	}
	req := AuthRequest{TenantID: "t", Credentials: []Credential{{Kind: CredentialPassword, Value: "pw", Attributes: map[string]string{"identifier": "u"}}}}
	a := newAuth(base, nil, nil, true)
	if a.Name() != "password" || a.Method() != MethodPassword {
		t.Fatal("metadata")
	}
	if result := a.Authenticate(context.Background(), AuthRequest{}); result.Status != AuthNotApplicable {
		t.Fatalf("result=%#v", result)
	}
	for _, test := range []struct {
		name    string
		auth    *PasswordAuthenticator
		request AuthRequest
		target  error
	}{{"missing identifier", a, AuthRequest{TenantID: "t", Credentials: []Credential{{Kind: CredentialPassword, Value: "pw"}}}, ErrInvalidCredentials}, {"not found", newAuth(base, errors.New("missing"), nil, true), req, ErrInvalidCredentials}, {"unavailable", newAuth(base, sdkerr.New(sdkerr.CodeAuthUnavailable, sdkerr.ClassUnavailable, "down"), nil, true), req, ErrPasswordIdentityUnavailable}, {"invalid record", newAuth(PasswordIdentity{Principal: base.Principal, Credential: credential.Record{}}, nil, nil, true), req, ErrInvalidCredentials}, {"bad password", newAuth(base, nil, nil, false), req, ErrInvalidCredentials}, {"pepper", newAuth(base, nil, passwordcrypto.ErrPepperUnavailable, false), req, ErrAuthenticationUnavailable}} {
		t.Run(test.name, func(t *testing.T) {
			result := test.auth.Authenticate(context.Background(), test.request)
			if result.Status != AuthRejected || !errors.Is(result.Err, test.target) {
				t.Fatalf("result=%#v", result)
			}
		})
	}
	expired := base
	expired.Credential.ExpiresAt = now
	if result := newAuth(expired, nil, nil, true).Authenticate(context.Background(), req); !errors.Is(result.Err, ErrExpiredCredentials) {
		t.Fatalf("result=%#v", result)
	}
}

func (s passwordResolverStub) ResolvePasswordIdentity(context.Context, string, string, string, string) (PasswordIdentity, error) {
	return s.value, s.err
}

type passwordVerifierStub struct {
	result passwordcrypto.Result
	err    error
}

func (s passwordVerifierStub) Verify(context.Context, []byte, credential.Verifier) (passwordcrypto.Result, error) {
	return s.result, s.err
}

func TestPasswordAuthenticator(t *testing.T) {
	now := time.Date(2026, 10, 25, 8, 0, 0, 0, time.UTC)
	identity := PasswordIdentity{Principal: Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}, Credential: credential.Record{ID: "c1", Kind: credential.KindPassword, Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "u1", TenantID: "t1"}, Status: credential.StatusActive}, AuthVersion: 3}
	authenticator, err := NewPasswordAuthenticator(passwordResolverStub{value: identity}, passwordVerifierStub{result: passwordcrypto.Result{Valid: true}}, WithPasswordClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	result := authenticator.Authenticate(context.Background(), AuthRequest{TenantID: "t1", AppID: "pc", Credentials: []Credential{{Kind: CredentialPassword, Value: "secret", Attributes: map[string]string{"identifier": "alice"}}}})
	if result.Status != AuthAuthenticated || result.SecurityContext.Principal.Attributes["auth_version"] != int64(3) || result.SecurityContext.Credential.CredentialID != "c1" {
		t.Fatalf("result=%#v", result)
	}
}

func TestPasswordAuthenticatorEnforcesAppBoundaryAndReturnsRehashEffect(t *testing.T) {
	now := time.Now()
	identity := PasswordIdentity{Principal: Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}, AppID: "pc", Credential: credential.Record{ID: "c1", Kind: credential.KindPassword, Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "u1", TenantID: "t1"}, Status: credential.StatusActive}}
	authenticator, err := NewPasswordAuthenticator(passwordResolverStub{value: identity}, passwordVerifierStub{result: passwordcrypto.Result{Valid: true, NeedsRehash: true}}, WithPasswordClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	request := AuthRequest{TenantID: "t1", AppID: "pc", Credentials: []Credential{{Kind: CredentialPassword, Value: "secret", Attributes: map[string]string{"identifier": "alice", "provider": "local"}}}}
	result := authenticator.Authenticate(context.Background(), request)
	if result.Status != AuthAuthenticated || len(result.SecurityContext.CredentialEffects) != 1 || result.SecurityContext.CredentialEffects[0].Type != CredentialEffectRehashRequired {
		t.Fatalf("result=%#v", result)
	}

	request.Credentials[0].Attributes["app_id"] = "mobile"
	if result = authenticator.Authenticate(context.Background(), request); !errors.Is(result.Err, ErrInvalidCredentials) {
		t.Fatalf("credential app result=%#v", result)
	}
	request.Credentials[0].Attributes["app_id"] = "pc"
	otherIdentity := identity
	otherIdentity.AppID = "mobile"
	other, _ := NewPasswordAuthenticator(passwordResolverStub{value: otherIdentity}, passwordVerifierStub{result: passwordcrypto.Result{Valid: true}})
	if result = other.Authenticate(context.Background(), request); !errors.Is(result.Err, ErrInvalidCredentials) {
		t.Fatalf("identity app result=%#v", result)
	}
}
