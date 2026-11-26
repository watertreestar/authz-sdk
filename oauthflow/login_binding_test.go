package oauthflow

import (
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"testing"
	"time"
)

func TestAccessIntentCarriesStrictLoginBinding(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	binding := loginstate.Binding{SchemaVersion: loginstate.SchemaVersion, Issuer: "https://issuer", TenantID: "tenant", SubjectType: "user", SubjectID: "alice", AppID: "bank", ClientID: "ios", SessionID: "s", FamilyID: "f", AuthVersion: 4}
	intent := TokenIssueIntent{LoginBinding: &binding, TenantID: "tenant", ClientID: "ios", SubjectID: "alice", Scopes: []string{"read"}, Audiences: []string{"api"}, AuthenticatedAt: now, AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1}
	got, err := AccessTokenIdentity(intent, "bank", now.Add(time.Minute))
	if err != nil || got.SessionID != "s" || got.RefreshFamilyID != "f" || got.AuthenticationVersion != 4 || got.CredentialProfile != loginstate.UserSessionProfile || got.Issuer != binding.Issuer {
		t.Fatal(got, err)
	}
	bad := binding
	bad.ClientID = "other"
	intent.LoginBinding = &bad
	if _, err := AccessTokenIdentity(intent, "bank", now.Add(time.Minute)); err == nil {
		t.Fatal("cross-client projection")
	}
	intent.LoginBinding = &binding
	if _, err := AccessTokenIdentity(intent, "other", now.Add(time.Minute)); err == nil {
		t.Fatal("cross-app projection")
	}
}
