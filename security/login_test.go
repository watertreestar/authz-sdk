package security_test

import (
	"context"
	"errors"
	"testing"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/loginflow"
	"github.com/watertreestar/authz-sdk/security"
)

type unusedIssuer struct{}

func (unusedIssuer) IssueToken(context.Context, core.TokenIssueRequest) (core.IssuedToken, error) {
	return core.IssuedToken{}, errors.New("unexpected issue")
}

type unusedCommitter struct{}

func (unusedCommitter) CommitLifecycle(context.Context, loginflow.Plan) (loginstate.CommitReceipt, error) {
	return loginstate.CommitReceipt{}, errors.New("unexpected commit")
}

func TestAssemblyBindsLoginServiceToNamedAccountSystem(t *testing.T) {
	config := runtimeConfig()
	lookups := 0
	stop := errors.New("snapshot fixture boundary")
	config.Logins = []security.LoginConfig{{Name: "admin-web", AccountSystem: "admin", Service: loginflow.ServiceConfig{
		Issuer: "https://issuer.example", AppID: "console", ClientID: "web",
		// These dependencies are never used: this test verifies assembly and the
		// authority boundary BEFORE issuance, refresh or commit.
		Dependencies: loginflow.LoginDependencies{Issuer: unusedIssuer{}, Committer: unusedCommitter{}, Refresh: &refresh.Machine{}},
		Snapshots: loginflow.SnapshotProviderFunc(func(_ context.Context, q loginflow.SnapshotQuery) (loginflow.ServiceSnapshot, error) {
			lookups++
			system, _, _ := accountsystem.ParseSubjectID(q.Scope.SubjectID)
			if system != "admin" || q.AppID != "console" || q.ClientID != "web" || q.ProofID != "proof" {
				t.Error("incorrect lifecycle binding", q)
			}
			return loginflow.ServiceSnapshot{}, stop
		}),
	}}}
	runtime, err := security.New(config)
	if err != nil {
		t.Fatal(err)
	}
	service, err := runtime.Login("admin-web")
	if err != nil {
		t.Fatal(err)
	}
	users, _ := runtime.System("user")
	admins, _ := runtime.System("admin")
	user, _ := users.Principal("tenant", "123")
	admin, _ := admins.Principal("tenant", "123")
	if _, err := service.Login(context.Background(), user, "proof", loginflow.LoginRequest{}); !errors.Is(err, accountsystem.ErrMismatch) || lookups != 0 {
		t.Fatal("foreign system reached login storage", err, lookups)
	}
	if _, err := service.Login(context.Background(), admin, "proof", loginflow.LoginRequest{}); !errors.Is(err, stop) || lookups != 1 {
		t.Fatal("bound system failed before snapshot", err, lookups)
	}
	config.Logins[0].AccountSystem = "missing"
	if _, err := security.New(config); err == nil {
		t.Fatal("unknown lifecycle system accepted")
	}
}
