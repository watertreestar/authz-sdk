package example_test

import (
	resourcecore "authz-sdk/resource"
	"context"
	"errors"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/appreg"
	"authz-sdk/authn"
	"authz-sdk/authn/lifetime"
	"authz-sdk/delegation"
	"authz-sdk/jose"
	"authz-sdk/keyring"
	"authz-sdk/tenant"
)

func TestApplicationInstallationProjectsServiceAuthorizationAndRevokesAccess(t *testing.T) {
	now := time.Date(2026, 10, 31, 11, 0, 0, 0, time.UTC)
	registry := core.NewRegistry()
	mustNoError(t, registry.RegisterCapability(core.Capability{Code: "reports", Name: "Reports"}))
	mustNoError(t, registry.RegisterPermission(core.Permission{Code: "report:read", Name: "Read reports", Capability: "reports"}))

	tenantMachine, err := tenant.NewMachine(registry, tenant.WithClock(func() time.Time { return now }))
	mustNoError(t, err)
	tenantState, _, err := tenantMachine.CreateTenant(tenant.State{}, tenant.Tenant{ID: "acme", Name: "ACME"}, "platform")
	mustNoError(t, err)
	tenantState, _, err = tenantMachine.CreateProject(tenantState, tenant.Project{ID: "p1", TenantID: "acme", Name: "Project One"}, "admin")
	mustNoError(t, err)

	applicationMachine, err := appreg.NewMachine(registry, appreg.WithClock(func() time.Time { return now }))
	mustNoError(t, err)
	applicationState, _, err := applicationMachine.Register(appreg.State{}, appreg.App{
		ID: "analytics", ProviderTenantID: "platform", Name: "Analytics",
		RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"reports-api"},
	}, "provider-admin")
	mustNoError(t, err)
	installation := appreg.Installation{
		TenantID: "acme", AppID: "analytics", ServiceSubjectID: "svc-analytics",
		ApprovedScopes: []string{"report:read"}, Audiences: []string{"reports-api"},
		Projects: []string{"p1"}, InstalledBy: "tenant-admin",
	}
	if _, _, err := applicationMachine.Install(applicationState, tenantState, installation); !errors.Is(err, appreg.ErrInvalid) {
		t.Fatalf("unpublished application was installable: %v", err)
	}
	applicationState, _, err = applicationMachine.SetPublished(applicationState, "analytics", true, "provider-admin")
	mustNoError(t, err)
	applicationState, events, err := applicationMachine.Install(applicationState, tenantState, installation)
	mustNoError(t, err)
	if len(events) != 1 || events[0].Type != "app.installed" {
		t.Fatalf("installation audit events=%#v", events)
	}
	client, err := appreg.Client(applicationState, "acme", "analytics")
	mustNoError(t, err)
	if !client.Enabled || client.ID != "svc-analytics" {
		t.Fatalf("projected client=%#v", client)
	}
	role, assignments, err := appreg.AccessBindings(registry, applicationState, "acme", "analytics")
	mustNoError(t, err)
	tenantState, _, err = tenantMachine.PutRole(tenantState, role, "tenant-admin")
	mustNoError(t, err)
	for _, assignment := range assignments {
		tenantState, _, err = tenantMachine.AssignRole(tenantState, assignment, "tenant-admin")
		mustNoError(t, err)
	}
	evaluator, err := tenant.NewEvaluator(registry, tenant.WithEvaluationClock(func() time.Time { return now }))
	mustNoError(t, err)
	service := authn.Principal{Type: authn.PrincipalService, ID: client.ID, TenantID: client.TenantID, Attributes: map[string]any{"app_id": client.Attributes["app_id"]}}
	decision, err := evaluator.Authorize(tenantState, service, "report:read", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p1"})
	mustNoError(t, err)
	if !decision.Allowed() {
		t.Fatalf("installed service denied: %#v", decision)
	}
	wrongProject, err := evaluator.Authorize(tenantState, service, "report:read", resourcecore.Resource{Kind: "report", ID: "r2", TenantID: "acme", ProjectID: "p2"})
	mustNoError(t, err)
	if wrongProject.Allowed() {
		t.Fatalf("project binding leaked: %#v", wrongProject)
	}

	applicationState, _, err = applicationMachine.SetInstallationStatus(applicationState, "acme", "analytics", tenant.StatusSuspended, "tenant-admin")
	mustNoError(t, err)
	client, err = appreg.Client(applicationState, "acme", "analytics")
	mustNoError(t, err)
	if client.Enabled {
		t.Fatal("suspended installation still projected an enabled client")
	}
	applicationState, _, err = applicationMachine.SetInstallationStatus(applicationState, "acme", "analytics", tenant.StatusActive, "tenant-admin")
	mustNoError(t, err)
	applicationState, _, err = applicationMachine.Uninstall(applicationState, "acme", "analytics", "tenant-admin")
	mustNoError(t, err)
	if _, err := appreg.Client(applicationState, "acme", "analytics"); !errors.Is(err, appreg.ErrNotInstalled) {
		t.Fatalf("uninstalled client remained available: %v", err)
	}
}

func TestAppGrantDelegationRunAsAndTokenExchangeJourney(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	registry := core.NewRegistry()
	mustNoError(t, registry.RegisterCapability(core.Capability{Code: "orders", Name: "Orders"}))
	mustNoError(t, registry.RegisterPermission(core.Permission{Code: "order:read", Name: "Read orders", Capability: "orders"}))
	mustNoError(t, registry.RegisterPermission(core.Permission{Code: "order:write", Name: "Write orders", Capability: "orders"}))

	applicationMachine, err := appreg.NewMachine(registry, appreg.WithClock(clock))
	mustNoError(t, err)
	applicationState, _, err := applicationMachine.Register(appreg.State{}, appreg.App{
		ID: "orders-provider", ProviderTenantID: "provider", Name: "Orders",
		RequestedScopes: []string{"order:read"}, AllowedAudiences: []string{"orders-api"}, Published: true,
	}, "provider-admin")
	mustNoError(t, err)
	applicationState, _, err = applicationMachine.RequestAppGrant(applicationState, appreg.AppGrant{
		ID: "app-grant-1", ProviderTenantID: "provider", ProviderAppID: "orders-provider",
		ConsumerTenantID: "acme", ConsumerAppID: "gateway",
		RequestedPermissions: []string{"order:read"}, RequestedAudiences: []string{"orders-api"},
		RequestedExpiresAt: now.Add(2 * time.Hour), RequestedBy: "consumer-admin",
	})
	mustNoError(t, err)
	applicationState, _, err = applicationMachine.ApproveAppGrant(applicationState, "app-grant-1", []string{"order:read"}, []string{"orders-api"}, now.Add(time.Hour), "provider-admin")
	mustNoError(t, err)
	applicationState, _, err = applicationMachine.ActivateAppGrant(applicationState, "app-grant-1", "provider-admin")
	mustNoError(t, err)
	activeGrant, err := appreg.ActiveAppGrant(applicationState, "app-grant-1", now)
	mustNoError(t, err)
	if !activeGrant.Enabled || activeGrant.ConsumerTenantID != "acme" {
		t.Fatalf("active app grant=%#v", activeGrant)
	}

	actor := authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "acme"}
	subject := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}
	delegationMachine := delegation.NewMachine(clock)
	delegationState, _, err := delegationMachine.RequestGrant(delegation.State{}, delegation.Grant{
		ID: "delegation-1", TenantID: "acme", Mode: delegation.ModeRestricted,
		Actor: actor, Subject: subject, Scopes: []string{"order:read"}, Audiences: []string{"orders-api"},
		Resources: resourcecore.Selector{ProjectIDs: []string{"p1"}}, ExpiresAt: now.Add(30 * time.Minute),
		Approval: delegation.Approval{Required: true}, ReasonRequired: true,
	}, "alice")
	mustNoError(t, err)
	delegationState, _, err = delegationMachine.Approve(delegationState, "delegation-1", "security-admin")
	mustNoError(t, err)
	delegationState, _, err = delegationMachine.Activate(delegationState, "delegation-1", "security-admin")
	mustNoError(t, err)
	parent := delegation.ParentSessionSnapshot{
		ID: "parent-session", TenantID: "acme",
		Principal: authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "acme"},
		ExpiresAt: now.Add(20 * time.Minute),
	}
	delegationState, _, err = delegationMachine.BeginRunAs(delegationState, delegation.RunAsSession{
		ID: "run-as-1", ParentSessionID: parent.ID, DelegationID: "delegation-1",
		Actor: actor, Subject: subject, Reason: "customer support request",
	}, []string{"order:read"}, resourcecore.Resource{TenantID: "acme", ProjectID: "p1"}, "gateway", parent)
	mustNoError(t, err)
	runAsSecurity, err := delegationState.Sessions[0].SecurityContextAt(now, 2)
	mustNoError(t, err)
	if runAsSecurity.Principal.Actor == nil || runAsSecurity.Principal.Actor.ID != "gateway" {
		t.Fatalf("run-as security context=%#v", runAsSecurity)
	}
	if _, err := delegation.Evaluate(delegationState, "delegation-1", actor, subject, "orders-api", []string{"order:write"}, resourcecore.Resource{TenantID: "acme", ProjectID: "p1"}, now); !errors.Is(err, delegation.ErrScopeExceeded) {
		t.Fatalf("scope expansion accepted: %v", err)
	}
	if _, err := delegation.Evaluate(delegationState, "delegation-1", actor, subject, "orders-api", []string{"order:read"}, resourcecore.Resource{TenantID: "acme", ProjectID: "p2"}, now); !errors.Is(err, delegation.ErrResourceDenied) {
		t.Fatalf("project expansion accepted: %v", err)
	}

	keys := newMemoryKeyStore(now)
	issuer, err := jose.NewIssuer(jose.IssuerConfig{Issuer: keys.metadata.Issuer, Algorithm: keyring.AlgorithmEdDSA, Keys: keys, MaxTokenTTL: time.Hour, Clock: clock})
	mustNoError(t, err)
	verifier, err := jose.NewVerifier(jose.VerifierConfig{Issuer: keys.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys, MaxTokenTTL: time.Hour, Clock: clock})
	mustNoError(t, err)
	source, err := issuer.IssueToken(context.Background(), core.TokenIssueRequest{Identity: core.TokenIdentity{
		Subject: subject, ClientID: "web", Scopes: []string{"order:read", "order:write"}, Audience: []string{"gateway"},
		AuthenticatedAt: now.Add(-time.Minute), AuthenticationMethods: []string{"password", "totp"}, AuthenticationAssurance: 2,
	}, TTL: 15 * time.Minute})
	mustNoError(t, err)
	validator, err := delegation.NewValidator(delegation.StateProviderFunc(func(context.Context, string) (delegation.State, error) {
		return delegationState, nil
	}), clock)
	mustNoError(t, err)
	policyTTL := 10 * time.Minute
	exchange, err := core.NewTokenExchangeService(verifier, issuer, validator, lifetime.Policy{AccessTokenTTL: &policyTTL})
	mustNoError(t, err)
	exchanged, err := exchange.Exchange(context.Background(), core.TokenExchangeRequest{
		SubjectToken: source.Value, SourceAudience: "gateway", TargetAudience: "orders-api",
		Actor: actor, Scopes: []string{"order:read"},
	})
	mustNoError(t, err)
	verified, err := verifier.VerifyToken(context.Background(), exchanged.Value, "orders-api")
	mustNoError(t, err)
	if verified.Subject.ID != "alice" || verified.Subject.Actor == nil || verified.Subject.Actor.ID != "gateway" || verified.DelegationID != "delegation-1" || len(verified.Scopes) != 1 || verified.Scopes[0] != "order:read" {
		t.Fatalf("exchanged identity=%#v", verified)
	}
	if verified.ExpiresAt.After(now.Add(10*time.Minute)) || verified.ExpiresAt.After(source.Identity.ExpiresAt) || verified.ExpiresAt.After(now.Add(30*time.Minute)) {
		t.Fatalf("exchange lifetime escaped a cap: %v", verified.ExpiresAt)
	}

	adapter, err := core.NewTokenAuthnAdapter(verifier, core.WithTokenAuthnClock(clock))
	mustNoError(t, err)
	bearer, err := authn.NewBearerAuthenticator(adapter)
	mustNoError(t, err)
	manager, err := authn.NewManager(authn.ModeFirst, bearer)
	mustNoError(t, err)
	authentication := manager.Authenticate(context.Background(), authn.AuthRequest{
		TenantID: "acme", ExpectedAudience: "orders-api",
		Credentials: []authn.Credential{{Kind: authn.CredentialBearer, Value: exchanged.Value}},
	})
	if authentication.Status != authn.AuthAuthenticated {
		t.Fatalf("exchanged JWT authentication=%#v", authentication)
	}
	pipeline, err := core.NewAuthorizationPipeline(allowAuthorizer{}, registry,
		core.WithDelegationAccessEvaluator(validator), core.WithAuthorizationClock(clock))
	mustNoError(t, err)
	allowed, err := pipeline.AuthorizeSecurity(context.Background(), authentication.SecurityContext, "order:read", resourcecore.Resource{Kind: "order", ID: "o1", TenantID: "acme", ProjectID: "p1", AppID: "orders-api"})
	mustNoError(t, err)
	if !allowed.Allowed() {
		t.Fatalf("delegated subject/actor intersection denied: %#v", allowed)
	}
	denied, err := pipeline.AuthorizeSecurity(context.Background(), authentication.SecurityContext, "order:read", resourcecore.Resource{Kind: "order", ID: "o2", TenantID: "acme", ProjectID: "p2", AppID: "orders-api"})
	mustNoError(t, err)
	if denied.Allowed() {
		t.Fatalf("delegation resource boundary bypassed: %#v", denied)
	}

	delegationState, endEvents, err := delegationMachine.EndRunAsByParentSession(delegationState, parent.ID, "session-service")
	mustNoError(t, err)
	if len(endEvents) != 1 {
		t.Fatalf("parent revocation did not cascade: %#v", endEvents)
	}
	if _, err := delegationState.Sessions[0].SecurityContextAt(now, 2); !errors.Is(err, delegation.ErrDenied) {
		t.Fatalf("ended RunAs remained usable: %v", err)
	}
	applicationState, _, err = applicationMachine.RevokeAppGrant(applicationState, "app-grant-1", "provider-admin")
	mustNoError(t, err)
	if _, err := appreg.ActiveAppGrant(applicationState, "app-grant-1", now); !errors.Is(err, appreg.ErrAppGrantDenied) {
		t.Fatalf("revoked app grant remained active: %v", err)
	}
}
