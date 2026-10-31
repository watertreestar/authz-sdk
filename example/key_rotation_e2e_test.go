package example_test

import (
	authn "authz-sdk/authn"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/jose"
	"authz-sdk/keyring"
	"authz-sdk/rotation"
)

type lifecycleKeyStore struct {
	state   keyring.State
	signers map[string]crypto.Signer
}

func (s *lifecycleKeyStore) ActiveSigningKey(_ context.Context, issuer string) (keyring.Key, crypto.Signer, error) {
	for _, key := range s.state.Keys {
		if key.Issuer == issuer && key.Status == keyring.StatusActive {
			return key, s.signers[key.ID], nil
		}
	}
	return keyring.Key{}, nil, errors.New("active signing key not found")
}

func (s *lifecycleKeyStore) ResolveVerificationKey(_ context.Context, issuer, id, algorithm string) (keyring.Key, crypto.PublicKey, error) {
	key, ok := s.state.Find(issuer, id)
	signer := s.signers[id]
	if !ok || signer == nil || string(key.Algorithm) != algorithm {
		return keyring.Key{}, nil, errors.New("verification key not found")
	}
	return key, signer.Public(), nil
}

func TestSigningKeyLifecycleJWTAlgorithmsAndVerificationWindow(t *testing.T) {
	for _, test := range []struct {
		name      string
		algorithm keyring.Algorithm
		generate  func() crypto.Signer
	}{
		{name: "EdDSA", algorithm: keyring.AlgorithmEdDSA, generate: func() crypto.Signer {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				panic(err)
			}
			return private
		}},
		{name: "RS256", algorithm: keyring.AlgorithmRS256, generate: func() crypto.Signer {
			private, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			return private
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Date(2026, 10, 31, 14, 0, 0, 0, time.UTC)
			clock := func() time.Time { return now }
			machine := keyring.NewMachine(keyring.WithClock(clock))
			issuerName := "https://issuer.example/" + test.name
			first := keyring.Key{ID: "key-1", Issuer: issuerName, Algorithm: test.algorithm, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)}
			state, events, err := machine.Add(keyring.State{}, first, "security-admin")
			mustNoError(t, err)
			if len(events) != 1 || state.Keys[0].Status != keyring.StatusStaged {
				t.Fatalf("staged key state=%#v events=%#v", state, events)
			}
			state, _, err = machine.Activate(state, issuerName, "key-1", "security-admin")
			mustNoError(t, err)
			store := &lifecycleKeyStore{state: state, signers: map[string]crypto.Signer{"key-1": test.generate(), "key-2": test.generate()}}
			issuer, err := jose.NewIssuer(jose.IssuerConfig{Issuer: issuerName, Algorithm: test.algorithm, Keys: store, MaxTokenTTL: time.Hour, Clock: clock})
			mustNoError(t, err)
			verifier, err := jose.NewVerifier(jose.VerifierConfig{Issuer: issuerName, AllowedAlgorithms: []keyring.Algorithm{test.algorithm}, Keys: store, MaxTokenTTL: time.Hour, Clock: clock})
			mustNoError(t, err)
			oldToken, err := issuer.IssueToken(context.Background(), core.TokenIssueRequest{Identity: core.TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1,
				Subject: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, Scopes: []string{"report:read"}, Audience: []string{"reports-api"},
			}, TTL: 30 * time.Minute})
			mustNoError(t, err)
			if _, err := verifier.VerifyToken(context.Background(), oldToken.Value, "reports-api"); err != nil {
				t.Fatalf("active-key token did not verify: %v", err)
			}

			now = now.Add(time.Second)
			replacement := keyring.Key{ID: "key-2", Issuer: issuerName, Algorithm: test.algorithm, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)}
			state, events, err = machine.Rotate(state, replacement, "security-admin")
			mustNoError(t, err)
			store.state = state
			if events[0].PreviousKey != "key-1" || state.Keys[0].Status != keyring.StatusRetired || state.Keys[1].Status != keyring.StatusActive {
				t.Fatalf("rotation state=%#v events=%#v", state, events)
			}
			if _, err := verifier.VerifyToken(context.Background(), oldToken.Value, "reports-api"); err != nil {
				t.Fatalf("old token failed inside verification window: %v", err)
			}
			newToken, err := issuer.IssueToken(context.Background(), core.TokenIssueRequest{Identity: core.TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1,
				Subject: authn.Principal{Type: authn.PrincipalService, ID: "service-1", TenantID: "acme"}, Scopes: []string{"report:read"}, Audience: []string{"reports-api"},
			}, TTL: 30 * time.Minute})
			mustNoError(t, err)
			if _, err := verifier.VerifyToken(context.Background(), newToken.Value, "reports-api"); err != nil {
				t.Fatalf("replacement-key token did not verify: %v", err)
			}

			state, _, err = machine.Revoke(state, issuerName, "key-1", "incident-response")
			mustNoError(t, err)
			store.state = state
			if _, err := verifier.VerifyToken(context.Background(), oldToken.Value, "reports-api"); !errors.Is(err, jose.ErrKeyUnavailable) {
				t.Fatalf("revoked key still verified old token: %v", err)
			}
			if _, err := verifier.VerifyToken(context.Background(), newToken.Value, "reports-api"); err != nil {
				t.Fatalf("revoking old key affected replacement: %v", err)
			}
		})
	}
}

func TestRotationPlanMigrationRetryRetentionAndEmergencyRevoke(t *testing.T) {
	now := time.Date(2026, 10, 31, 15, 0, 0, 0, time.UTC)
	machine := rotation.NewMachine(rotation.WithClock(func() time.Time { return now }))
	state, _, err := machine.Schedule(rotation.State{}, rotation.Plan{
		ID: "pepper-rotation", TenantID: "acme", Kind: rotation.MaterialPepper,
		ScheduledAt: now, RetainUntil: now.Add(time.Hour), TotalRecords: 3,
	}, "security-admin")
	mustNoError(t, err)
	state, effects, _, err := machine.Begin(state, "pepper-rotation", "security-admin")
	mustNoError(t, err)
	if len(effects) != 1 || effects[0].Type != rotation.EffectPrepareMaterial {
		t.Fatalf("prepare effects=%#v", effects)
	}
	state, _, _, err = machine.Prepared(state, "pepper-rotation", "pepper-v2", []string{"pepper-v1"}, "security-admin")
	mustNoError(t, err)
	state, effects, _, err = machine.Activated(state, "pepper-rotation", "security-admin")
	mustNoError(t, err)
	if state.Plans[0].Phase != rotation.PhaseMigrating || len(effects) != 2 {
		t.Fatalf("activated rotation=%#v effects=%#v", state.Plans[0], effects)
	}
	state, effects, _, err = machine.RecordMigration(state, "pepper-rotation", 2, 0, 1, "worker")
	mustNoError(t, err)
	if len(effects) != 1 || effects[0].Type != rotation.EffectMigrateBatch || effects[0].BatchSize != 1 {
		t.Fatalf("next migration effects=%#v", effects)
	}
	state, _, _, err = machine.RecordMigration(state, "pepper-rotation", 1, 0, 0, "worker")
	mustNoError(t, err)
	if state.Plans[0].Phase != rotation.PhaseRetaining {
		t.Fatalf("migration did not enter retention: %#v", state.Plans[0])
	}
	if _, _, _, err := machine.Complete(state, "pepper-rotation", "security-admin"); !errors.Is(err, rotation.ErrInvalid) {
		t.Fatalf("retention window was bypassed: %v", err)
	}
	now = now.Add(time.Hour)
	state, effects, _, err = machine.Complete(state, "pepper-rotation", "security-admin")
	mustNoError(t, err)
	if state.Plans[0].Phase != rotation.PhaseCompleted || effects[0].Type != rotation.EffectRetireOldMaterial {
		t.Fatalf("completed rotation=%#v effects=%#v", state.Plans[0], effects)
	}

	retryState, _, err := machine.Schedule(rotation.State{}, rotation.Plan{
		ID: "signing-rotation", Issuer: "https://issuer.example", Kind: rotation.MaterialSigningKey,
		ScheduledAt: now, RetainUntil: now.Add(time.Hour),
	}, "security-admin")
	mustNoError(t, err)
	retryState, _, _, err = machine.Begin(retryState, "signing-rotation", "security-admin")
	mustNoError(t, err)
	retryState, _, err = machine.Fail(retryState, "signing-rotation", "KMS unavailable", "worker")
	mustNoError(t, err)
	retryState, effects, _, err = machine.Retry(retryState, "signing-rotation", "security-admin")
	mustNoError(t, err)
	if retryState.Plans[0].RetryCount != 1 || effects[0].Type != rotation.EffectPrepareMaterial {
		t.Fatalf("retry state=%#v effects=%#v", retryState.Plans[0], effects)
	}
	retryState, _, _, err = machine.Prepared(retryState, "signing-rotation", "key-v2", []string{"key-v1"}, "security-admin")
	mustNoError(t, err)
	retryState, emergencyEffects, emergencyEvents, err := machine.EmergencyRevoke(retryState, "signing-rotation", []string{"key-v1"}, "incident-response")
	mustNoError(t, err)
	if len(emergencyEffects) != 1 || emergencyEffects[0].Type != rotation.EffectEmergencyRevoke || len(emergencyEvents) != 1 || retryState.Plans[0].Phase != rotation.PhaseActivating {
		t.Fatalf("emergency revoke state=%#v effects=%#v events=%#v", retryState.Plans[0], emergencyEffects, emergencyEvents)
	}
}
