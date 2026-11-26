package challenge

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/replay"
)

func TestReplayConsumerBindsAndConsumesTicket(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	var namespace, key string
	protector := replay.ProtectorFunc(func(_ context.Context, gotNamespace, gotKey string, expiresAt time.Time) (bool, error) {
		namespace, key = gotNamespace, gotKey
		return true, nil
	})
	consumer, err := NewReplayConsumer(protector, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ticket := Ticket{Purpose: PurposeWebAuthn, TenantID: "tenant-a", BindingID: "app-a", ChallengeID: "ceremony-1", ExpiresAt: now.Add(time.Minute)}
	proof, err := consumer.ConsumeChallenge(context.Background(), ticket)
	if err != nil || namespace != replay.NamespaceWebAuthn || key == "" || proof.ChallengeID != ticket.ChallengeID || ValidateProof(proof, now) != nil {
		t.Fatalf("proof=%#v namespace=%q key=%q err=%v", proof, namespace, key, err)
	}
}

func TestReplayConsumerFailsClosed(t *testing.T) {
	now := time.Now().UTC()
	ticket := Ticket{Purpose: PurposeOneTimeCode, TenantID: "tenant-a", BindingID: "app-a", ChallengeID: "otp-1", ExpiresAt: now.Add(time.Minute)}
	for _, test := range []struct {
		name     string
		reserved bool
		err      error
		want     error
	}{{"replay", false, nil, ErrReplay}, {"unavailable", false, errors.New("down"), ErrUnavailable}} {
		t.Run(test.name, func(t *testing.T) {
			consumer, _ := NewReplayConsumer(replay.ProtectorFunc(func(context.Context, string, string, time.Time) (bool, error) { return test.reserved, test.err }), func() time.Time { return now })
			if _, err := consumer.ConsumeChallenge(context.Background(), ticket); !errors.Is(err, test.want) {
				t.Fatalf("err=%v, want %v", err, test.want)
			}
		})
	}
	consumer, _ := NewReplayConsumer(replay.ProtectorFunc(func(context.Context, string, string, time.Time) (bool, error) { return true, nil }), func() time.Time { return now })
	ticket.ExpiresAt = now
	if _, err := consumer.ConsumeChallenge(context.Background(), ticket); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired err=%v", err)
	}
}
