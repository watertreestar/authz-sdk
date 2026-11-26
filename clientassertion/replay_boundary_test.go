package clientassertion

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/keyring"
)

// A TTL-aware atomic host adapter: expiry is intentionally enforced so a wrong
// retention deadline cannot be hidden by a permanent used-ID set.
type ttlReplayCache struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]time.Time
}

func (c *ttlReplayCache) ValidateAssertionID(_ context.Context, clientID, tokenID string, until time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := clientID + ":" + tokenID
	if deadline, ok := c.entries[key]; ok && c.now().Before(deadline) {
		return errors.New("used")
	}
	c.entries[key] = until
	return nil
}

func TestReplayReservationIncludesClockSkew(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1700000000, 0)
	now := start
	exp := start.Add(30 * time.Second)
	skew := 20 * time.Second
	cache := &ttlReplayCache{now: func() time.Time { return now }, entries: map[string]time.Time{}}
	v, err := NewVerifier(Config{Audience: "aud", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys{public}, Clients: clients{root.Client{ID: "c", Enabled: true}}, Replay: cache, MaxTTL: time.Minute, ClockSkew: skew, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	raw := assertion(t, private, claims{Issuer: "c", Subject: "c", Audience: audience{"aud"}, IssuedAt: start.Unix(), ExpiresAt: exp.Unix(), TokenID: "j"})
	input := root.ClientCredential{ClientID: "c", Type: CredentialType, Value: raw}
	if _, err := v.VerifyClientCredential(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	if !cache.entries["c:j"].Equal(exp.Add(skew)) {
		t.Fatalf("retention=%v", cache.entries["c:j"])
	}
	for _, instant := range []time.Time{exp, exp.Add(skew - time.Nanosecond)} {
		now = instant
		if _, err := v.VerifyClientCredential(context.Background(), input); !errors.Is(err, ErrReplay) {
			t.Fatalf("at %v: %v", now, err)
		}
	}
	now = exp.Add(skew)
	if _, err := v.VerifyClientCredential(context.Background(), input); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted expiry boundary: %v", err)
	}
}

func TestConcurrentAssertionHasOneWinner(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	cache := &ttlReplayCache{now: func() time.Time { return now }, entries: map[string]time.Time{}}
	v, err := NewVerifier(Config{Audience: "aud", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys{public}, Clients: clients{root.Client{ID: "c", Enabled: true}}, Replay: cache, MaxTTL: time.Minute, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	raw := assertion(t, private, claims{Issuer: "c", Subject: "c", Audience: audience{"aud"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix(), TokenID: "j"})
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := v.VerifyClientCredential(context.Background(), root.ClientCredential{ClientID: "c", Type: CredentialType, Value: raw})
			if err == nil {
				winners.Add(1)
			} else if !errors.Is(err, ErrReplay) {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("winners=%d", winners.Load())
	}
}
