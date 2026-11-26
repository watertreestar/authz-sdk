package contracttest_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/contracttest"
	"github.com/watertreestar/authz-sdk/replay"
)

// memoryProtector exists only to test the suite. It is deliberately not part
// of the contracttest package's importable API and is not production storage.
type memoryProtector struct {
	mu   sync.Mutex
	keys map[string]time.Time
}

func (p *memoryProtector) Reserve(_ context.Context, namespace, key string, expiresAt time.Time) (bool, error) {
	if err := replay.ValidateReservation(namespace, key, expiresAt); err != nil {
		return false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	composite := namespace + "\x00" + key
	if current, exists := p.keys[composite]; exists && current.After(time.Now()) {
		return false, nil
	}
	p.keys[composite] = expiresAt
	return true, nil
}

func TestReplayProtectorSuite(t *testing.T) {
	contracttest.ReplayProtectorSuite{
		New: func(testing.TB) replay.Protector {
			return &memoryProtector{keys: make(map[string]time.Time)}
		},
	}.Run(t)
}
