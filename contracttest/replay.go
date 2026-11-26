// Package contracttest provides optional black-box contract suites for host
// implementations. It contains no storage implementation.
package contracttest

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/replay"
)

// ReplayProtectorSuite verifies the observable atomic-reservation contract of
// a host replay.Protector. New must return an isolated protector for each
// subtest. If the production implementation needs cleanup, register it through
// tb.Cleanup inside New.
type ReplayProtectorSuite struct {
	New       func(testing.TB) replay.Protector
	Namespace string
	KeyPrefix string
	Now       func() time.Time
}

// Run registers the replay protector contract tests below t.
func (s ReplayProtectorSuite) Run(t *testing.T) {
	t.Helper()
	if s.New == nil {
		t.Fatal("contracttest: ReplayProtectorSuite.New is required")
	}

	t.Run("first reservation and live duplicate", func(t *testing.T) {
		protector := s.newProtector(t)
		expiresAt := s.now().Add(time.Hour)
		key := s.key(t, "duplicate")
		if !reserve(t, protector, s.namespace(), key, expiresAt) {
			t.Fatal("first reservation was rejected")
		}
		if reserve(t, protector, s.namespace(), key, expiresAt) {
			t.Fatal("live duplicate reservation succeeded")
		}
	})

	t.Run("namespace isolation", func(t *testing.T) {
		protector := s.newProtector(t)
		expiresAt := s.now().Add(time.Hour)
		key := s.key(t, "namespace")
		if !reserve(t, protector, s.namespace(), key, expiresAt) || !reserve(t, protector, s.namespace()+"_other", key, expiresAt) {
			t.Fatal("same key in distinct namespaces was not isolated")
		}
	})

	t.Run("key isolation", func(t *testing.T) {
		protector := s.newProtector(t)
		expiresAt := s.now().Add(time.Hour)
		if !reserve(t, protector, s.namespace(), s.key(t, "key_a"), expiresAt) || !reserve(t, protector, s.namespace(), s.key(t, "key_b"), expiresAt) {
			t.Fatal("distinct keys were not isolated")
		}
	})

	t.Run("concurrent reservation succeeds exactly once", func(t *testing.T) {
		protector := s.newProtector(t)
		expiresAt := s.now().Add(time.Hour)
		key := s.key(t, "concurrent")
		const workers = 32
		start := make(chan struct{})
		errors := make(chan error, workers)
		var successes atomic.Int32
		var wait sync.WaitGroup
		wait.Add(workers)
		for range workers {
			go func() {
				defer wait.Done()
				<-start
				reserved, err := protector.Reserve(context.Background(), s.namespace(), key, expiresAt)
				if err != nil {
					errors <- err
					return
				}
				if reserved {
					successes.Add(1)
				}
			}()
		}
		close(start)
		wait.Wait()
		close(errors)
		for err := range errors {
			t.Errorf("Reserve returned error: %v", err)
		}
		if got := successes.Load(); got != 1 {
			t.Fatalf("successful reservations = %d, want 1", got)
		}
	})
}

func (s ReplayProtectorSuite) newProtector(t testing.TB) replay.Protector {
	t.Helper()
	protector := s.New(t)
	if protector == nil {
		t.Fatal("contracttest: ReplayProtectorSuite.New returned nil")
	}
	return protector
}

func (s ReplayProtectorSuite) namespace() string {
	if s.Namespace != "" {
		return s.Namespace
	}
	return "authz_sdk_contract_test"
}

func (s ReplayProtectorSuite) key(t testing.TB, suffix string) string {
	t.Helper()
	prefix := s.KeyPrefix
	if prefix == "" {
		prefix = "contract"
	}
	return fmt.Sprintf("%s_%s_%s", prefix, t.Name(), suffix)
}

func (s ReplayProtectorSuite) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func reserve(t testing.TB, protector replay.Protector, namespace, key string, expiresAt time.Time) bool {
	t.Helper()
	reserved, err := protector.Reserve(context.Background(), namespace, key, expiresAt)
	if err != nil {
		t.Fatalf("Reserve returned error: %v", err)
	}
	return reserved
}
