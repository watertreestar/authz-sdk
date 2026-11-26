package sharing

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
)

func TestConcurrentPauseConsumesOneApproval(t *testing.T) {
	f := setup(t)
	p := f.publish(t)
	authorizer := f.service.authorizer
	ready, release := make(chan struct{}, 2), make(chan struct{})
	f.service.authorizer = AuthorizerFunc(func(ctx context.Context, actor authn.SecurityContext, c Command) (Approval, error) {
		a, err := authorizer.AuthorizeSharing(ctx, actor, c)
		ready <- struct{}{}
		<-release
		return a, err
	})
	errors := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Go(func() { errors <- f.service.Pause(context.Background(), f.actor, p.Publication.ID) })
	}
	<-ready
	<-ready
	close(release)
	workers.Wait()
	close(errors)
	winners := 0
	for err := range errors {
		if err == nil {
			winners++
		}
	}
	if winners != 1 || len(f.store.events) != 2 || f.store.pubs[p.Publication.ID].Version != 2 {
		t.Fatal("concurrent publication changes were not fenced", winners)
	}
	consumed := 0
	for _, approval := range f.store.approvals {
		if approval.Consumed {
			consumed++
		}
	}
	if consumed != 2 {
		t.Fatal("losing approval was consumed", consumed)
	} // publish + one pause
}

type malformedStore struct {
	Store
	mutate func(*Snapshot)
}

func (s malformedStore) Load(ctx context.Context, q Query) (Snapshot, error) {
	v, err := s.Store.Load(ctx, q)
	if err == nil {
		s.mutate(&v)
	}
	return v, err
}

func TestAnonymousAndFrameQueriesRejectUnrequestedState(t *testing.T) {
	for _, extra := range []string{"grant", "approval"} {
		t.Run(extra, func(t *testing.T) {
			f := setup(t)
			f.spec.Mode = Anonymous
			p := f.publish(t)
			f.service.store = malformedStore{Store: f.store, mutate: func(v *Snapshot) {
				if extra == "grant" {
					v.Grant = &Grant{}
				} else {
					v.Approval = &Approval{ID: "unrequested"}
				}
			}}
			if _, err := f.service.CheckAnonymous(context.Background(), p.Publication.ID, "report.read", f.spec.Capabilities[0].Resource, Read); err == nil {
				t.Fatal("anonymous query accepted extra state")
			}
			if _, err := f.service.FramePolicy(context.Background(), p.Publication.ID); err == nil {
				t.Fatal("frame query accepted extra state")
			}
		})
	}
}

func TestShortCredentialCannotPredatePublicationVersion(t *testing.T) {
	f := setup(t)
	p := f.publish(t)
	g := f.exchange(t, p.Link.Value)
	stored := f.store.grants[g.ID]
	stored.Credential.IssuedAt = stored.Credential.IssuedAt.Add(-time.Second)
	stored.Credential.ChangedAt = stored.Credential.IssuedAt
	f.store.grants[g.ID] = stored
	if err := f.check(g.Value); err == nil {
		t.Fatal("backdated grant accepted")
	}
}

func TestExchangeRechecksDeadlineAtCommit(t *testing.T) {
	f := setup(t)
	p := f.publish(t)
	f.store.beforeCommit = func(s *testStore, plan Plan) { s.now = plan.NotAfter }
	g, err := f.service.Exchange(context.Background(), p.Link.Value, ExchangeRequest{Origin: "https://reports.example"})
	if err == nil || g.Value != "" || len(f.store.grants) != 0 {
		t.Fatal("expired plan committed")
	}
}
