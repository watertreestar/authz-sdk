package restriction_test

import (
	"fmt"
	"time"

	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/restriction"
)

func ExampleCheck() {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	userID, _ := accountsystem.SubjectID("user", "1001")
	adminID, _ := accountsystem.SubjectID("admin", "1001")
	subject := restriction.Subject{Type: authn.PrincipalUser, TenantID: "tenant", ID: userID}
	actor := restriction.Subject{Type: authn.PrincipalUser, TenantID: "tenant", ID: adminID}
	next, err := restriction.Disable(restriction.State{Subject: subject}, restriction.DisableRequest{AppID: "community", Service: "comment", Level: 2, Duration: 24 * time.Hour, Reason: "spam", Actor: actor}, now)
	if err != nil {
		panic(err)
	}
	// Host authorizes the admin, then atomically stores State + AuditEvents
	// with CAS on (Subject, ExpectedVersion). This example evaluates the result.
	comment, _ := restriction.Check(next.State, "community", "comment", 1, now)
	read, _ := restriction.Check(next.State, "community", "read", 1, now)
	expired, _ := restriction.Check(next.State, "community", "comment", 1, now.Add(24*time.Hour))
	fmt.Println(comment.Restricted, read.Restricted, expired.Restricted)
	// Output: true false false
}
