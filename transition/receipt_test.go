package transition

import (
	"testing"
	"time"
)

func TestReceiptRequiresExactPlanAndExclusiveCommitFence(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := now.Add(time.Minute)
	r := CommitReceipt{OperationID: "op", Digest: "digest", CommittedAt: now}
	if err := r.Check("op", "digest", now, end); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []CommitReceipt{{"other", "digest", now}, {"op", "other", now}, {"op", "digest", now.Add(-time.Nanosecond)}, {"op", "digest", end}, {"op", "digest", time.Time{}}} {
		if err := bad.Check("op", "digest", now, end); err == nil {
			t.Fatal("bad receipt accepted", bad)
		}
	}
}
