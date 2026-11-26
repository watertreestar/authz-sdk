package compliance

import (
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
)

type AuditReport struct {
	TenantID        string
	From, To        time.Time
	Total, HighRisk int
	ByAction        map[string]int
	ByOutcome       map[audit.Outcome]int
}

// BuildAuditReport aggregates event envelopes only; it does not include event
// details, credentials, tokens or exported data bodies.
func BuildAuditReport(tenantID string, from, to time.Time, events []audit.Event) (AuditReport, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" || from.IsZero() || !from.Before(to) {
		return AuditReport{}, ErrInvalid
	}
	report := AuditReport{TenantID: tenantID, From: from, To: to, ByAction: map[string]int{}, ByOutcome: map[audit.Outcome]int{}}
	for _, event := range events {
		if event.TenantID != tenantID || event.At.Before(from) || !event.At.Before(to) {
			continue
		}
		report.Total++
		report.ByAction[event.Action]++
		report.ByOutcome[event.Outcome]++
		if event.Outcome != audit.OutcomeSuccess || event.Category == audit.CategoryKey || strings.Contains(event.Action, "revoke") || strings.Contains(event.Action, "merge") {
			report.HighRisk++
		}
	}
	return report, nil
}
