package httpauth

import (
	"net"
	"net/http"
	"strings"

	"github.com/watertreestar/authz-sdk/audit"
)

func auditMetadataFromRequest(request *http.Request) audit.Metadata {
	sourceIP := strings.TrimSpace(request.RemoteAddr)
	if host, _, err := net.SplitHostPort(sourceIP); err == nil {
		sourceIP = host
	}
	traceID := strings.TrimSpace(request.Header.Get("Traceparent"))
	return audit.Metadata{
		RequestID:     strings.TrimSpace(request.Header.Get("X-Request-ID")),
		CorrelationID: strings.TrimSpace(request.Header.Get("X-Correlation-ID")),
		TraceID:       traceID,
		SourceIP:      sourceIP,
		UserAgent:     request.UserAgent(),
	}
}

func enrichAuditEvents(request *http.Request, events []audit.Event) []audit.Event {
	return audit.Enrich(events, auditMetadataFromRequest(request))
}

// EnrichAuditEvents attaches request metadata (request/correlation/trace IDs,
// normalized source IP and User-Agent) to isolated copies of events.
func EnrichAuditEvents(request *http.Request, events []audit.Event) []audit.Event {
	return enrichAuditEvents(request, events)
}
