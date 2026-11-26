package transition

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// CommitReceipt is returned only after durable atomic persistence of the exact
// plan, its guards and audit/outbox events. It is never accepted from a client.
type CommitReceipt struct {
	OperationID string
	Digest      string
	CommittedAt time.Time
}

// Fingerprint binds a non-secret, JSON-serializable plan or snapshot. Hosts must
// use the same canonical model, not arbitrary database row representations.
func Fingerprint(value any) (string, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func (r CommitReceipt) Check(operationID, digest string, earliest, deadline time.Time) error {
	if operationID == "" || digest == "" || r.OperationID != operationID || r.Digest != digest || earliest.IsZero() || deadline.IsZero() || r.CommittedAt.IsZero() || r.CommittedAt.Before(earliest) || !r.CommittedAt.Before(deadline) {
		return ErrInvalidProof
	}
	return nil
}
