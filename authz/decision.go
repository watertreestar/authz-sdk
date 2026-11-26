package authorization

import (
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/relationship"
)

// Effect is the outcome of an authorization decision.
type Effect string

const (
	EffectAllow  Effect = "allow"
	EffectDeny   Effect = "deny"
	EffectModify Effect = "modify"
)

// Constraint is a structured restriction that the business data layer must apply safely.
type Constraint struct {
	Kind       string
	Attributes map[string]any
}

// Decision is transport- and engine-neutral.
type Decision struct {
	Effect            Effect
	Reason            string
	Constraints       []Constraint
	RelationshipProof []relationship.Tuple
	AuditEvents       []audit.Event
	Source            string
}

func (d Decision) Allowed() bool {
	return d.Effect == EffectAllow || d.Effect == EffectModify
}

func (d Decision) RequiresEnforcement() bool { return d.Effect == EffectModify }

func Allow(reason, source string) Decision {
	return Decision{Effect: EffectAllow, Reason: reason, Source: source}
}

func Deny(reason, source string) Decision {
	return Decision{Effect: EffectDeny, Reason: reason, Source: source}
}
