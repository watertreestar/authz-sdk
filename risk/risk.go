// Package risk evaluates host-supplied device and login facts without
// collecting telemetry or contacting external reputation services.
package risk

import (
	"strconv"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type Level string
type Effect string

const (
	LevelLow      Level = "low"
	LevelMedium   Level = "medium"
	LevelHigh     Level = "high"
	LevelCritical Level = "critical"
)
const (
	EffectAllow  Effect = "allow"
	EffectStepUp Effect = "step_up"
	EffectDeny   Effect = "deny"
)

type Device struct {
	ID          string `json:"id"`
	Known       bool   `json:"known"`
	Trusted     bool   `json:"trusted"`
	Compromised bool   `json:"compromised"`
}
type Signals struct {
	TenantID         string `json:"tenant_id"`
	AccountID        string `json:"account_id"`
	Device           Device `json:"device"`
	Network          string `json:"network,omitempty"`
	PreviousNetwork  string `json:"previous_network,omitempty"`
	Location         string `json:"location,omitempty"`
	PreviousLocation string `json:"previous_location,omitempty"`
	FailedAttempts   int    `json:"failed_attempts"`
	ImpossibleTravel bool   `json:"impossible_travel"`
	CredentialLeaked bool   `json:"credential_leaked"`
}
type Policy struct {
	NewDeviceScore         int
	UntrustedDeviceScore   int
	NetworkChangeScore     int
	LocationChangeScore    int
	FailedAttemptScore     int
	FailedAttemptThreshold int
	StepUpScore            int
	DenyScore              int
	RequiredMethods        []authn.AuthMethod
}
type Decision struct {
	Effect          Effect             `json:"effect"`
	Level           Level              `json:"level"`
	Score           int                `json:"score"`
	Reasons         []string           `json:"reasons"`
	RequiredMethods []authn.AuthMethod `json:"required_methods,omitempty"`
	Effects         []DeviceEffect     `json:"effects,omitempty"`
}
type DeviceEffect struct {
	Type      string `json:"type"`
	TenantID  string `json:"tenant_id"`
	AccountID string `json:"account_id"`
	DeviceID  string `json:"device_id,omitempty"`
}

func (d Decision) AuditEvent(signals Signals, actor string, at time.Time) audit.Event {
	outcome := audit.OutcomeSuccess
	code := sdkerr.Code("")
	if d.Effect == EffectStepUp {
		outcome, code = audit.OutcomeDenied, sdkerr.CodeAuthStepUpRequired
	}
	if d.Effect == EffectDeny {
		outcome, code = audit.OutcomeDenied, sdkerr.CodeAuthorizationDenied
	}
	return audit.Event{
		SchemaVersion: audit.SchemaVersion,
		Category:      audit.CategoryRisk, Action: "risk.evaluated", Outcome: outcome, Code: code,
		TenantID: signals.TenantID, Actor: audit.Identity{ID: actor, TenantID: signals.TenantID},
		Subject: audit.Identity{Type: "user", ID: signals.AccountID, TenantID: signals.TenantID},
		At:      at, Reason: strings.Join(d.Reasons, ","),
		Details: map[string]string{"effect": string(d.Effect), "level": string(d.Level), "score": strconv.Itoa(d.Score), "device_id": signals.Device.ID},
	}
}

var ErrInvalid = sdkerr.New(sdkerr.CodeRiskInvalid, sdkerr.ClassInvalidArgument, "invalid risk decision input")

func DefaultPolicy() Policy {
	return Policy{NewDeviceScore: 25, UntrustedDeviceScore: 20, NetworkChangeScore: 10, LocationChangeScore: 20, FailedAttemptScore: 25, FailedAttemptThreshold: 5, StepUpScore: 30, DenyScore: 80, RequiredMethods: []authn.AuthMethod{authn.MethodTOTP, authn.MethodWebAuthn}}
}
func Evaluate(s Signals, p Policy) (Decision, error) {
	s.TenantID, s.AccountID, s.Device.ID = strings.TrimSpace(s.TenantID), strings.TrimSpace(s.AccountID), strings.TrimSpace(s.Device.ID)
	if s.TenantID == "" || s.AccountID == "" || s.FailedAttempts < 0 || p.FailedAttemptThreshold <= 0 || p.NewDeviceScore < 0 || p.UntrustedDeviceScore < 0 || p.NetworkChangeScore < 0 || p.LocationChangeScore < 0 || p.FailedAttemptScore < 0 || p.StepUpScore <= 0 || p.DenyScore <= p.StepUpScore {
		return Decision{}, ErrInvalid
	}
	d := Decision{Effect: EffectAllow, Level: LevelLow}
	add := func(score int, reason string) {
		if score > 0 {
			d.Score += score
			d.Reasons = append(d.Reasons, reason)
		}
	}
	if s.Device.ID != "" && !s.Device.Known {
		add(p.NewDeviceScore, "new_device")
		d.Effects = append(d.Effects, DeviceEffect{"register_device", s.TenantID, s.AccountID, s.Device.ID})
	}
	if s.Device.ID != "" && !s.Device.Trusted {
		add(p.UntrustedDeviceScore, "untrusted_device")
	}
	if s.Network != "" && s.PreviousNetwork != "" && s.Network != s.PreviousNetwork {
		add(p.NetworkChangeScore, "network_changed")
	}
	if s.Location != "" && s.PreviousLocation != "" && s.Location != s.PreviousLocation {
		add(p.LocationChangeScore, "location_changed")
	}
	if s.FailedAttempts >= p.FailedAttemptThreshold {
		add(p.FailedAttemptScore, "repeated_failures")
	}
	if s.ImpossibleTravel {
		add(p.DenyScore, "impossible_travel")
	}
	if s.CredentialLeaked {
		add(p.DenyScore, "credential_leaked")
	}
	if s.Device.Compromised {
		add(p.DenyScore, "device_compromised")
	}
	switch {
	case d.Score >= p.DenyScore:
		d.Effect = EffectDeny
		d.Level = LevelCritical
		d.Effects = append(d.Effects, DeviceEffect{"review_account", s.TenantID, s.AccountID, s.Device.ID})
	case d.Score >= p.StepUpScore:
		d.Effect = EffectStepUp
		d.Level = LevelHigh
		d.RequiredMethods = append([]authn.AuthMethod(nil), p.RequiredMethods...)
	case d.Score > 0:
		d.Level = LevelMedium
	}
	return d, nil
}
