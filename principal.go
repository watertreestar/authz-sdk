package authz

import (
	"fmt"

	"authz-sdk/authn"
	"authz-sdk/sdkerr"
)

// SubjectToPrincipal converts the legacy Subject into the normalized authentication model.
func SubjectToPrincipal(subject Subject) authn.Principal {
	principal := authn.Principal{
		Type:       authn.PrincipalType(subject.Type),
		ID:         subject.ID,
		TenantID:   subject.TenantID,
		Attributes: stringMapToAny(subject.Attributes),
	}
	if subject.Actor != nil {
		actor := SubjectToPrincipal(*subject.Actor)
		principal.Actor = &actor
	}
	return principal
}

// PrincipalToSubject converts a normalized Principal to the legacy Subject.
// Non-string attributes are rejected rather than silently losing type information.
func PrincipalToSubject(principal authn.Principal) (Subject, error) {
	attributes := make(map[string]string, len(principal.Attributes))
	for key, value := range principal.Attributes {
		text, ok := value.(string)
		if !ok {
			return Subject{}, fmt.Errorf("%w: principal attribute %q is %T, want string", sdkerr.ErrInvalidArgument, key, value)
		}
		attributes[key] = text
	}
	subject := Subject{
		Type:       SubjectType(principal.Type),
		ID:         principal.ID,
		TenantID:   principal.TenantID,
		Attributes: attributes,
	}
	if principal.Actor != nil {
		actor, err := PrincipalToSubject(*principal.Actor)
		if err != nil {
			return Subject{}, err
		}
		subject.Actor = &actor
	}
	return subject, nil
}

// Principal converts a verified token identity to the normalized authentication model.
func (i TokenIdentity) Principal() authn.Principal {
	principal := SubjectToPrincipal(i.Subject)
	for _, method := range i.AuthenticationMethods {
		principal.Methods = append(principal.Methods, authn.AuthMethod(method))
	}
	principal.Methods = append(principal.Methods, authn.MethodBearer)
	principal.Assurance = i.AuthenticationAssurance
	return principal
}

func stringMapToAny(values map[string]string) map[string]any {
	if values == nil {
		return nil
	}
	out := make(map[string]any, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}
