package httpauth

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"time"

	"authz-sdk/authn"
	"authz-sdk/sdkerr"
)

// RequestConfig controls conversion from an HTTP request to authn.AuthRequest.
type RequestConfig struct {
	SessionCookieName                string
	APIKeyHeaderName                 string
	ExtractVerifiedClientCertificate bool
	ExpectedAudience                 string
	TenantID                         string
	RequiredAssurance                int
	MaximumAuthenticationAge         time.Duration
	RequiredMethods                  []authn.AuthMethod

	ResolveExpectedAudience         func(*http.Request) (string, error)
	ResolveTenantID                 func(*http.Request) (string, error)
	ResolveRequiredAssurance        func(*http.Request) (int, error)
	ResolveMaximumAuthenticationAge func(*http.Request) (time.Duration, error)
	ResolveRequiredMethods          func(*http.Request) ([]authn.AuthMethod, error)
	ResolveAttributes               func(*http.Request) (map[string]any, error)
}

// ExtractAuthRequest extracts configured credentials and request authentication metadata.
func ExtractAuthRequest(request *http.Request, config RequestConfig) (authn.AuthRequest, error) {
	result := authn.AuthRequest{
		ExpectedAudience:         config.ExpectedAudience,
		TenantID:                 config.TenantID,
		RequiredAssurance:        config.RequiredAssurance,
		MaximumAuthenticationAge: config.MaximumAuthenticationAge,
		RequiredMethods:          append([]authn.AuthMethod(nil), config.RequiredMethods...),
	}

	if config.SessionCookieName != "" {
		var values []string
		for _, cookie := range request.Cookies() {
			if cookie.Name == config.SessionCookieName {
				values = append(values, cookie.Value)
			}
		}
		switch len(values) {
		case 0:
		case 1:
			result.Credentials = append(result.Credentials, authn.Credential{Kind: authn.CredentialSession, Value: values[0]})
		default:
			return authn.AuthRequest{}, fmt.Errorf("%w: duplicate session cookies", authn.ErrCredentialConflict)
		}
	}

	if config.APIKeyHeaderName != "" {
		values := request.Header.Values(config.APIKeyHeaderName)
		switch len(values) {
		case 0:
		case 1:
			if strings.TrimSpace(values[0]) == "" {
				return authn.AuthRequest{}, fmt.Errorf("%w: empty api key", authn.ErrInvalidCredentials)
			}
			result.Credentials = append(result.Credentials, authn.Credential{Kind: authn.CredentialAPIKey, Value: values[0]})
		default:
			return authn.AuthRequest{}, fmt.Errorf("%w: multiple api key headers", authn.ErrCredentialConflict)
		}
	}

	if config.ExtractVerifiedClientCertificate && request.TLS != nil && len(request.TLS.VerifiedChains) > 0 && len(request.TLS.VerifiedChains[0]) > 0 {
		certificate := request.TLS.VerifiedChains[0][0]
		digest := sha256.Sum256(certificate.Raw)
		serialNumber := ""
		if certificate.SerialNumber != nil {
			serialNumber = certificate.SerialNumber.String()
		}
		result.Credentials = append(result.Credentials, authn.Credential{
			Kind:  authn.CredentialMTLS,
			Value: hex.EncodeToString(digest[:]),
			Attributes: map[string]string{
				"subject":       certificate.Subject.String(),
				"common_name":   certificate.Subject.CommonName,
				"serial_number": serialNumber,
			},
		})
	}

	authorizationValues := request.Header.Values("Authorization")
	if len(authorizationValues) > 1 {
		return authn.AuthRequest{}, fmt.Errorf("%w: multiple authorization headers", authn.ErrCredentialConflict)
	}
	if len(authorizationValues) == 1 {
		value := strings.TrimSpace(authorizationValues[0])
		parts := strings.Fields(value)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.Contains(value, ",") {
			return authn.AuthRequest{}, fmt.Errorf("%w: malformed authorization header", authn.ErrInvalidCredentials)
		}
		if strings.TrimSpace(parts[1]) == "" {
			return authn.AuthRequest{}, fmt.Errorf("%w: empty bearer token", authn.ErrInvalidCredentials)
		}
		result.Credentials = append(result.Credentials, authn.Credential{Kind: authn.CredentialBearer, Value: parts[1]})
	}

	var err error
	if config.ResolveExpectedAudience != nil {
		result.ExpectedAudience, err = config.ResolveExpectedAudience(request)
		if err != nil {
			return authn.AuthRequest{}, fmt.Errorf("resolve expected audience: %w", err)
		}
	}
	if config.ResolveTenantID != nil {
		result.TenantID, err = config.ResolveTenantID(request)
		if err != nil {
			return authn.AuthRequest{}, fmt.Errorf("resolve tenant id: %w", err)
		}
	}
	if config.ResolveRequiredAssurance != nil {
		result.RequiredAssurance, err = config.ResolveRequiredAssurance(request)
		if err != nil {
			return authn.AuthRequest{}, fmt.Errorf("resolve required assurance: %w", err)
		}
	}
	if result.RequiredAssurance < 0 {
		return authn.AuthRequest{}, fmt.Errorf("%w: required assurance must not be negative", sdkerr.ErrInvalidArgument)
	}
	if config.ResolveMaximumAuthenticationAge != nil {
		result.MaximumAuthenticationAge, err = config.ResolveMaximumAuthenticationAge(request)
		if err != nil {
			return authn.AuthRequest{}, fmt.Errorf("resolve maximum authentication age: %w", err)
		}
	}
	if result.MaximumAuthenticationAge < 0 {
		return authn.AuthRequest{}, fmt.Errorf("%w: maximum authentication age must not be negative", sdkerr.ErrInvalidArgument)
	}
	if config.ResolveRequiredMethods != nil {
		result.RequiredMethods, err = config.ResolveRequiredMethods(request)
		if err != nil {
			return authn.AuthRequest{}, fmt.Errorf("resolve required methods: %w", err)
		}
		result.RequiredMethods = append([]authn.AuthMethod(nil), result.RequiredMethods...)
	}
	if config.ResolveAttributes != nil {
		result.Attributes, err = config.ResolveAttributes(request)
		if err != nil {
			return authn.AuthRequest{}, fmt.Errorf("resolve request attributes: %w", err)
		}
		result.Attributes = maps.Clone(result.Attributes)
	}
	return result, nil
}
