// Package httpadapter provides strict net/http OAuth/OIDC codecs. It exposes
// no routes and never starts a server.
package httpadapter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/oidc"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const defaultMaxFormBytes int64 = 64 * 1024

var ErrInvalidHTTPRequest = sdkerr.New(sdkerr.CodeOAuthHTTPInvalid, sdkerr.ClassInvalidArgument, "invalid oauth http request")

type Decoder struct{ MaxFormBytes int64 }

type TokenRequest struct {
	GrantType           oauthflow.GrantType
	Code                string
	RedirectURI         string
	CodeVerifier        string
	RefreshToken        string
	ClientID            string
	Scopes              []string
	ClientAssertionType string
	ClientAssertion     string
}

func (d Decoder) DecodeAuthorizationRequest(request *http.Request) (oauthflow.AuthorizationRequest, error) {
	if request == nil || request.URL == nil || request.Method != http.MethodGet {
		return oauthflow.AuthorizationRequest{}, ErrInvalidHTTPRequest
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		return oauthflow.AuthorizationRequest{}, ErrInvalidHTTPRequest
	}
	values, err := strictValues(query, map[string]bool{"client_id": true, "redirect_uri": true, "response_type": true, "scope": true, "state": true, "nonce": true, "code_challenge": true, "code_challenge_method": true, "prompt": true, "max_age": true})
	if err != nil {
		return oauthflow.AuthorizationRequest{}, err
	}
	result := oauthflow.AuthorizationRequest{ClientID: values.Get("client_id"), RedirectURI: values.Get("redirect_uri"), ResponseType: values.Get("response_type"), Scopes: fields(values.Get("scope")), State: values.Get("state"), Nonce: values.Get("nonce"), CodeChallenge: values.Get("code_challenge"), CodeChallengeMethod: values.Get("code_challenge_method"), Prompt: fields(values.Get("prompt"))}
	if raw := values.Get("max_age"); raw != "" {
		value, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || value < 0 {
			return oauthflow.AuthorizationRequest{}, ErrInvalidHTTPRequest
		}
		result.MaxAgeSeconds = &value
	}
	if result.ClientID == "" || result.RedirectURI == "" || result.ResponseType != "code" || len(result.Scopes) == 0 || result.State == "" {
		return oauthflow.AuthorizationRequest{}, ErrInvalidHTTPRequest
	}
	return result, nil
}

func (d Decoder) DecodeTokenRequest(request *http.Request) (TokenRequest, error) {
	values, err := d.decodeForm(request)
	if err != nil {
		return TokenRequest{}, err
	}
	values, err = strictValues(values, map[string]bool{"grant_type": true, "code": true, "redirect_uri": true, "code_verifier": true, "refresh_token": true, "client_id": true, "scope": true, "client_assertion_type": true, "client_assertion": true})
	if err != nil {
		return TokenRequest{}, err
	}
	result := TokenRequest{GrantType: oauthflow.GrantType(values.Get("grant_type")), Code: values.Get("code"), RedirectURI: values.Get("redirect_uri"), CodeVerifier: values.Get("code_verifier"), RefreshToken: values.Get("refresh_token"), ClientID: values.Get("client_id"), Scopes: fields(values.Get("scope")), ClientAssertionType: values.Get("client_assertion_type"), ClientAssertion: values.Get("client_assertion")}
	switch result.GrantType {
	case oauthflow.GrantAuthorizationCode:
		if result.Code == "" || result.RedirectURI == "" || result.CodeVerifier == "" || result.RefreshToken != "" {
			return TokenRequest{}, ErrInvalidHTTPRequest
		}
	case oauthflow.GrantRefreshToken:
		if result.RefreshToken == "" || result.Code != "" || result.CodeVerifier != "" {
			return TokenRequest{}, ErrInvalidHTTPRequest
		}
	case oauthflow.GrantClientCredentials:
		if result.Code != "" || result.RefreshToken != "" || result.CodeVerifier != "" {
			return TokenRequest{}, ErrInvalidHTTPRequest
		}
	default:
		return TokenRequest{}, ErrInvalidHTTPRequest
	}
	if (result.ClientAssertion == "") != (result.ClientAssertionType == "") {
		return TokenRequest{}, ErrInvalidHTTPRequest
	}
	if result.ClientAssertionType != "" && result.ClientAssertionType != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		return TokenRequest{}, ErrInvalidHTTPRequest
	}
	return result, nil
}

func (d Decoder) DecodeLogoutRequest(request *http.Request) (oidc.LogoutRequest, error) {
	if request == nil || request.URL == nil || request.Method != http.MethodGet {
		return oidc.LogoutRequest{}, ErrInvalidHTTPRequest
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		return oidc.LogoutRequest{}, ErrInvalidHTTPRequest
	}
	values, err := strictValues(query, map[string]bool{"id_token_hint": true, "client_id": true, "post_logout_redirect_uri": true, "state": true})
	if err != nil {
		return oidc.LogoutRequest{}, err
	}
	result := oidc.LogoutRequest{IDTokenHint: values.Get("id_token_hint"), ClientID: values.Get("client_id"), PostLogoutRedirectURI: values.Get("post_logout_redirect_uri"), State: values.Get("state")}
	if result.IDTokenHint == "" {
		return oidc.LogoutRequest{}, ErrInvalidHTTPRequest
	}
	return result, nil
}

func (d Decoder) decodeForm(request *http.Request) (url.Values, error) {
	if request == nil || request.Method != http.MethodPost || request.Body == nil {
		return nil, ErrInvalidHTTPRequest
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return nil, ErrInvalidHTTPRequest
	}
	limit := d.MaxFormBytes
	if limit == 0 {
		limit = defaultMaxFormBytes
	}
	if limit < 1 {
		return nil, ErrInvalidHTTPRequest
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, ErrInvalidHTTPRequest
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, ErrInvalidHTTPRequest
	}
	return values, nil
}

func strictValues(values url.Values, allowed map[string]bool) (url.Values, error) {
	for key, items := range values {
		if !allowed[key] || len(items) != 1 || strings.ContainsAny(key, "\x00\r\n") {
			return nil, ErrInvalidHTTPRequest
		}
	}
	return values, nil
}

func fields(value string) []string { return strings.Fields(value) }

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

type OAuthError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
	ErrorURI         string `json:"error_uri,omitempty"`
}

type Writer struct{}

func (Writer) WriteToken(writer http.ResponseWriter, response TokenResponse) error {
	if response.AccessToken == "" || response.TokenType == "" || response.ExpiresIn <= 0 {
		return ErrInvalidHTTPRequest
	}
	return writeJSON(writer, http.StatusOK, response, true)
}

func (Writer) WriteError(writer http.ResponseWriter, status int, response OAuthError) error {
	if !validOAuthError(response.Error) || status != http.StatusBadRequest && status != http.StatusUnauthorized && status != http.StatusInternalServerError && status != http.StatusServiceUnavailable {
		return ErrInvalidHTTPRequest
	}
	return writeJSON(writer, status, response, true)
}

func (Writer) WriteDiscovery(writer http.ResponseWriter, metadata oidc.Metadata) error {
	if err := metadata.Validate(); err != nil {
		return err
	}
	return writeJSON(writer, http.StatusOK, metadata, false)
}

// WriteJWKS writes a public-only key set with an explicit host-selected cache
// lifetime. It does not register a JWKS endpoint or load keys from storage.
func (Writer) WriteJWKS(writer http.ResponseWriter, set jose.JWKS, maxAgeSeconds int) error {
	if maxAgeSeconds < 0 || maxAgeSeconds > 86400 {
		return ErrInvalidHTTPRequest
	}
	encoded, err := json.Marshal(set)
	if err != nil {
		return err
	}
	if _, err := jose.ParseJWKS(encoded); err != nil {
		return err
	}
	writer.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", maxAgeSeconds))
	return writeJSON(writer, http.StatusOK, set, false)
}

func writeJSON(writer http.ResponseWriter, status int, value any, noStore bool) error {
	if writer == nil {
		return ErrInvalidHTTPRequest
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(value); err != nil {
		return err
	}
	header := writer.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("X-Content-Type-Options", "nosniff")
	if noStore {
		header.Set("Cache-Control", "no-store")
		header.Set("Pragma", "no-cache")
	}
	writer.WriteHeader(status)
	_, err := writer.Write(body.Bytes())
	return err
}

func validOAuthError(value string) bool {
	switch value {
	case "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope", "server_error", "temporarily_unavailable":
		return true
	default:
		return false
	}
}
