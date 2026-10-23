package httpauth

import (
	"errors"
	"net/http"

	authz "authz-sdk"
)

// ResourceResolver builds the authorization resource for a request.
type ResourceResolver func(*http.Request) (authz.Resource, error)

// Require authorizes an authenticated Principal for permission and resource.
func Require(authorizer authz.Authorizer, permission string, resolve ResourceResolver, responders ...ErrorResponder) func(http.Handler) http.Handler {
	responder := chooseResponder(responders)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			principal, ok := PrincipalFromContext(request.Context())
			if !ok {
				responder(writer, request, http.StatusUnauthorized, authz.ErrInvalidTokenIdentity)
				return
			}
			if authorizer == nil || resolve == nil || permission == "" {
				responder(writer, request, http.StatusInternalServerError, errors.New("authorization middleware is not configured"))
				return
			}
			subject, err := authz.PrincipalToSubject(principal)
			if err != nil {
				responder(writer, request, http.StatusInternalServerError, err)
				return
			}
			resource, err := resolve(request)
			if err != nil {
				responder(writer, request, http.StatusInternalServerError, err)
				return
			}
			decision, err := authorizer.Authorize(request.Context(), subject, permission, resource)
			if err != nil {
				responder(writer, request, http.StatusInternalServerError, err)
				return
			}
			if !decision.IsAllowed() {
				responder(writer, request, http.StatusForbidden, errors.New("authorization denied"))
				return
			}
			ctx := WithDecision(request.Context(), decision)
			next.ServeHTTP(writer, request.WithContext(ctx))
		})
	}
}
