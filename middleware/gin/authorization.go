package gin

import (
	"net/http"

	authz "authz-sdk"
	"authz-sdk/middleware/httpauth"
	ginframework "github.com/gin-gonic/gin"
)

// Require adapts the net/http authorization middleware to Gin.
func Require(authorizer authz.Authorizer, permission string, resolve httpauth.ResourceResolver, responders ...httpauth.ErrorResponder) ginframework.HandlerFunc {
	core := httpauth.Require(authorizer, permission, resolve, responders...)
	return func(ctx *ginframework.Context) {
		passed := false
		core(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
			passed = true
			ctx.Request = request
		})).ServeHTTP(ctx.Writer, ctx.Request)
		if !passed {
			ctx.Abort()
			return
		}
		ctx.Next()
	}
}
