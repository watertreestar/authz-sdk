package gin

import (
	"net/http"

	"github.com/watertreestar/authz-sdk/middleware/httpauth"

	ginframework "github.com/gin-gonic/gin"
)

// Authentication adapts the net/http authentication middleware to Gin.
func Authentication(manager httpauth.AuthenticationManager, config httpauth.RequestConfig, responders ...httpauth.ErrorResponder) ginframework.HandlerFunc {
	core := httpauth.Authentication(manager, config, responders...)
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
