package gin

import (
	"net/http"

	"github.com/watertreestar/authz-sdk/middleware/httpauth"

	ginframework "github.com/gin-gonic/gin"
)

func CSRF(config httpauth.CSRFConfig, responders ...httpauth.ErrorResponder) ginframework.HandlerFunc {
	core := httpauth.CSRF(config, responders...)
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
