package gin

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	authz "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/sdkerr"

	ginframework "github.com/gin-gonic/gin"
)

func TestRouterRegistersPermissionMetadataAndMiddleware(t *testing.T) {
	ginframework.SetMode(ginframework.TestMode)
	registry := authz.NewRegistry()
	if err := registry.RegisterCapability(authz.Capability{Code: "orders", Name: "Orders"}); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterPermission(authz.Permission{Code: "order:read", Name: "Read", Capability: "orders"}); err != nil {
		t.Fatal(err)
	}
	engine := ginframework.New()
	group := engine.Group("/api")
	called := make([]string, 0, 2)
	router, err := NewRouter(group, registry, func(permission string) ginframework.HandlerFunc {
		return func(ctx *ginframework.Context) {
			called = append(called, "auth:"+permission)
			ctx.Next()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := router.GET("/orders/:id", "order:read", func(ctx *ginframework.Context) {
		called = append(called, "handler")
		ctx.Status(http.StatusNoContent)
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/orders/o1", nil)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || len(called) != 2 || called[0] != "auth:order:read" || called[1] != "handler" {
		t.Fatalf("status=%d called=%v", response.Code, called)
	}
	if err := registry.RegisterAPI(authz.API{Method: http.MethodGet, Path: "/api/orders/:id", Permission: "order:read"}); err == nil {
		t.Fatal("route metadata was not registered")
	}
}

func TestRouterRollsBackMetadataWhenGinRegistrationFails(t *testing.T) {
	ginframework.SetMode(ginframework.TestMode)
	registry := routerTestRegistry(t)
	engine := ginframework.New()
	engine.GET("/api/orders/:id", func(ctx *ginframework.Context) { ctx.Status(http.StatusOK) })
	router, err := NewRouter(engine.Group("/api"), registry, func(string) ginframework.HandlerFunc {
		return func(ctx *ginframework.Context) { ctx.Next() }
	})
	if err != nil {
		t.Fatal(err)
	}
	err = router.GET("/orders/:id", "order:read", func(ctx *ginframework.Context) { ctx.Status(http.StatusNoContent) })
	if !errors.Is(err, sdkerr.ErrInvalidArgument) {
		t.Fatalf("registration err=%v", err)
	}
	if metadata := registry.Metadata(); len(metadata.APIs) != 0 {
		t.Fatalf("metadata was not rolled back: %#v", metadata.APIs)
	}

	response := httptest.NewRecorder()
	engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/orders/o1", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("existing route status=%d", response.Code)
	}
}

func TestRouterRejectsInvalidPermissionMiddlewareWithoutMetadata(t *testing.T) {
	ginframework.SetMode(ginframework.TestMode)
	registry := routerTestRegistry(t)
	engine := ginframework.New()
	router, err := NewRouter(engine.Group("/api"), registry, func(string) ginframework.HandlerFunc { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := router.GET("/orders", "order:read", func(ctx *ginframework.Context) {}); !errors.Is(err, sdkerr.ErrInvalidConfiguration) {
		t.Fatalf("nil middleware err=%v", err)
	}
	if metadata := registry.Metadata(); len(metadata.APIs) != 0 {
		t.Fatalf("unexpected metadata: %#v", metadata.APIs)
	}

	panicking, err := NewRouter(engine.Group("/panic"), registry, func(string) ginframework.HandlerFunc {
		panic("middleware construction failed")
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := panicking.GET("/orders", "order:read", func(ctx *ginframework.Context) {}); !errors.Is(err, sdkerr.ErrInvalidArgument) {
		t.Fatalf("panicking middleware err=%v", err)
	}
	if metadata := registry.Metadata(); len(metadata.APIs) != 0 {
		t.Fatalf("panic left metadata: %#v", metadata.APIs)
	}
}

func routerTestRegistry(t *testing.T) *authz.Registry {
	t.Helper()
	registry := authz.NewRegistry()
	if err := registry.RegisterCapability(authz.Capability{Code: "orders", Name: "Orders"}); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterPermission(authz.Permission{Code: "order:read", Name: "Read", Capability: "orders"}); err != nil {
		t.Fatal(err)
	}
	return registry
}
