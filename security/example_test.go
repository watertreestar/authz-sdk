package security_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/security"
)

// A system with only public content needs no authentication providers.
func ExampleNew_publicPage() {
	access, err := security.New(security.Config{})
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	routes, err := httpauth.Bind(mux, access)
	if err != nil {
		panic(err)
	}
	err = routes.GET("/embed/help", security.Public(), func(w http.ResponseWriter, r *http.Request) {
		_, authenticated := httpauth.SecurityContextFromContext(r.Context())
		fmt.Fprintf(w, "public help; authenticated=%v", authenticated)
	})
	if err != nil {
		panic(err)
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/embed/help", nil))
	fmt.Println(response.Code, response.Body.String())
	// Output: 200 public help; authenticated=false
}
