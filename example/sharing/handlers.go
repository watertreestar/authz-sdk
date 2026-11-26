// Package sharingexample demonstrates host-owned HTTP endpoints without an
// external application's backend. It starts no server and includes no storage.
package sharingexample

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/security"
	"github.com/watertreestar/authz-sdk/sharing"
)

type Config struct {
	Service *sharing.Service
	// Bootstrap serves only a public UI shell, never private data.
	Bootstrap http.Handler
	// Resolve uses the actual published-view record, including fixed tenant and
	// query/field boundaries. It must not trust tenant/filter values from headers.
	Resolve func(*http.Request) (resource.Resource, error)
	Read    func(context.Context, resource.Resource) (any, error)
}

func NewHandler(c Config) (http.Handler, error) {
	if c.Service == nil || c.Bootstrap == nil || c.Resolve == nil || c.Read == nil {
		return nil, sharing.ErrInvalid
	}
	respond := func(w http.ResponseWriter, _ *http.Request, status int, err error) {
		writeJSON(w, status, httpauth.MapError(err))
	}
	runtime, err := security.New(security.Config{Shares: map[string]*sharing.Service{"views": c.Service}, ErrorResponder: respond})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	routes, err := httpauth.Bind(mux, runtime)
	if err != nil {
		return nil, err
	}
	frame := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		csp, err := c.Service.FramePolicy(r.Context(), r.PathValue("publication"))
		if err != nil {
			respond(w, r, httpauth.MapError(err).Status, err)
			return
		}
		w.Header().Set("Content-Security-Policy", csp)
		c.Bootstrap.ServeHTTP(w, r)
	}
	read := func(w http.ResponseWriter, r *http.Request) {
		target, ok := httpauth.AuthorizedResourceFromContext(r.Context())
		if !ok {
			respond(w, r, 403, sharing.ErrDenied)
			return
		}
		value, err := c.Read(r.Context(), target)
		if err != nil {
			respond(w, r, httpauth.MapError(err).Status, err)
			return
		}
		writeJSON(w, 200, value)
	}
	for _, path := range []string{"/public/{publication}", "/share/{publication}"} {
		if err = routes.GET(path, security.Public(), frame); err != nil {
			return nil, err
		}
	}
	anonymous := security.Anonymous("views", "view.read").Publication(func(r *http.Request) (string, error) { return r.PathValue("publication"), nil }).Resource(c.Resolve)
	if err = routes.GET("/api/public/{publication}/views/{id}", anonymous, read); err != nil {
		return nil, err
	}
	if err = routes.GET("/api/shared/views/{id}", security.Shared("views", "view.read").Resource(c.Resolve), read); err != nil {
		return nil, err
	}
	if err = routes.POST("/sharing/v1/exchanges", security.Public(), func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		origins := r.Header.Values("Origin")
		if len(origins) != 1 {
			respond(w, r, 403, sharing.ErrDenied)
			return
		}
		var input struct {
			ShareKey     string               `json:"share_key"`
			Capabilities []sharing.Capability `json:"capabilities"`
			TTLSeconds   int64                `json:"ttl_seconds"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			respond(w, r, 400, sharing.ErrInvalid)
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF || input.TTLSeconds < 0 || input.TTLSeconds > 3600 {
			respond(w, r, 400, sharing.ErrInvalid)
			return
		}
		issued, err := c.Service.Exchange(r.Context(), input.ShareKey, sharing.ExchangeRequest{Origin: origins[0], Capabilities: input.Capabilities, TTL: time.Duration(input.TTLSeconds) * time.Second})
		if err != nil {
			respond(w, r, httpauth.MapError(err).Status, err)
			return
		}
		writeJSON(w, 200, struct {
			Type       string    `json:"credential_type"`
			Credential string    `json:"credential"`
			ExpiresAt  time.Time `json:"expires_at"`
		}{"Share", issued.Value, issued.ExpiresAt})
	}); err != nil {
		return nil, err
	}
	return mux, nil
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
