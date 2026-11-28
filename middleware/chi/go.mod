module github.com/watertreestar/authz-sdk/middleware/chi

go 1.26.0

require (
	github.com/go-chi/chi/v5 v5.3.2
	github.com/watertreestar/authz-sdk v0.0.0
)

require (
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)

replace github.com/watertreestar/authz-sdk => ../..
