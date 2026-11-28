module github.com/watertreestar/authz-sdk/authz/ladon

go 1.26.0

require (
	github.com/ory/ladon v1.3.0
	github.com/pkg/errors v0.8.0
	github.com/watertreestar/authz-sdk v0.0.0
)

require (
	github.com/dlclark/regexp2 v1.2.0 // indirect
	github.com/hashicorp/golang-lru v0.5.0 // indirect
	github.com/ory/pagination v0.0.1 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)

replace github.com/watertreestar/authz-sdk => ../..
