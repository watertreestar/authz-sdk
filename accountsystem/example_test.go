package accountsystem_test

import (
	"fmt"

	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
)

func ExampleRegistry() {
	// Supply real credential verifiers in an application. This example only
	// demonstrates registration and identity construction; nobody is logged in.
	absent := authenticator{method: authn.MethodBearer, result: authn.NotApplicable()}
	users, err := accountsystem.New(accountsystem.Config{
		Name: "user", Authenticators: []authn.Authenticator{absent},
	})
	if err != nil {
		panic(err)
	}
	admins, err := accountsystem.New(accountsystem.Config{
		Name: "admin", Authenticators: []authn.Authenticator{absent},
	})
	if err != nil {
		panic(err)
	}
	registry, err := accountsystem.NewRegistry(users, admins)
	if err != nil {
		panic(err)
	}
	user, err := users.Principal("acme", "1001")
	if err != nil {
		panic(err)
	}
	admin, err := admins.Principal("acme", "1001")
	if err != nil {
		panic(err)
	}
	fmt.Println(registry.Names())
	fmt.Println(user.SameIdentity(admin))
	_, err = users.LocalID(admin)
	fmt.Println(err == accountsystem.ErrMismatch)
	// Output:
	// [admin user]
	// false
	// true
}
