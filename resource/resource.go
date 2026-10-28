package resource

import (
	"net/url"
	"strings"

	"authz-sdk/sdkerr"
)

// Resource is a strongly typed authorization target.
type Resource struct {
	Scheme     string
	TenantID   string
	AppID      string
	Kind       string
	Namespace  string
	ProjectID  string
	Name       string
	ID         string
	Attributes map[string]any
}

// Selector describes a structured subset of resources.
type Selector struct {
	// Kind, Namespace and Attributes are retained for source compatibility and
	// are folded into their structured counterparts by Normalize.
	Kind       string
	Namespace  string
	Attributes map[string]any
	TenantIDs  []string
	AppIDs     []string
	Kinds      []string
	Namespaces []string
	ProjectIDs []string
	IDs        []string
	Predicates []Predicate
}

func (r Resource) Validate() error {
	if strings.TrimSpace(r.Kind) == "" {
		return sdkerr.ErrInvalidArgument
	}
	if strings.TrimSpace(r.ID) == "" {
		return sdkerr.ErrInvalidArgument
	}
	return nil
}

// URI serializes the resource without relying on ambiguous string splitting.
func (r Resource) URI() string {
	scheme := strings.TrimSpace(r.Scheme)
	if scheme == "" {
		scheme = "resource"
	}
	segments := []string{r.AppID, r.Kind}
	if r.Namespace != "" {
		segments = append(segments, r.Namespace)
	}
	if r.Name != "" {
		segments = append(segments, r.Name)
	}
	segments = append(segments, r.ID)
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return scheme + "://" + url.PathEscape(r.TenantID) + "/" + strings.Join(segments, "/")
}
