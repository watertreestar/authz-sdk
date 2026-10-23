package resource

import (
	"errors"
	"net/url"
	"strings"
)

// Resource is a strongly typed authorization target.
type Resource struct {
	Scheme     string
	TenantID   string
	AppID      string
	Kind       string
	Namespace  string
	Name       string
	ID         string
	Attributes map[string]any
}

// Selector describes a structured subset of resources.
type Selector struct {
	Kind       string
	Namespace  string
	Attributes map[string]any
}

func (r Resource) Validate() error {
	if strings.TrimSpace(r.Kind) == "" {
		return errors.New("resource kind is required")
	}
	if strings.TrimSpace(r.ID) == "" {
		return errors.New("resource id is required")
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
