package httpauth

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

const defaultCSRFFormBodyLimit int64 = 64 * 1024

// HeaderCSRFTokenExtractor reads a single non-empty token from an HTTP header.
type HeaderCSRFTokenExtractor struct{ HeaderName string }

func (e HeaderCSRFTokenExtractor) ExtractCSRFToken(request *http.Request) (string, error) {
	name := strings.TrimSpace(e.HeaderName)
	if name == "" {
		name = "X-CSRF-Token"
	}
	token, present, err := headerCSRFToken(request, name)
	if err != nil || !present {
		return "", ErrCSRFRejected
	}
	return token, nil
}

// FormCSRFTokenExtractor reads a token from an application/x-www-form-urlencoded
// body. The body is restored so the next handler can read it. Multipart forms
// are deliberately not parsed because they may spill files to disk.
type FormCSRFTokenExtractor struct {
	FieldName    string
	MaxBodyBytes int64
}

func (e FormCSRFTokenExtractor) ExtractCSRFToken(request *http.Request) (string, error) {
	token, present, err := formCSRFToken(request, e.FieldName, e.MaxBodyBytes)
	if err != nil || !present {
		return "", ErrCSRFRejected
	}
	return token, nil
}

// HeaderOrFormCSRFTokenExtractor accepts exactly one token source. Supplying
// both a header and a form field is rejected to avoid ambiguous parsing.
type HeaderOrFormCSRFTokenExtractor struct {
	HeaderName   string
	FieldName    string
	MaxBodyBytes int64
}

func (e HeaderOrFormCSRFTokenExtractor) ExtractCSRFToken(request *http.Request) (string, error) {
	headerName := strings.TrimSpace(e.HeaderName)
	if headerName == "" {
		headerName = "X-CSRF-Token"
	}
	header, headerPresent, err := headerCSRFToken(request, headerName)
	if err != nil {
		return "", ErrCSRFRejected
	}
	form, formPresent, err := formCSRFToken(request, e.FieldName, e.MaxBodyBytes)
	if err != nil || headerPresent == formPresent {
		return "", ErrCSRFRejected
	}
	if headerPresent {
		return header, nil
	}
	return form, nil
}

func headerCSRFToken(request *http.Request, name string) (string, bool, error) {
	values := request.Header.Values(name)
	if len(values) == 0 {
		return "", false, nil
	}
	if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return "", true, ErrCSRFRejected
	}
	return strings.TrimSpace(values[0]), true, nil
}

func formCSRFToken(request *http.Request, fieldName string, maxBodyBytes int64) (string, bool, error) {
	fieldName = strings.TrimSpace(fieldName)
	if fieldName == "" {
		fieldName = "_csrf"
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return "", false, nil
	}
	if request.Body == nil {
		return "", false, ErrCSRFRejected
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultCSRFFormBodyLimit
	}
	if request.ContentLength > maxBodyBytes {
		return "", false, ErrCSRFRejected
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, maxBodyBytes+1))
	if err != nil {
		return "", false, ErrCSRFRejected
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	if int64(len(body)) > maxBodyBytes {
		return "", false, ErrCSRFRejected
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return "", false, ErrCSRFRejected
	}
	tokens, present := values[fieldName]
	if !present {
		return "", false, nil
	}
	if len(tokens) != 1 || strings.TrimSpace(tokens[0]) == "" {
		return "", true, ErrCSRFRejected
	}
	return strings.TrimSpace(tokens[0]), true, nil
}
