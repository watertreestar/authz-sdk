package httpauth

import (
	"net/http"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

// ErrorResponse is the stable HTTP-boundary projection of an SDK error.
type ErrorResponse struct {
	Code    sdkerr.Code `json:"code"`
	Status  int         `json:"status"`
	Message string      `json:"message"`
}

func MapError(err error) ErrorResponse {
	if err == nil {
		return ErrorResponse{Code: sdkerr.CodeUnknown, Status: http.StatusInternalServerError, Message: "internal error"}
	}
	status := http.StatusInternalServerError
	message := "internal error"
	switch sdkerr.ClassOf(err) {
	case sdkerr.ClassInvalidArgument:
		status = http.StatusBadRequest
		message = "invalid request"
	case sdkerr.ClassUnauthenticated:
		status = http.StatusUnauthorized
		message = "authentication failed"
	case sdkerr.ClassPermissionDenied:
		status = http.StatusForbidden
		message = "permission denied"
	case sdkerr.ClassNotFound:
		status = http.StatusNotFound
		message = "not found"
	case sdkerr.ClassConflict:
		status = http.StatusConflict
		message = "conflict"
	case sdkerr.ClassFailedPrecondition:
		status = http.StatusPreconditionFailed
		message = "precondition failed"
	case sdkerr.ClassUnavailable:
		status = http.StatusServiceUnavailable
		message = "service unavailable"
	}
	return ErrorResponse{Code: sdkerr.CodeOf(err), Status: status, Message: message}
}
