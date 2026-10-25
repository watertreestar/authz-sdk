package httpauth

import (
	"net/http"

	"authz-sdk/sdkerr"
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
	switch sdkerr.ClassOf(err) {
	case sdkerr.ClassInvalidArgument:
		status = http.StatusBadRequest
	case sdkerr.ClassUnauthenticated:
		status = http.StatusUnauthorized
	case sdkerr.ClassPermissionDenied:
		status = http.StatusForbidden
	case sdkerr.ClassNotFound:
		status = http.StatusNotFound
	case sdkerr.ClassConflict:
		status = http.StatusConflict
	case sdkerr.ClassFailedPrecondition:
		status = http.StatusPreconditionFailed
	case sdkerr.ClassUnavailable:
		status = http.StatusServiceUnavailable
	}
	return ErrorResponse{Code: sdkerr.CodeOf(err), Status: status, Message: err.Error()}
}
