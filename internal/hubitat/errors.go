package hubitat

import (
	"errors"
	"fmt"
)

// Sentinel errors used by the runner to classify failures.
var (
	ErrAuth        = errors.New("hubitat: authentication failed")
	ErrUnsupported = errors.New("hubitat: endpoint unsupported")
)

// errRedirectPolicy marks redirects refused by the client's redirect policy,
// so a refusal can be distinguished from a genuine transport error.
var errRedirectPolicy = errors.New("hubitat: redirect refused")

// SaveError describes a non-2xx certificate save, toggle, or reboot response.
// The snippet is capped and redacted before it reaches this type.
type SaveError struct {
	Operation  string
	StatusCode int
	Snippet    string
}

func (e *SaveError) Error() string {
	if e.Snippet == "" {
		return fmt.Sprintf("%s: hub returned status %d", e.Operation, e.StatusCode)
	}
	return fmt.Sprintf("%s: hub returned status %d: %s", e.Operation, e.StatusCode, e.Snippet)
}

// RebootError describes a reboot request rejected with a non-2xx status.
type RebootError struct {
	StatusCode int
	Snippet    string
}

func (e *RebootError) Error() string {
	if e.Snippet == "" {
		return fmt.Sprintf("reboot: hub returned status %d", e.StatusCode)
	}
	return fmt.Sprintf("reboot: hub returned status %d: %s", e.StatusCode, e.Snippet)
}
