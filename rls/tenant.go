// Package rls provides fail-closed tenant validation, transaction-scoped
// PostgreSQL Row-Level Security helpers, and net/http middleware.
package rls

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const nilUUID = "00000000-0000-0000-0000-000000000000"

var (
	// ErrMissingTenant indicates that no tenant identifier was supplied.
	ErrMissingTenant = errors.New("rls: missing tenant id")
	// ErrInvalidTenant indicates that a tenant identifier failed strict UUID validation.
	ErrInvalidTenant = errors.New("rls: invalid tenant id")
	// ErrNilContext indicates a nil context was passed to a helper requiring one.
	ErrNilContext = errors.New("rls: nil context")
)

type tenantContextKey struct{}

// ValidateTenantID validates that raw is a canonical 36-character UUID string
// and rejects empty strings, surrounding whitespace, non-hex characters, and
// the all-zero nil UUID. It returns the normalized lowercase UUID without
// mutating the caller input.
func ValidateTenantID(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", ErrMissingTenant
	}
	if len(raw) != 36 {
		return "", fmt.Errorf("%w: expected 36-character uuid", ErrInvalidTenant)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return "", fmt.Errorf("%w: bad hyphen position", ErrInvalidTenant)
			}
			continue
		}
		if !isHexChar(c) {
			return "", fmt.Errorf("%w: non-hex character", ErrInvalidTenant)
		}
	}
	canonical := strings.ToLower(raw)
	if canonical == nilUUID {
		return "", fmt.Errorf("%w: nil uuid is not allowed", ErrInvalidTenant)
	}
	return canonical, nil
}

func isHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// ContextWithTenant returns a derived context carrying the validated lowercase
// tenant UUID. The parent context is never modified.
func ContextWithTenant(ctx context.Context, tenantID string) (context.Context, error) {
	if ctx == nil {
		return nil, ErrNilContext
	}
	canonical, err := ValidateTenantID(tenantID)
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, tenantContextKey{}, canonical), nil
}

// TenantFromContext retrieves and re-validates the tenant UUID stored in ctx.
func TenantFromContext(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", ErrMissingTenant
	}
	val, ok := ctx.Value(tenantContextKey{}).(string)
	if !ok {
		return "", ErrMissingTenant
	}
	return ValidateTenantID(val)
}
