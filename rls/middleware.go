package rls

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// DefaultTenantHeader is the default HTTP header inspected by RequireTenantMiddleware.
const DefaultTenantHeader = "X-Tenant-ID"

// TenantExtractor pulls a raw tenant identifier from an incoming request.
// Use this to read verified JWT claims populated by upstream auth middleware.
type TenantExtractor func(r *http.Request) (string, error)

// ErrorHandler renders a rejection response when tenant validation fails.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)

// MiddlewareOption configures RequireTenantMiddleware.
type MiddlewareOption func(*middlewareConfig)

type middlewareConfig struct {
	headerName   string
	extractor    TenantExtractor
	errorHandler ErrorHandler
}

// WithHeaderName overrides the header read by the default header extractor.
func WithHeaderName(name string) MiddlewareOption {
	return func(cfg *middlewareConfig) {
		if strings.TrimSpace(name) != "" {
			cfg.headerName = name
		}
	}
}

// WithExtractor replaces the default header extractor with a custom claim reader.
func WithExtractor(fn TenantExtractor) MiddlewareOption {
	return func(cfg *middlewareConfig) {
		if fn != nil {
			cfg.extractor = fn
		}
	}
}

// WithErrorHandler overrides the default JSON error response writer.
func WithErrorHandler(fn ErrorHandler) MiddlewareOption {
	return func(cfg *middlewareConfig) {
		if fn != nil {
			cfg.errorHandler = fn
		}
	}
}

// RequireTenantMiddleware rejects requests with missing or malformed tenant IDs
// before handlers touch the database. Missing tenant IDs return 401; malformed,
// duplicate, or nil UUID values return 400 without echoing attacker input.
func RequireTenantMiddleware(opts ...MiddlewareOption) func(http.Handler) http.Handler {
	cfg := middlewareConfig{
		headerName:   DefaultTenantHeader,
		errorHandler: defaultMiddlewareError,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.extractor == nil {
		headerName := cfg.headerName
		cfg.extractor = func(r *http.Request) (string, error) {
			values := r.Header.Values(headerName)
			if len(values) == 0 {
				return "", ErrMissingTenant
			}
			if len(values) > 1 {
				return "", ErrInvalidTenant
			}
			return values[0], nil
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := cfg.extractor(r)
			if err != nil {
				cfg.errorHandler(w, r, err)
				return
			}
			canonical, err := ValidateTenantID(raw)
			if err != nil {
				cfg.errorHandler(w, r, err)
				return
			}
			ctx, err := ContextWithTenant(r.Context(), canonical)
			if err != nil {
				cfg.errorHandler(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func defaultMiddlewareError(w http.ResponseWriter, _ *http.Request, err error) {
	status := http.StatusBadRequest
	code := "invalid_tenant_id"
	if errors.Is(err, ErrMissingTenant) {
		status = http.StatusUnauthorized
		code = "tenant_required"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
