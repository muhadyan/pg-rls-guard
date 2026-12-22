package rls_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/muhadyan/pg-rls-guard/rls"
)

const (
	tenantA = "11111111-1111-4111-8111-111111111111"
	tenantB = "22222222-2222-4222-8222-222222222222"
)

type recordedCall struct {
	query string
	args  []any
}

type fakeTx struct {
	calls       []recordedCall
	execErr     error
	commitErr   error
	rollbackErr error
	committed   bool
	rolledBack  bool
}

func (f *fakeTx) ExecContext(_ context.Context, query string, args ...any) (sql.Result, error) {
	copied := make([]any, len(args))
	copy(copied, args)
	f.calls = append(f.calls, recordedCall{query: query, args: copied})
	if f.execErr != nil {
		return nil, f.execErr
	}
	return fakeResult{}, nil
}

func (f *fakeTx) QueryContext(_ context.Context, query string, args ...any) (*sql.Rows, error) {
	copied := make([]any, len(args))
	copy(copied, args)
	f.calls = append(f.calls, recordedCall{query: query, args: copied})
	return nil, nil
}

func (f *fakeTx) QueryRowContext(_ context.Context, query string, args ...any) *sql.Row {
	copied := make([]any, len(args))
	copy(copied, args)
	f.calls = append(f.calls, recordedCall{query: query, args: copied})
	return nil
}

func (f *fakeTx) Commit() error {
	f.committed = true
	return f.commitErr
}

func (f *fakeTx) Rollback() error {
	f.rolledBack = true
	return f.rollbackErr
}

type fakeResult struct{}

func (fakeResult) LastInsertId() (int64, error) { return 0, nil }
func (fakeResult) RowsAffected() (int64, error) { return 1, nil }

type fakeStarter struct {
	tx         *fakeTx
	beginErr   error
	beginCalls int
	lastOpts   *sql.TxOptions
}

func (s *fakeStarter) BeginTx(_ context.Context, opts *sql.TxOptions) (rls.Tx, error) {
	s.beginCalls++
	if opts != nil {
		copied := *opts
		s.lastOpts = &copied
	}
	if s.beginErr != nil {
		return nil, s.beginErr
	}
	return s.tx, nil
}

func TestValidateTenantID(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{name: "canonical lowercase uuid", input: tenantA, want: tenantA},
		{name: "uppercase normalized to lowercase", input: strings.ToUpper(tenantA), want: tenantA},
		{name: "empty rejected", input: "", wantErr: rls.ErrMissingTenant},
		{name: "whitespace rejected", input: "   ", wantErr: rls.ErrMissingTenant},
		{name: "nil uuid rejected", input: "00000000-0000-0000-0000-000000000000", wantErr: rls.ErrInvalidTenant},
		{name: "sql injection rejected", input: tenantA + "'; DROP TABLE projects;--", wantErr: rls.ErrInvalidTenant},
		{name: "surrounding spaces rejected", input: " " + tenantA + " ", wantErr: rls.ErrInvalidTenant},
		{name: "wrong hyphen positions rejected", input: "111111111111-4111-8111-111111111111", wantErr: rls.ErrInvalidTenant},
		{name: "non hex char rejected", input: "11111111-1111-4111-8111-11111111111g", wantErr: rls.ErrInvalidTenant},
		{name: "too short rejected", input: "1234", wantErr: rls.ErrInvalidTenant},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rls.ValidateTenantID(tc.input)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error %v, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestContextTenantHelpers(t *testing.T) {
	ctx := context.Background()
	if _, err := rls.TenantFromContext(ctx); !errors.Is(err, rls.ErrMissingTenant) {
		t.Fatalf("expected ErrMissingTenant, got %v", err)
	}
	if _, err := rls.TenantFromContext(nil); !errors.Is(err, rls.ErrMissingTenant) {
		t.Fatalf("expected ErrMissingTenant for nil ctx, got %v", err)
	}
	if _, err := rls.ContextWithTenant(ctx, "not-a-uuid"); !errors.Is(err, rls.ErrInvalidTenant) {
		t.Fatalf("expected ErrInvalidTenant, got %v", err)
	}
	if _, err := rls.ContextWithTenant(nil, tenantA); err == nil {
		t.Fatal("expected error for nil context")
	}

	next, err := rls.ContextWithTenant(ctx, strings.ToUpper(tenantB))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, err := rls.TenantFromContext(next)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != tenantB {
		t.Fatalf("got %q, want %q", got, tenantB)
	}
	// Original context remains immutable.
	if _, err := rls.TenantFromContext(ctx); !errors.Is(err, rls.ErrMissingTenant) {
		t.Fatalf("base context should remain empty, got %v", err)
	}
}

func TestNewGuardValidation(t *testing.T) {
	if _, err := rls.NewGuard(nil); err == nil {
		t.Fatal("expected error for nil *sql.DB")
	}
	if _, err := rls.NewGuardWithStarter(nil); err == nil {
		t.Fatal("expected error for nil starter")
	}
	starter := &fakeStarter{tx: &fakeTx{}}
	if _, err := rls.NewGuardWithStarter(starter, rls.WithSettingKey("bad; DROP TABLE x;")); err == nil {
		t.Fatal("expected error for unsafe setting key")
	}
	if _, err := rls.NewGuardWithStarter(starter, rls.WithSettingKey("singlepart")); err == nil {
		t.Fatal("expected error for non-namespaced setting key")
	}
}

func TestWithTenantTxUsesParameterizedSetConfigAndCommits(t *testing.T) {
	tx := &fakeTx{}
	starter := &fakeStarter{tx: tx}
	opts := sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	guard, err := rls.NewGuardWithStarter(
		starter,
		rls.WithSettingKey("app.current_tenant_id"),
		rls.WithTxOptions(opts),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Mutating caller's opts after construction must not affect Guard.
	opts.ReadOnly = false

	called := false
	err = guard.WithTenantTx(context.Background(), strings.ToUpper(tenantA), func(ctx context.Context, gotTx rls.Tx) error {
		called = true
		id, ctxErr := rls.TenantFromContext(ctx)
		if ctxErr != nil || id != tenantA {
			t.Fatalf("expected tenant %q in callback ctx, got %q err=%v", tenantA, id, ctxErr)
		}
		_, execErr := gotTx.ExecContext(ctx, "SELECT 1")
		return execErr
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("callback was not invoked")
	}
	if !tx.committed || tx.rolledBack {
		t.Fatalf("expected commit=true rollback=false, got commit=%v rollback=%v", tx.committed, tx.rolledBack)
	}
	if starter.lastOpts == nil || !starter.lastOpts.ReadOnly {
		t.Fatalf("expected immutable ReadOnly=true tx option, got %+v", starter.lastOpts)
	}
	if len(tx.calls) != 2 {
		t.Fatalf("expected 2 calls, got %d", len(tx.calls))
	}
	first := tx.calls[0]
	if first.query != "SELECT set_config($1, $2, true)" {
		t.Fatalf("unexpected set_config query: %q", first.query)
	}
	if len(first.args) != 2 || first.args[0] != "app.current_tenant_id" || first.args[1] != tenantA {
		t.Fatalf("unexpected set_config args: %#v", first.args)
	}
}

func TestWithTenantTxFailsClosedBeforeBegin(t *testing.T) {
	starter := &fakeStarter{tx: &fakeTx{}}
	guard, err := rls.NewGuardWithStarter(starter)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if err := guard.WithTenantTx(context.Background(), "", func(context.Context, rls.Tx) error { return nil }); !errors.Is(err, rls.ErrMissingTenant) {
		t.Fatalf("expected ErrMissingTenant, got %v", err)
	}
	if err := guard.WithTenantTx(context.Background(), "bad-id", func(context.Context, rls.Tx) error { return nil }); !errors.Is(err, rls.ErrInvalidTenant) {
		t.Fatalf("expected ErrInvalidTenant, got %v", err)
	}
	if err := guard.WithTenantTx(context.Background(), tenantA, nil); err == nil {
		t.Fatal("expected error for nil callback")
	}
	if err := guard.WithTenantTx(nil, tenantA, func(context.Context, rls.Tx) error { return nil }); err == nil {
		t.Fatal("expected error for nil context")
	}
	if starter.beginCalls != 0 {
		t.Fatalf("expected 0 BeginTx calls when validation fails, got %d", starter.beginCalls)
	}
}

func TestWithTenantTxRollbackPaths(t *testing.T) {
	t.Run("begin error", func(t *testing.T) {
		want := errors.New("db down")
		starter := &fakeStarter{beginErr: want}
		guard, _ := rls.NewGuardWithStarter(starter)
		err := guard.WithTenantTx(context.Background(), tenantA, func(context.Context, rls.Tx) error { return nil })
		if !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
	})

	t.Run("set_config error rolls back", func(t *testing.T) {
		want := errors.New("set_config failed")
		tx := &fakeTx{execErr: want}
		guard, _ := rls.NewGuardWithStarter(&fakeStarter{tx: tx})
		err := guard.WithTenantTx(context.Background(), tenantA, func(context.Context, rls.Tx) error { return nil })
		if !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
		if !tx.rolledBack || tx.committed {
			t.Fatalf("expected rollback only, got commit=%v rollback=%v", tx.committed, tx.rolledBack)
		}
	})

	t.Run("callback error rolls back and joins rollback error", func(t *testing.T) {
		cbErr := errors.New("insert failed")
		rbErr := errors.New("rollback failed")
		tx := &fakeTx{rollbackErr: rbErr}
		guard, _ := rls.NewGuardWithStarter(&fakeStarter{tx: tx})
		err := guard.WithTenantTx(context.Background(), tenantA, func(context.Context, rls.Tx) error { return cbErr })
		if !errors.Is(err, cbErr) || !errors.Is(err, rbErr) {
			t.Fatalf("expected joined errors, got %v", err)
		}
		if !tx.rolledBack || tx.committed {
			t.Fatalf("expected rollback only, got commit=%v rollback=%v", tx.committed, tx.rolledBack)
		}
	})

	t.Run("commit error returned", func(t *testing.T) {
		want := errors.New("commit failed")
		tx := &fakeTx{commitErr: want}
		guard, _ := rls.NewGuardWithStarter(&fakeStarter{tx: tx})
		err := guard.WithTenantTx(context.Background(), tenantA, func(context.Context, rls.Tx) error { return nil })
		if !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
	})

	t.Run("panic rolls back and re-panics", func(t *testing.T) {
		tx := &fakeTx{}
		guard, _ := rls.NewGuardWithStarter(&fakeStarter{tx: tx})
		defer func() {
			r := recover()
			if r != "boom" {
				t.Fatalf("expected panic 'boom', got %v", r)
			}
			if !tx.rolledBack || tx.committed {
				t.Fatalf("expected rollback on panic, got commit=%v rollback=%v", tx.committed, tx.rolledBack)
			}
		}()
		_ = guard.WithTenantTx(context.Background(), tenantA, func(context.Context, rls.Tx) error {
			panic("boom")
		})
	})
}

func TestWithTenantTxFromContext(t *testing.T) {
	tx := &fakeTx{}
	guard, _ := rls.NewGuardWithStarter(&fakeStarter{tx: tx})
	if err := guard.WithTenantTxFromContext(context.Background(), func(context.Context, rls.Tx) error { return nil }); !errors.Is(err, rls.ErrMissingTenant) {
		t.Fatalf("expected ErrMissingTenant, got %v", err)
	}
	ctx, _ := rls.ContextWithTenant(context.Background(), tenantB)
	if err := guard.WithTenantTxFromContext(ctx, func(context.Context, rls.Tx) error { return nil }); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !tx.committed {
		t.Fatal("expected commit")
	}
}

func TestRequireTenantMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := rls.TenantFromContext(r.Context())
		if err != nil {
			t.Fatalf("missing tenant in handler: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(id))
	})

	mw := rls.RequireTenantMiddleware()(okHandler)

	t.Run("missing header returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/projects", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid json response: %v", err)
		}
		if body["error"] != "tenant_required" {
			t.Fatalf("unexpected body: %v", body)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("missing nosniff header")
		}
	})

	t.Run("malformed header returns 400 without echoing input", func(t *testing.T) {
		bad := "<script>alert(1)</script>"
		req := httptest.NewRequest(http.MethodGet, "/projects", nil)
		req.Header.Set("X-Tenant-ID", bad)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", rec.Code)
		}
		if strings.Contains(rec.Body.String(), bad) {
			t.Fatal("response reflected attacker input")
		}
	})

	t.Run("duplicate headers return 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/projects", nil)
		req.Header.Add("X-Tenant-ID", tenantA)
		req.Header.Add("X-Tenant-ID", tenantB)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", rec.Code)
		}
	})

	t.Run("valid uppercase header normalized and injected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/projects", nil)
		req.Header.Set("X-Tenant-ID", strings.ToUpper(tenantA))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("got %d, want 200", rec.Code)
		}
		if rec.Body.String() != tenantA {
			t.Fatalf("got %q, want %q", rec.Body.String(), tenantA)
		}
	})

	t.Run("custom header name and extractor", func(t *testing.T) {
		customMW := rls.RequireTenantMiddleware(
			rls.WithHeaderName("X-Org-ID"),
			rls.WithExtractor(func(r *http.Request) (string, error) {
				if v := r.Header.Get("X-Claim-Tenant"); v != "" {
					return v, nil
				}
				return "", rls.ErrMissingTenant
			}),
		)(okHandler)

		req := httptest.NewRequest(http.MethodGet, "/projects", nil)
		req.Header.Set("X-Claim-Tenant", tenantB)
		rec := httptest.NewRecorder()
		customMW.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != tenantB {
			t.Fatalf("got %d %q", rec.Code, rec.Body.String())
		}
	})

	t.Run("custom error handler invoked", func(t *testing.T) {
		hit := false
		customMW := rls.RequireTenantMiddleware(
			rls.WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, _ error) {
				hit = true
				w.WriteHeader(http.StatusForbidden)
			}),
		)(okHandler)
		req := httptest.NewRequest(http.MethodGet, "/projects", nil)
		rec := httptest.NewRecorder()
		customMW.ServeHTTP(rec, req)
		if !hit || rec.Code != http.StatusForbidden {
			t.Fatalf("expected custom 403, hit=%v code=%d", hit, rec.Code)
		}
	})
}
