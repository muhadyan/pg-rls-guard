package rls

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
)

const (
	// DefaultSettingKey is the default PostgreSQL custom GUC used by RLS policies.
	DefaultSettingKey = "app.current_tenant_id"

	setConfigQuery = "SELECT set_config($1, $2, true)"
)

var (
	// ErrNilCallback indicates a nil transaction callback was passed.
	ErrNilCallback = errors.New("rls: nil transaction callback")
	// ErrNilDB indicates a nil *sql.DB or TxStarter was supplied.
	ErrNilDB = errors.New("rls: nil database handle")
	// ErrInvalidSettingKey indicates an unsafe PostgreSQL setting key.
	ErrInvalidSettingKey = errors.New("rls: invalid setting key")

	settingKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`)
)

// Tx represents the minimal transaction contract needed for tenant-scoped execution.
// *sql.Tx satisfies this interface directly.
type Tx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	Commit() error
	Rollback() error
}

// TxStarter abstracts transaction creation so Guard stays driver-agnostic and
// easy to unit test with pgx/v5/stdlib, lib/pq, or fakes.
type TxStarter interface {
	BeginTx(ctx context.Context, opts *sql.TxOptions) (Tx, error)
}

type sqlDBAdapter struct {
	db *sql.DB
}

func (a sqlDBAdapter) BeginTx(ctx context.Context, opts *sql.TxOptions) (Tx, error) {
	return a.db.BeginTx(ctx, opts)
}

// NewSQLDBAdapter wraps a standard *sql.DB as a TxStarter.
func NewSQLDBAdapter(db *sql.DB) (TxStarter, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return sqlDBAdapter{db: db}, nil
}

// Option configures a Guard during construction without mutating shared state.
type Option func(*guardConfig)

type guardConfig struct {
	settingKey string
	hasTxOpts  bool
	txOpts     sql.TxOptions
}

// WithSettingKey sets a custom namespaced PostgreSQL GUC key (for example "app.tenant_id").
func WithSettingKey(key string) Option {
	return func(cfg *guardConfig) {
		cfg.settingKey = key
	}
}

// WithTxOptions copies opts so callers cannot mutate Guard behavior after construction.
func WithTxOptions(opts sql.TxOptions) Option {
	copied := opts
	return func(cfg *guardConfig) {
		cfg.hasTxOpts = true
		cfg.txOpts = copied
	}
}

// Guard executes callbacks inside explicit transactions scoped to a validated tenant UUID.
type Guard struct {
	starter    TxStarter
	settingKey string
	hasTxOpts  bool
	txOpts     sql.TxOptions
}

// NewGuard constructs a Guard backed by a standard *sql.DB.
func NewGuard(db *sql.DB, opts ...Option) (*Guard, error) {
	starter, err := NewSQLDBAdapter(db)
	if err != nil {
		return nil, err
	}
	return NewGuardWithStarter(starter, opts...)
}

// NewGuardWithStarter constructs a Guard backed by a custom TxStarter.
func NewGuardWithStarter(starter TxStarter, opts ...Option) (*Guard, error) {
	if starter == nil {
		return nil, ErrNilDB
	}
	cfg := guardConfig{settingKey: DefaultSettingKey}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if !settingKeyPattern.MatchString(cfg.settingKey) {
		return nil, fmt.Errorf("%w: must match namespace.name", ErrInvalidSettingKey)
	}
	return &Guard{
		starter:    starter,
		settingKey: cfg.settingKey,
		hasTxOpts:  cfg.hasTxOpts,
		txOpts:     cfg.txOpts,
	}, nil
}

// WithTenantTx validates tenantID before opening a transaction, applies
// SELECT set_config($1, $2, true) so the setting is transaction-local and
// pool-safe, runs fn, commits on nil error, and rolls back on error or panic.
func (g *Guard) WithTenantTx(
	ctx context.Context,
	tenantID string,
	fn func(ctx context.Context, tx Tx) error,
) (err error) {
	if ctx == nil {
		return ErrNilContext
	}
	if fn == nil {
		return ErrNilCallback
	}
	canonical, err := ValidateTenantID(tenantID)
	if err != nil {
		return err
	}

	var opts *sql.TxOptions
	if g.hasTxOpts {
		copied := g.txOpts
		opts = &copied
	}

	tx, err := g.starter.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("rls: begin tx: %w", err)
	}

	committed := false
	defer func() {
		if r := recover(); r != nil {
			_ = tx.Rollback()
			panic(r)
		}
		if !committed {
			if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
				err = errors.Join(err, fmt.Errorf("rls: rollback tx: %w", rbErr))
			}
		}
	}()

	if _, err = tx.ExecContext(ctx, setConfigQuery, g.settingKey, canonical); err != nil {
		return fmt.Errorf("rls: set tenant config: %w", err)
	}

	scopedCtx := context.WithValue(ctx, tenantContextKey{}, canonical)
	if err = fn(scopedCtx, tx); err != nil {
		return err
	}

	if err = tx.Commit(); err != nil {
		return fmt.Errorf("rls: commit tx: %w", err)
	}
	committed = true
	return nil
}

// WithTenantTxFromContext reads the tenant UUID from ctx and delegates to WithTenantTx.
func (g *Guard) WithTenantTxFromContext(
	ctx context.Context,
	fn func(ctx context.Context, tx Tx) error,
) error {
	tenantID, err := TenantFromContext(ctx)
	if err != nil {
		return err
	}
	return g.WithTenantTx(ctx, tenantID, fn)
}
