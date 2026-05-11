package postgres

import (
	"context"
	"database/sql"
	"embed"
	"fmt"

	// Драйвер pgx, регистрирующий "pgx" в database/sql — нужен только для
	// миграций, потому что goose работает поверх database/sql, а в рантайме
	// сервер использует pgxpool напрямую.
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// migrationsFS — встроенные в бинарник SQL-миграции. Файлы лежат в
// формате goose («-- +goose Up» / «-- +goose Down») и применяются
// функцией Migrate.
//
//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migrate применяет все доступные миграции (goose.Up).
//
// Открывает короткоживущее database/sql-соединение поверх pgx, чтобы не
// смешивать миграционный код с пулом приложения. Возвращает ошибку,
// обёрнутую достаточно подробно, чтобы по логу можно было понять, на
// каком шаге всё сломалось.
func Migrate(ctx context.Context, dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("open migration db: %w", err)
	}
	defer db.Close()

	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping migration db: %w", err)
	}

	goose.SetBaseFS(migrationsFS)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("goose dialect: %w", err)
	}
	if err := goose.UpContext(ctx, db, "migrations"); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	return nil
}

// MigrateDown откатывает одну миграцию вниз (goose.Down). Полезно для
// тестов и аварийного отката, не зовётся в обычном flow сервера.
func MigrateDown(ctx context.Context, dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("open migration db: %w", err)
	}
	defer db.Close()

	goose.SetBaseFS(migrationsFS)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("goose dialect: %w", err)
	}
	if err := goose.DownContext(ctx, db, "migrations"); err != nil {
		return fmt.Errorf("rollback migration: %w", err)
	}
	return nil
}
