// Пакет postgres реализует интерфейсы storage поверх PostgreSQL.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/goph-keeper/goph-keeper/internal/server/storage"
)

// Storage — реализация storage.Storage поверх pgxpool.
type Storage struct {
	pool *pgxpool.Pool
}

// New подключается к БД, описанной dsn, и проверяет соединение пингом.
//
// Возвращённый *Storage владеет пулом и должен быть освобождён через Close.
func New(ctx context.Context, dsn string) (*Storage, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse dsn: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	return &Storage{pool: pool}, nil
}

// Close освобождает пул соединений.
func (s *Storage) Close() { s.pool.Close() }

// CreateUser вставляет нового пользователя. Возвращает storage.ErrConflict,
// если логин уже занят.
func (s *Storage) CreateUser(ctx context.Context, u *storage.User) error {
	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	const q = `INSERT INTO users (id, login, password_hash, kdf_salt, verifier, created_at)
	           VALUES ($1, $2, $3, $4, $5, $6)`
	if _, err := s.pool.Exec(ctx, q, u.ID, u.Login, u.PasswordHash, u.KDFSalt, u.Verifier, u.CreatedAt); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return storage.ErrConflict
		}
		return fmt.Errorf("insert user: %w", err)
	}
	return nil
}

// GetUserByLogin ищет пользователя по логину. При отсутствии возвращает
// storage.ErrNotFound.
func (s *Storage) GetUserByLogin(ctx context.Context, login string) (*storage.User, error) {
	const q = `SELECT id, login, password_hash, kdf_salt, verifier, created_at FROM users WHERE login=$1`
	var u storage.User
	err := s.pool.QueryRow(ctx, q, login).Scan(&u.ID, &u.Login, &u.PasswordHash, &u.KDFSalt, &u.Verifier, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select user: %w", err)
	}
	return &u, nil
}

// CreateSecret вставляет новый секрет с версией 1.
func (s *Storage) CreateSecret(ctx context.Context, sec *storage.Secret) (*storage.Secret, error) {
	if sec.ID == "" {
		sec.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	sec.Version = 1
	sec.UpdatedAt = now
	const q = `INSERT INTO secrets (id, user_id, kind, name, ciphertext, meta_ciphertext, version, updated_at)
	           VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`
	if _, err := s.pool.Exec(ctx, q,
		sec.ID, sec.UserID, sec.Kind, sec.Name,
		sec.Ciphertext, sec.MetaCiphertext, sec.Version, sec.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("insert secret: %w", err)
	}
	return sec, nil
}

// UpdateSecret применяет правки к живому секрету. Возвращает
// storage.ErrVersionMismatch, если expectedVersion отличается от
// сохранённой версии, и storage.ErrNotFound — если строка отсутствует
// либо помечена удалённой.
func (s *Storage) UpdateSecret(ctx context.Context, sec *storage.Secret, expectedVersion int64) (*storage.Secret, error) {
	now := time.Now().UTC()
	const q = `UPDATE secrets
	           SET name=$1, ciphertext=$2, meta_ciphertext=$3,
	               version=version+1, updated_at=$4
	           WHERE id=$5 AND user_id=$6 AND deleted_at IS NULL AND version=$7
	           RETURNING version, updated_at`
	var newVersion int64
	var updatedAt time.Time
	err := s.pool.QueryRow(ctx, q,
		sec.Name, sec.Ciphertext, sec.MetaCiphertext, now,
		sec.ID, sec.UserID, expectedVersion,
	).Scan(&newVersion, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// Запрос мог не найти строку либо потому, что её нет/удалена,
		// либо потому, что не совпала версия. Различаем эти случаи,
		// чтобы вернуть точный код ошибки.
		var dummy int64
		probe := s.pool.QueryRow(ctx,
			`SELECT version FROM secrets WHERE id=$1 AND user_id=$2 AND deleted_at IS NULL`,
			sec.ID, sec.UserID,
		).Scan(&dummy)
		if errors.Is(probe, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		if probe == nil {
			return nil, storage.ErrVersionMismatch
		}
		return nil, fmt.Errorf("update probe: %w", probe)
	}
	if err != nil {
		return nil, fmt.Errorf("update secret: %w", err)
	}
	sec.Version = newVersion
	sec.UpdatedAt = updatedAt
	return sec, nil
}

// DeleteSecret помечает секрет удалённым (soft-delete), проставляя
// deleted_at и инкрементируя версию — это позволяет другим клиентам
// узнать об удалении через Sync.
func (s *Storage) DeleteSecret(ctx context.Context, userID, secretID string) (*storage.Secret, error) {
	now := time.Now().UTC()
	const q = `UPDATE secrets
	           SET deleted_at=$1, version=version+1, updated_at=$1, ciphertext=NULL, meta_ciphertext=NULL
	           WHERE id=$2 AND user_id=$3 AND deleted_at IS NULL
	           RETURNING id, user_id, kind, name, ciphertext, meta_ciphertext, version, updated_at, deleted_at`
	row := s.pool.QueryRow(ctx, q, now, secretID, userID)
	sec, err := scanSecret(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("delete secret: %w", err)
	}
	return sec, nil
}

// GetSecret возвращает один живой секрет по идентификатору.
func (s *Storage) GetSecret(ctx context.Context, userID, secretID string) (*storage.Secret, error) {
	const q = `SELECT id, user_id, kind, name, ciphertext, meta_ciphertext, version, updated_at, deleted_at
	           FROM secrets WHERE id=$1 AND user_id=$2 AND deleted_at IS NULL`
	row := s.pool.QueryRow(ctx, q, secretID, userID)
	sec, err := scanSecret(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get secret: %w", err)
	}
	return sec, nil
}

// ListSecrets возвращает все живые секреты пользователя.
func (s *Storage) ListSecrets(ctx context.Context, userID string) ([]*storage.Secret, error) {
	const q = `SELECT id, user_id, kind, name, ciphertext, meta_ciphertext, version, updated_at, deleted_at
	           FROM secrets WHERE user_id=$1 AND deleted_at IS NULL ORDER BY updated_at DESC`
	rows, err := s.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	defer rows.Close()
	return collectSecrets(rows)
}

// ListChangedSince возвращает секреты (живые и tombstone) с
// updated_at > since. Используется клиентом для инкрементальной
// синхронизации.
func (s *Storage) ListChangedSince(ctx context.Context, userID string, since time.Time) ([]*storage.Secret, error) {
	const q = `SELECT id, user_id, kind, name, ciphertext, meta_ciphertext, version, updated_at, deleted_at
	           FROM secrets WHERE user_id=$1 AND updated_at > $2 ORDER BY updated_at ASC`
	rows, err := s.pool.Query(ctx, q, userID, since)
	if err != nil {
		return nil, fmt.Errorf("list changed: %w", err)
	}
	defer rows.Close()
	return collectSecrets(rows)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSecret(r rowScanner) (*storage.Secret, error) {
	var s storage.Secret
	var deletedAt *time.Time
	if err := r.Scan(&s.ID, &s.UserID, &s.Kind, &s.Name, &s.Ciphertext, &s.MetaCiphertext, &s.Version, &s.UpdatedAt, &deletedAt); err != nil {
		return nil, err
	}
	s.DeletedAt = deletedAt
	return &s, nil
}

func collectSecrets(rows pgx.Rows) ([]*storage.Secret, error) {
	out := make([]*storage.Secret, 0, 16)
	for rows.Next() {
		s, err := scanSecret(rows)
		if err != nil {
			return nil, fmt.Errorf("scan secret: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
