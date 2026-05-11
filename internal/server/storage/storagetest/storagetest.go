// Пакет storagetest содержит in-memory реализацию интерфейсов
// storage.UserRepository и storage.SecretRepository.
//
// Используется только в тестах: позволяет писать сервисные и
// gRPC-тесты без поднятия Postgres. Логика сознательно упрощена и
// повторяет поведение postgres.Storage в части, важной для тестов
// (sentinel-ошибки, инкремент version, soft-delete).
package storagetest

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/goph-keeper/goph-keeper/internal/server/storage"
)

// Memory — потокобезопасная in-memory реализация storage.Storage.
type Memory struct {
	mu      sync.Mutex
	users   map[string]*storage.User
	secrets map[string]*storage.Secret
}

// New создаёт пустой Memory.
func New() *Memory {
	return &Memory{
		users:   make(map[string]*storage.User),
		secrets: make(map[string]*storage.Secret),
	}
}

// Close — заглушка под интерфейс storage.Storage.
func (m *Memory) Close() {}

// CreateUser добавляет пользователя; при повторе логина возвращает
// storage.ErrConflict.
func (m *Memory) CreateUser(_ context.Context, u *storage.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.users {
		if existing.Login == u.Login {
			return storage.ErrConflict
		}
	}
	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	cp := *u
	m.users[u.ID] = &cp
	return nil
}

// GetUserByLogin возвращает копию пользователя или storage.ErrNotFound.
func (m *Memory) GetUserByLogin(_ context.Context, login string) (*storage.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Login == login {
			cp := *u
			return &cp, nil
		}
	}
	return nil, storage.ErrNotFound
}

// CreateSecret сохраняет секрет с version=1.
func (m *Memory) CreateSecret(_ context.Context, s *storage.Secret) (*storage.Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.ID == "" {
		s.ID = uuid.NewString()
	}
	s.Version = 1
	s.UpdatedAt = time.Now().UTC()
	cp := *s
	m.secrets[s.ID] = &cp
	out := cp
	return &out, nil
}

// UpdateSecret имитирует optimistic-concurrency и soft-delete.
func (m *Memory) UpdateSecret(_ context.Context, s *storage.Secret, expected int64) (*storage.Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.secrets[s.ID]
	if !ok || cur.UserID != s.UserID || cur.DeletedAt != nil {
		return nil, storage.ErrNotFound
	}
	if cur.Version != expected {
		return nil, storage.ErrVersionMismatch
	}
	cur.Name = s.Name
	cur.Ciphertext = s.Ciphertext
	cur.MetaCiphertext = s.MetaCiphertext
	cur.Version++
	cur.UpdatedAt = time.Now().UTC()
	out := *cur
	return &out, nil
}

// DeleteSecret помечает секрет удалённым и инкрементирует версию.
func (m *Memory) DeleteSecret(_ context.Context, userID, secretID string) (*storage.Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.secrets[secretID]
	if !ok || cur.UserID != userID || cur.DeletedAt != nil {
		return nil, storage.ErrNotFound
	}
	now := time.Now().UTC()
	cur.DeletedAt = &now
	cur.UpdatedAt = now
	cur.Version++
	cur.Ciphertext = nil
	cur.MetaCiphertext = nil
	out := *cur
	return &out, nil
}

// GetSecret возвращает копию живого секрета.
func (m *Memory) GetSecret(_ context.Context, userID, secretID string) (*storage.Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.secrets[secretID]
	if !ok || cur.UserID != userID || cur.DeletedAt != nil {
		return nil, storage.ErrNotFound
	}
	out := *cur
	return &out, nil
}

// ListSecrets возвращает все живые секреты пользователя.
func (m *Memory) ListSecrets(_ context.Context, userID string) ([]*storage.Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*storage.Secret, 0)
	for _, s := range m.secrets {
		if s.UserID != userID || s.DeletedAt != nil {
			continue
		}
		cp := *s
		out = append(out, &cp)
	}
	return out, nil
}

// ListChangedSince возвращает все секреты (включая tombstone),
// у которых UpdatedAt > since.
func (m *Memory) ListChangedSince(_ context.Context, userID string, since time.Time) ([]*storage.Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*storage.Secret, 0)
	for _, s := range m.secrets {
		if s.UserID != userID {
			continue
		}
		if s.UpdatedAt.After(since) {
			cp := *s
			out = append(out, &cp)
		}
	}
	return out, nil
}
