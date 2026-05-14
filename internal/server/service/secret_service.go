package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/goph-keeper/goph-keeper/internal/server/storage"
)

// Дополнительные ошибки сервисов секретов.
var (
	// ErrSecretNotFound — секрет не существует или принадлежит другому
	// пользователю.
	ErrSecretNotFound = errors.New("secret not found")
	// ErrVersionConflict — переданный expected_version не совпал с
	// сохранённой версией.
	ErrVersionConflict = errors.New("version conflict")
)

// SecretService реализует CRUD и инкрементальную синхронизацию секретов.
//
// Все методы получают userID как явный аргумент — это упрощает
// тестирование и явно фиксирует, что сервис не доверяет идентификатору
// из payload-а.
type SecretService struct {
	repo storage.SecretRepository
}

// NewSecretService собирает сервис из репозитория секретов.
func NewSecretService(r storage.SecretRepository) *SecretService {
	return &SecretService{repo: r}
}

// CreateInput — параметры создания нового секрета.
type CreateInput struct {
	Kind           int32
	Name           string
	Ciphertext     []byte
	MetaCiphertext []byte
}

// Create сохраняет новый секрет.
func (s *SecretService) Create(ctx context.Context, userID string, in CreateInput) (*storage.Secret, error) {
	name, err := normalizeName(in.Name)
	if err != nil {
		return nil, err
	}
	if len(in.Ciphertext) == 0 {
		return nil, fmt.Errorf("%w: empty ciphertext", ErrInvalidArgument)
	}
	sec := &storage.Secret{
		UserID:         userID,
		Kind:           in.Kind,
		Name:           name,
		Ciphertext:     in.Ciphertext,
		MetaCiphertext: in.MetaCiphertext,
	}
	out, err := s.repo.CreateSecret(ctx, sec)
	if err != nil {
		return nil, fmt.Errorf("create secret: %w", err)
	}
	return out, nil
}

// UpdateInput — параметры обновления секрета.
type UpdateInput struct {
	ID              string
	Name            string
	Ciphertext      []byte
	MetaCiphertext  []byte
	ExpectedVersion int64
}

// Update применяет правки с проверкой версии.
func (s *SecretService) Update(ctx context.Context, userID string, in UpdateInput) (*storage.Secret, error) {
	if in.ID == "" {
		return nil, fmt.Errorf("%w: empty id", ErrInvalidArgument)
	}
	name, err := normalizeName(in.Name)
	if err != nil {
		return nil, err
	}
	if len(in.Ciphertext) == 0 {
		return nil, fmt.Errorf("%w: empty ciphertext", ErrInvalidArgument)
	}
	sec := &storage.Secret{
		ID:             in.ID,
		UserID:         userID,
		Name:           name,
		Ciphertext:     in.Ciphertext,
		MetaCiphertext: in.MetaCiphertext,
	}
	out, err := s.repo.UpdateSecret(ctx, sec, in.ExpectedVersion)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return nil, ErrSecretNotFound
	case errors.Is(err, storage.ErrVersionMismatch):
		return nil, ErrVersionConflict
	case err != nil:
		return nil, fmt.Errorf("update secret: %w", err)
	}
	return out, nil
}

// Delete помечает секрет удалённым.
func (s *SecretService) Delete(ctx context.Context, userID, secretID string) (*storage.Secret, error) {
	if secretID == "" {
		return nil, fmt.Errorf("%w: empty id", ErrInvalidArgument)
	}
	out, err := s.repo.DeleteSecret(ctx, userID, secretID)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, ErrSecretNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("delete secret: %w", err)
	}
	return out, nil
}

// Get возвращает один живой секрет.
func (s *SecretService) Get(ctx context.Context, userID, secretID string) (*storage.Secret, error) {
	if secretID == "" {
		return nil, fmt.Errorf("%w: empty id", ErrInvalidArgument)
	}
	out, err := s.repo.GetSecret(ctx, userID, secretID)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, ErrSecretNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get secret: %w", err)
	}
	return out, nil
}

// List возвращает все живые секреты пользователя.
func (s *SecretService) List(ctx context.Context, userID string) ([]*storage.Secret, error) {
	out, err := s.repo.ListSecrets(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	return out, nil
}

// ChangedSince возвращает секреты (включая tombstones), изменившиеся
// после момента since. Используется командой sync на клиенте.
func (s *SecretService) ChangedSince(ctx context.Context, userID string, since time.Time) ([]*storage.Secret, error) {
	out, err := s.repo.ListChangedSince(ctx, userID, since)
	if err != nil {
		return nil, fmt.Errorf("list changed since: %w", err)
	}
	return out, nil
}

// normalizeName приводит имя к каноничному виду (без обрамляющих
// пробелов) и проверяет его на пустоту/длину. Возвращает уже
// нормализованную строку, которая и пойдёт в БД — иначе бы валидатор
// тримил перед проверкой, а в хранилище уезжал исходный вариант с
// пробелами, и поиск по имени становился непредсказуемым.
func normalizeName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty name", ErrInvalidArgument)
	}
	if len(trimmed) > 256 {
		return "", fmt.Errorf("%w: name too long", ErrInvalidArgument)
	}
	return trimmed, nil
}
