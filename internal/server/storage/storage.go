// Пакет storage описывает интерфейсы персистентного слоя сервера
// GophKeeper и публикует sentinel-ошибки, которые могут вернуть любые
// его реализации. Конкретные реализации лежат в подпакетах.
package storage

import (
	"context"
	"errors"
	"time"
)

// Sentinel-ошибки реализаций Storage.
var (
	// ErrNotFound — запрошенной строки не существует.
	ErrNotFound = errors.New("storage: not found")
	// ErrConflict — нарушено ограничение уникальности (например,
	// регистрация уже занятого логина).
	ErrConflict = errors.New("storage: conflict")
	// ErrVersionMismatch — переданный expected_version не совпал с
	// актуальной версией строки в SecretRepository.Update.
	ErrVersionMismatch = errors.New("storage: version mismatch")
)

// User — сохранённая запись пользователя.
type User struct {
	ID           string
	Login        string
	PasswordHash string
	KDFSalt      []byte
	// Verifier — зашифрованный клиентом sentinel-блок. Хранится «как
	// есть», сервер не использует содержимое и отдаёт его обратно при
	// логине, чтобы клиент проверил мастер-пароль до сетевых RPC.
	Verifier  []byte
	CreatedAt time.Time
}

// Secret — сохранённая зашифрованная «обёртка» секрета.
//
// Поля Ciphertext и MetaCiphertext непрозрачны для сервера: они
// формируются и используются только клиентом.
type Secret struct {
	ID             string
	UserID         string
	Kind           int32
	Name           string
	Ciphertext     []byte
	MetaCiphertext []byte
	Version        int64
	UpdatedAt      time.Time
	DeletedAt      *time.Time
}

// UserRepository хранит пользовательские аккаунты.
type UserRepository interface {
	CreateUser(ctx context.Context, u *User) error
	GetUserByLogin(ctx context.Context, login string) (*User, error)
}

// SecretRepository хранит зашифрованные секреты, поддерживая soft-delete
// и оптимистичную блокировку при Update.
type SecretRepository interface {
	CreateSecret(ctx context.Context, s *Secret) (*Secret, error)
	UpdateSecret(ctx context.Context, s *Secret, expectedVersion int64) (*Secret, error)
	DeleteSecret(ctx context.Context, userID, secretID string) (*Secret, error)
	GetSecret(ctx context.Context, userID, secretID string) (*Secret, error)
	ListSecrets(ctx context.Context, userID string) ([]*Secret, error)
	ListChangedSince(ctx context.Context, userID string, since time.Time) ([]*Secret, error)
}

// Storage — сводный интерфейс персистентного слоя, потребляемый
// сервисами.
type Storage interface {
	UserRepository
	SecretRepository
	Close()
}
