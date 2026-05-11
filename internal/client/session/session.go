// Пакет session хранит на диске состояние авторизованного клиента.
//
// Файл сессии содержит JWT-токен, KDF-соль аккаунта и адрес сервера.
// Мастер-пароль не сохраняется — он запрашивается у пользователя при
// каждой операции с шифрованием.
package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrNoSession возвращается, когда файла сессии нет либо он пуст.
var ErrNoSession = errors.New("no active session — run `gophkeeper login`")

// Session — содержимое файла сессии.
type Session struct {
	Login   string `json:"login"`
	UserID  string `json:"user_id"`
	Token   string `json:"token"`
	KDFSalt []byte `json:"kdf_salt"`
	// Verifier — sentinel, зашифрованный мастер-паролем при регистрации.
	// Клиент использует его для проверки введённого пароля до отправки
	// каких-либо данных на сервер.
	Verifier      []byte `json:"verifier"`
	ServerAddress string `json:"server"`
	Insecure      bool   `json:"insecure"`
}

// Load читает сессию с диска. Возвращает ErrNoSession, если файла нет.
func Load(path string) (*Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoSession
		}
		return nil, fmt.Errorf("read session: %w", err)
	}
	if len(data) == 0 {
		return nil, ErrNoSession
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("decode session: %w", err)
	}
	return &s, nil
}

// Save атомарно записывает сессию по пути path с правами 0600.
func Save(path string, s *Session) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	tmp := path + ".tmp"
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

// Clear удаляет файл сессии. Отсутствие файла не считается ошибкой.
func Clear(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove: %w", err)
	}
	return nil
}
