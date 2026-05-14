// Пакет auth реализует хеширование паролей и выпуск/проверку JWT для
// сервера GophKeeper.
//
// Хеши паролей считаются Argon2id и кодируются в самоописывающем
// PHC-формате — это позволяет менять параметры хеширования в будущем,
// не инвалидируя ранее сохранённые хеши.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2Params задаёт стоимость хеширования пароля.
type Argon2Params struct {
	Memory      uint32 // КиБ
	Iterations  uint32
	Parallelism uint8
	SaltLen     uint32
	KeyLen      uint32
}

// DefaultArgon2Params — параметры, рассчитанные на интерактивный логин на
// современном серверном CPU: ~64 МиБ и несколько итераций. При смене
// бюджета по железу значения можно подстроить.
var DefaultArgon2Params = Argon2Params{
	Memory:      64 * 1024,
	Iterations:  3,
	Parallelism: 2,
	SaltLen:     16,
	KeyLen:      32,
}

// ErrPasswordMismatch возвращается из Verify, если переданный пароль не
// соответствует сохранённому хешу.
var ErrPasswordMismatch = errors.New("password mismatch")

// Hash возвращает PHC-кодированный Argon2id-хеш password с указанными
// параметрами. На каждый вызов генерируется свежая случайная соль.
func Hash(password string, p Argon2Params) (string, error) {
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("read salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLen)
	encoded := fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		p.Memory, p.Iterations, p.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
	return encoded, nil
}

// Verify сообщает, был ли password исходным значением, породившим encoded.
// При корректном отрицательном результате возвращает ErrPasswordMismatch,
// при некорректном формате encoded — обёрнутую ошибку парсинга.
func Verify(password, encoded string) error {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return errors.New("invalid hash encoding")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return fmt.Errorf("parse version: %w", err)
	}
	if version != argon2.Version {
		return fmt.Errorf("unsupported argon2 version %d", version)
	}

	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return fmt.Errorf("parse params: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return fmt.Errorf("decode salt: %w", err)
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return fmt.Errorf("decode key: %w", err)
	}

	got := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expected)))
	if subtle.ConstantTimeCompare(got, expected) != 1 {
		return ErrPasswordMismatch
	}
	return nil
}
