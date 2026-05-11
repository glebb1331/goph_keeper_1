// Пакет crypto реализует клиентскую криптографию GophKeeper.
//
// Ключ шифрования данных детерминированно выводится из мастер-пароля и
// серверной KDF-соли через Argon2id. Сами секреты шифруются AES-256-GCM:
// каждое сообщение получает свежий 12-байтный nonce, который пишется
// в начало шифр-текста.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

// KeyLen — длина выводимого ключа в байтах (AES-256).
const KeyLen = 32

// nonceLen — длина nonce для AES-GCM (по умолчанию 12).
const nonceLen = 12

// KDFParams — параметры Argon2id, применяемые для вывода ключа из
// мастер-пароля. Параметры подобраны под интерактивный логин на
// настольном CPU.
var KDFParams = struct {
	Time    uint32
	Memory  uint32
	Threads uint8
}{
	Time:    3,
	Memory:  64 * 1024,
	Threads: 2,
}

// DeriveKey возвращает 32-байтный ключ шифрования из мастер-пароля и соли.
// Соль должна совпадать с возвращённой сервером в AuthResponse.
func DeriveKey(masterPassword string, salt []byte) []byte {
	return argon2.IDKey([]byte(masterPassword), salt,
		KDFParams.Time, KDFParams.Memory, KDFParams.Threads, KeyLen)
}

// Encrypt шифрует plaintext ключом key. Результат имеет вид
// [nonce | ciphertext | tag]; всё дешифрует Decrypt с тем же ключом.
func Encrypt(key, plaintext []byte) ([]byte, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("crypto: key length %d, want %d", len(key), KeyLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("read nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// Decrypt расшифровывает контейнер, созданный Encrypt.
func Decrypt(key, blob []byte) ([]byte, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("crypto: key length %d, want %d", len(key), KeyLen)
	}
	if len(blob) < nonceLen {
		return nil, errors.New("crypto: ciphertext too short")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return pt, nil
}

// NewSalt генерирует свежую KDF-соль.
//
// Она передаётся серверу при регистрации и затем возвращается на клиент
// при каждом login для повторного вывода ключа.
func NewSalt() ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}
