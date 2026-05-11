package crypto_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/client/crypto"
)

func TestEncrypt_DecryptRoundTrip(t *testing.T) {
	salt, err := crypto.NewSalt()
	require.NoError(t, err)
	key := crypto.DeriveKey("master", salt)
	require.Len(t, key, crypto.KeyLen)

	plaintext := []byte("super-secret payload, длинная строчка с юникодом 🇷🇺")
	ct, err := crypto.Encrypt(key, plaintext)
	require.NoError(t, err)
	require.NotContains(t, string(ct), "super-secret", "ciphertext не должен содержать plaintext")

	pt, err := crypto.Decrypt(key, ct)
	require.NoError(t, err)
	require.True(t, bytes.Equal(plaintext, pt))
}

func TestEncrypt_FreshNonceEachCall(t *testing.T) {
	salt, err := crypto.NewSalt()
	require.NoError(t, err)
	key := crypto.DeriveKey("master", salt)
	c1, err := crypto.Encrypt(key, []byte("same"))
	require.NoError(t, err)
	c2, err := crypto.Encrypt(key, []byte("same"))
	require.NoError(t, err)
	require.False(t, bytes.Equal(c1, c2), "разные nonce → разные шифр-тексты")
}

func TestDeriveKey_Deterministic(t *testing.T) {
	salt := []byte("0123456789abcdef")
	a := crypto.DeriveKey("master", salt)
	b := crypto.DeriveKey("master", salt)
	require.True(t, bytes.Equal(a, b))
}

func TestDeriveKey_DifferentPasswords(t *testing.T) {
	salt := []byte("0123456789abcdef")
	a := crypto.DeriveKey("alpha", salt)
	b := crypto.DeriveKey("bravo", salt)
	require.False(t, bytes.Equal(a, b))
}

func TestDecrypt_WrongKey(t *testing.T) {
	salt := []byte("0123456789abcdef")
	good := crypto.DeriveKey("alpha", salt)
	bad := crypto.DeriveKey("bravo", salt)
	ct, err := crypto.Encrypt(good, []byte("payload"))
	require.NoError(t, err)
	_, err = crypto.Decrypt(bad, ct)
	require.Error(t, err)
}

func TestDecrypt_ShortInput(t *testing.T) {
	salt := []byte("0123456789abcdef")
	key := crypto.DeriveKey("alpha", salt)
	_, err := crypto.Decrypt(key, []byte("short"))
	require.Error(t, err)
}

func TestEncrypt_RejectsBadKey(t *testing.T) {
	_, err := crypto.Encrypt([]byte("too-short"), []byte("x"))
	require.Error(t, err)
}
