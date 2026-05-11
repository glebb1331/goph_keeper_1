package vault_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/client/crypto"
	"github.com/goph-keeper/goph-keeper/internal/client/session"
	"github.com/goph-keeper/goph-keeper/internal/client/vault"
)

// TestOpen_RejectsWrongMasterPassword — самый ценный тест фасада:
// при неправильном мастер-пароле verifier не сходится, и Open
// должен оборваться ДО любого сетевого вызова.
func TestOpen_RejectsWrongMasterPassword(t *testing.T) {
	salt := []byte("0123456789abcdef")
	correctKey := crypto.DeriveKey("right-pass", salt)
	verifier, err := crypto.MakeVerifier(correctKey)
	require.NoError(t, err)

	sess := &session.Session{
		KDFSalt:       salt,
		Verifier:      verifier,
		ServerAddress: "127.0.0.1:1", // намеренно мёртвый адрес
		Insecure:      true,
	}

	_, err = vault.Open(context.Background(), sess, "wrong-pass")
	require.True(t, errors.Is(err, crypto.ErrVerifierMismatch),
		"Open должен отказать на verifier-проверке до dial-а")
}

func TestOpen_RejectsEmptyInputs(t *testing.T) {
	_, err := vault.Open(context.Background(), nil, "x")
	require.Error(t, err)
	_, err = vault.Open(context.Background(), &session.Session{}, "")
	require.Error(t, err)
}
