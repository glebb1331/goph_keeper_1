package session_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/client/session"
)

func TestSession_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "session.json")
	src := &session.Session{
		Login:         "alice",
		UserID:        "id",
		Token:         "tok",
		KDFSalt:       []byte{1, 2, 3, 4},
		ServerAddress: "localhost:3200",
		Insecure:      true,
	}
	require.NoError(t, session.Save(path, src))
	got, err := session.Load(path)
	require.NoError(t, err)
	require.Equal(t, src, got)
}

func TestSession_LoadMissingReturnsErrNoSession(t *testing.T) {
	_, err := session.Load(filepath.Join(t.TempDir(), "nope.json"))
	require.True(t, errors.Is(err, session.ErrNoSession))
}

func TestSession_Clear(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.json")
	require.NoError(t, session.Save(path, &session.Session{Login: "x"}))
	require.NoError(t, session.Clear(path))
	_, err := session.Load(path)
	require.True(t, errors.Is(err, session.ErrNoSession))

	// повторный Clear не падает
	require.NoError(t, session.Clear(path))
}
