package auth_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/server/auth"
)

func TestTokenIssuer_RoundTrip(t *testing.T) {
	issuer := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Hour)
	tok, err := issuer.Issue("user-1")
	require.NoError(t, err)
	require.NotEmpty(t, tok)
	claims, err := issuer.Parse(tok)
	require.NoError(t, err)
	require.Equal(t, "user-1", claims.UserID)
	require.Equal(t, "user-1", claims.Subject)
}

func TestTokenIssuer_RejectsWrongSecret(t *testing.T) {
	a := auth.NewTokenIssuer([]byte(strings.Repeat("a", 32)), time.Hour)
	b := auth.NewTokenIssuer([]byte(strings.Repeat("b", 32)), time.Hour)
	tok, err := a.Issue("u")
	require.NoError(t, err)
	_, err = b.Parse(tok)
	require.ErrorIs(t, err, auth.ErrInvalidToken)
}

func TestTokenIssuer_RejectsExpired(t *testing.T) {
	issuer := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), -time.Minute)
	tok, err := issuer.Issue("u")
	require.NoError(t, err)
	_, err = issuer.Parse(tok)
	require.ErrorIs(t, err, auth.ErrInvalidToken)
}

func TestTokenIssuer_RejectsGarbage(t *testing.T) {
	issuer := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Hour)
	_, err := issuer.Parse("not-a-jwt")
	require.ErrorIs(t, err, auth.ErrInvalidToken)
}
