package config_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/server/config"
)

func TestLoad_RequiresDSN(t *testing.T) {
	t.Setenv("GOPHKEEPER_DATABASE_DSN", "")
	t.Setenv("GOPHKEEPER_JWT_SECRET", strings.Repeat("k", 32))
	_, err := config.Load()
	require.Error(t, err)
}

func TestLoad_RequiresLongSecret(t *testing.T) {
	t.Setenv("GOPHKEEPER_DATABASE_DSN", "postgres://x")
	t.Setenv("GOPHKEEPER_JWT_SECRET", "short")
	_, err := config.Load()
	require.Error(t, err)
}

func TestLoad_OK(t *testing.T) {
	t.Setenv("GOPHKEEPER_DATABASE_DSN", "postgres://x")
	t.Setenv("GOPHKEEPER_JWT_SECRET", strings.Repeat("k", 32))
	t.Setenv("GOPHKEEPER_GRPC_ADDRESS", ":4321")
	t.Setenv("GOPHKEEPER_JWT_TTL", "10m")
	cfg, err := config.Load()
	require.NoError(t, err)
	require.Equal(t, ":4321", cfg.GRPCAddress)
	require.Equal(t, "postgres://x", cfg.DatabaseDSN)
	require.Equal(t, int64(600), int64(cfg.JWTTTL.Seconds()))
}

func TestLoad_TLSPair(t *testing.T) {
	t.Setenv("GOPHKEEPER_DATABASE_DSN", "postgres://x")
	t.Setenv("GOPHKEEPER_JWT_SECRET", strings.Repeat("k", 32))
	t.Setenv("GOPHKEEPER_TLS_CERT", "cert.pem")
	t.Setenv("GOPHKEEPER_TLS_KEY", "")
	_, err := config.Load()
	require.Error(t, err, "несимметричный TLS должен отвергаться")
}

func TestLoad_TTLSecondsFallback(t *testing.T) {
	t.Setenv("GOPHKEEPER_DATABASE_DSN", "postgres://x")
	t.Setenv("GOPHKEEPER_JWT_SECRET", strings.Repeat("k", 32))
	t.Setenv("GOPHKEEPER_JWT_TTL", "120")
	cfg, err := config.Load()
	require.NoError(t, err)
	require.Equal(t, int64(120), int64(cfg.JWTTTL.Seconds()))
}
