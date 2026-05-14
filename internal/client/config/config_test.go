package config_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/client/config"
)

func TestResolve_DefaultsAndOverride(t *testing.T) {
	t.Setenv("GOPHKEEPER_HOME", t.TempDir())
	t.Setenv("GOPHKEEPER_SERVER", "example.local:9000")
	t.Setenv("GOPHKEEPER_INSECURE", "false")
	d, err := config.Resolve()
	require.NoError(t, err)
	require.Equal(t, "example.local:9000", d.ServerAddress)
	require.False(t, d.Insecure)
	require.True(t, strings.HasSuffix(d.SessionPath, "session.json"))
}

func TestResolve_DefaultServer(t *testing.T) {
	t.Setenv("GOPHKEEPER_HOME", t.TempDir())
	t.Setenv("GOPHKEEPER_SERVER", "")
	t.Setenv("GOPHKEEPER_INSECURE", "")
	d, err := config.Resolve()
	require.NoError(t, err)
	require.Equal(t, "localhost:3200", d.ServerAddress)
	require.False(t, d.Insecure, "TLS должен быть включён по умолчанию")
}

func TestResolve_InsecureOptIn(t *testing.T) {
	t.Setenv("GOPHKEEPER_HOME", t.TempDir())
	t.Setenv("GOPHKEEPER_INSECURE", "true")
	d, err := config.Resolve()
	require.NoError(t, err)
	require.True(t, d.Insecure)
}
