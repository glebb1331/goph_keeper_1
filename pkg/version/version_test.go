package version_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/pkg/version"
)

func TestInfo_ContainsAllFields(t *testing.T) {
	out := version.Info()
	require.True(t, strings.Contains(out, "version:"))
	require.True(t, strings.Contains(out, "commit:"))
	require.True(t, strings.Contains(out, "built:"))
}
