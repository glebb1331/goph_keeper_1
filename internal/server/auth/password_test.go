package auth_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/server/auth"
)

// testParams — минимальные параметры Argon2 для скорости юнит-тестов.
var testParams = auth.Argon2Params{
	Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32,
}

func TestHashAndVerify_Succeeds(t *testing.T) {
	hash, err := auth.Hash("correct horse battery staple", testParams)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(hash, "$argon2id$"))
	require.NoError(t, auth.Verify("correct horse battery staple", hash))
}

func TestVerify_RejectsWrongPassword(t *testing.T) {
	hash, err := auth.Hash("p@ssw0rd", testParams)
	require.NoError(t, err)
	err = auth.Verify("p@ssw0rd!", hash)
	require.ErrorIs(t, err, auth.ErrPasswordMismatch)
}

func TestVerify_RejectsMalformedEncoding(t *testing.T) {
	cases := []string{"", "garbage", "$argon2id$v=19$m=8192,t=1,p=1$badsalt$badkey"}
	for _, c := range cases {
		require.Error(t, auth.Verify("x", c))
	}
}

func TestHash_FreshSaltEachCall(t *testing.T) {
	h1, err := auth.Hash("same", testParams)
	require.NoError(t, err)
	h2, err := auth.Hash("same", testParams)
	require.NoError(t, err)
	require.NotEqual(t, h1, h2, "хеши одного и того же пароля должны различаться из-за случайной соли")
}
