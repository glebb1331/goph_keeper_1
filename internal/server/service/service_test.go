package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/server/auth"
	"github.com/goph-keeper/goph-keeper/internal/server/service"
	"github.com/goph-keeper/goph-keeper/internal/server/storage/storagetest"
)

func newAuthSvc(t *testing.T) (*service.AuthService, *storagetest.Memory) {
	t.Helper()
	mem := storagetest.New()
	tokens := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Hour)
	params := auth.Argon2Params{Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}
	svc, err := service.NewAuthService(mem, tokens, params)
	require.NoError(t, err)
	return svc, mem
}

// fixtureRegister собирает RegisterInput с разумными дефолтами, чтобы
// каждый тест-кейс не таскал длинный литерал.
func fixtureRegister(login, password string, salt []byte) service.RegisterInput {
	return service.RegisterInput{
		Login:    login,
		Password: password,
		KDFSalt:  salt,
		Verifier: []byte("non-empty-verifier-blob"),
	}
}

func TestAuthService_RegisterAndLogin(t *testing.T) {
	svc, _ := newAuthSvc(t)
	salt := []byte("0123456789abcdef")
	res, err := svc.Register(context.Background(), fixtureRegister("Alice", "supersecret", salt))
	require.NoError(t, err)
	require.NotEmpty(t, res.Token)
	require.NotEmpty(t, res.UserID)
	require.NotEmpty(t, res.Verifier)

	// Login кейс-инсенситивен и возвращает ту же соль.
	res2, err := svc.Login(context.Background(), "alice", "supersecret")
	require.NoError(t, err)
	require.Equal(t, res.UserID, res2.UserID)
	require.Equal(t, salt, res2.KDFSalt)
	require.Equal(t, res.Verifier, res2.Verifier)
}

func TestAuthService_RejectsDuplicateLogin(t *testing.T) {
	svc, _ := newAuthSvc(t)
	salt := []byte("0123456789abcdef")
	_, err := svc.Register(context.Background(), fixtureRegister("alice", "supersecret", salt))
	require.NoError(t, err)
	_, err = svc.Register(context.Background(), fixtureRegister("alice", "anotherpass", salt))
	require.ErrorIs(t, err, service.ErrLoginTaken)
}

func TestAuthService_LoginInvalidCredentials(t *testing.T) {
	svc, _ := newAuthSvc(t)
	_, err := svc.Login(context.Background(), "ghost", "x")
	require.ErrorIs(t, err, service.ErrInvalidCredentials)

	_, err = svc.Register(context.Background(), fixtureRegister("alice", "supersecret", []byte("0123456789abcdef")))
	require.NoError(t, err)
	_, err = svc.Login(context.Background(), "alice", "wrong")
	require.ErrorIs(t, err, service.ErrInvalidCredentials)
}

func TestAuthService_RejectsEmptyOrShort(t *testing.T) {
	svc, _ := newAuthSvc(t)
	_, err := svc.Register(context.Background(), fixtureRegister("", "longenough", []byte("0123456789abcdef")))
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	_, err = svc.Register(context.Background(), fixtureRegister("bob", "short", []byte("0123456789abcdef")))
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	// Verifier обязателен.
	in := fixtureRegister("eve", "longenough", []byte("0123456789abcdef"))
	in.Verifier = nil
	_, err = svc.Register(context.Background(), in)
	require.ErrorIs(t, err, service.ErrInvalidArgument)
}

// TestAuthService_LoginConstantTime — sanity-check timing-protection.
//
// Сравниваем длительность Login несуществующего пользователя и
// существующего с неверным паролем. Argon2 при 8 МиБ занимает порядка
// миллисекунд; разница между двумя ветками должна быть существенно
// меньше длительности самой проверки, иначе timing-side-channel
// открыт. Берём щедрый порог, чтобы не флапать на медленных CI.
func TestAuthService_LoginConstantTime(t *testing.T) {
	svc, _ := newAuthSvc(t)
	_, err := svc.Register(context.Background(), fixtureRegister("alice", "supersecret", []byte("0123456789abcdef")))
	require.NoError(t, err)

	const samples = 5
	measure := func(login string) time.Duration {
		start := time.Now()
		for i := 0; i < samples; i++ {
			_, _ = svc.Login(context.Background(), login, "wrong-pass")
		}
		return time.Since(start) / samples
	}
	missing := measure("ghost")
	existing := measure("alice")
	diff := missing - existing
	if diff < 0 {
		diff = -diff
	}
	// Обе ветки должны прогонять Argon2; ожидаемая разница — порядок
	// микросекунд. Принимаем до 50% от меньшей ветки как «практически
	// одинаково».
	floor := existing
	if missing < floor {
		floor = missing
	}
	require.Less(t, diff, floor/2+5*time.Millisecond,
		"missing=%s existing=%s diff=%s — timing-leak слишком велик", missing, existing, diff)
}

func TestSecretService_CRUD(t *testing.T) {
	mem := storagetest.New()
	svc := service.NewSecretService(mem)
	ctx := context.Background()

	created, err := svc.Create(ctx, "user-1", service.CreateInput{
		Kind: 1, Name: "github", Ciphertext: []byte("ct"), MetaCiphertext: []byte("mc"),
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), created.Version)

	got, err := svc.Get(ctx, "user-1", created.ID)
	require.NoError(t, err)
	require.Equal(t, created.ID, got.ID)

	_, err = svc.Get(ctx, "user-2", created.ID)
	require.ErrorIs(t, err, service.ErrSecretNotFound)

	updated, err := svc.Update(ctx, "user-1", service.UpdateInput{
		ID: created.ID, Name: "github-2", Ciphertext: []byte("ct2"),
		MetaCiphertext: []byte("mc2"), ExpectedVersion: 1,
	})
	require.NoError(t, err)
	require.Equal(t, int64(2), updated.Version)

	// stale expected_version
	_, err = svc.Update(ctx, "user-1", service.UpdateInput{
		ID: created.ID, Name: "github-3", Ciphertext: []byte("ct3"), ExpectedVersion: 1,
	})
	require.ErrorIs(t, err, service.ErrVersionConflict)

	list, err := svc.List(ctx, "user-1")
	require.NoError(t, err)
	require.Len(t, list, 1)

	_, err = svc.Delete(ctx, "user-1", created.ID)
	require.NoError(t, err)

	_, err = svc.Get(ctx, "user-1", created.ID)
	require.ErrorIs(t, err, service.ErrSecretNotFound)

	// tombstone виден через ChangedSince
	tombs, err := svc.ChangedSince(ctx, "user-1", time.Time{})
	require.NoError(t, err)
	require.Len(t, tombs, 1)
	require.NotNil(t, tombs[0].DeletedAt)
}

func TestSecretService_Validation(t *testing.T) {
	mem := storagetest.New()
	svc := service.NewSecretService(mem)
	ctx := context.Background()

	_, err := svc.Create(ctx, "u", service.CreateInput{Kind: 1, Name: "", Ciphertext: []byte("x")})
	require.ErrorIs(t, err, service.ErrInvalidArgument)

	_, err = svc.Create(ctx, "u", service.CreateInput{Kind: 1, Name: "ok", Ciphertext: nil})
	require.ErrorIs(t, err, service.ErrInvalidArgument)

	_, err = svc.Update(ctx, "u", service.UpdateInput{ID: "", Name: "x", Ciphertext: []byte("y")})
	require.ErrorIs(t, err, service.ErrInvalidArgument)

	_, err = svc.Delete(ctx, "u", "")
	require.ErrorIs(t, err, service.ErrInvalidArgument)
}

func TestSecretService_UpdateMissing(t *testing.T) {
	mem := storagetest.New()
	svc := service.NewSecretService(mem)
	_, err := svc.Update(context.Background(), "u", service.UpdateInput{
		ID: "missing", Name: "x", Ciphertext: []byte("y"), ExpectedVersion: 1,
	})
	require.True(t, errors.Is(err, service.ErrSecretNotFound))
}

func TestSecretService_LongNameRejected(t *testing.T) {
	mem := storagetest.New()
	svc := service.NewSecretService(mem)
	long := strings.Repeat("x", 257)
	_, err := svc.Create(context.Background(), "u", service.CreateInput{Kind: 1, Name: long, Ciphertext: []byte("y")})
	require.ErrorIs(t, err, service.ErrInvalidArgument)
}
