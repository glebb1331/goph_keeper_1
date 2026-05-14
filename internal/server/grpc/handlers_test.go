package grpc_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/goph-keeper/goph-keeper/internal/proto/gophkeeperpb"
	"github.com/goph-keeper/goph-keeper/internal/server/auth"
	srvgrpc "github.com/goph-keeper/goph-keeper/internal/server/grpc"
	"github.com/goph-keeper/goph-keeper/internal/server/service"
	"github.com/goph-keeper/goph-keeper/internal/server/storage/storagetest"
)

func TestAuthHandler_RegisterAndLogin(t *testing.T) {
	store := storagetest.New()
	tokens := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Hour)
	authSvc, err := service.NewAuthService(store, tokens, auth.Argon2Params{
		Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32,
	})
	require.NoError(t, err)
	h := srvgrpc.NewAuthHandler(authSvc)

	resp, err := h.Register(context.Background(), pb.RegisterRequest_builder{
		Login: "alice", Password: "supersecret",
		KdfSalt: []byte("0123456789abcdef"), Verifier: []byte("verifier-blob"),
	}.Build())
	require.NoError(t, err)
	require.NotEmpty(t, resp.GetToken())
	require.Equal(t, []byte("verifier-blob"), resp.GetVerifier())

	// Дубликат → AlreadyExists
	_, err = h.Register(context.Background(), pb.RegisterRequest_builder{
		Login: "alice", Password: "supersecret",
		KdfSalt: []byte("0123456789abcdef"), Verifier: []byte("verifier-blob"),
	}.Build())
	require.Equal(t, codes.AlreadyExists, status.Code(err))

	// Login → ОК и тоже отдаёт verifier обратно.
	resp2, err := h.Login(context.Background(), pb.LoginRequest_builder{Login: "alice", Password: "supersecret"}.Build())
	require.NoError(t, err)
	require.NotEmpty(t, resp2.GetToken())
	require.Equal(t, []byte("verifier-blob"), resp2.GetVerifier())

	// Неверный пароль → Unauthenticated
	_, err = h.Login(context.Background(), pb.LoginRequest_builder{Login: "alice", Password: "x"}.Build())
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	// Несуществующий пользователь → Unauthenticated, без timing-side-channel.
	_, err = h.Login(context.Background(), pb.LoginRequest_builder{Login: "ghost", Password: "x"}.Build())
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVaultHandler_RequiresUserID(t *testing.T) {
	h := srvgrpc.NewVaultHandler(service.NewSecretService(storagetest.New()))
	_, err := h.List(context.Background(), pb.ListRequest_builder{}.Build())
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	_, err = h.Create(context.Background(), pb.CreateRequest_builder{Name: "x", Ciphertext: []byte("y")}.Build())
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	_, err = h.Update(context.Background(), pb.UpdateRequest_builder{Id: "x"}.Build())
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	_, err = h.Delete(context.Background(), pb.DeleteRequest_builder{Id: "x"}.Build())
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	_, err = h.Get(context.Background(), pb.GetRequest_builder{Id: "x"}.Build())
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	_, err = h.Sync(context.Background(), pb.SyncRequest_builder{}.Build())
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

// withUser имитирует AuthInterceptor: создаёт контекст с валидным
// JWT в metadata, прогоняет его через interceptor и возвращает
// получившийся контекст вместе с UserID.
//
// Это проверяет реальный путь через interceptor вместо ручной подмены
// ключа в контексте.
func withUser(uid string) context.Context {
	tokens := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Hour)
	tok, err := tokens.Issue(uid)
	if err != nil {
		panic(err)
	}
	itc := srvgrpc.AuthInterceptor(tokens)
	md := metadata.Pairs("authorization", "Bearer "+tok)
	parent := metadata.NewIncomingContext(context.Background(), md)
	var stored context.Context
	_, _ = itc(parent, nil, &grpc.UnaryServerInfo{FullMethod: "/p.Private/M"},
		func(ctx context.Context, _ any) (any, error) { stored = ctx; return nil, nil })
	return stored
}

func TestVaultHandler_FullFlow(t *testing.T) {
	store := storagetest.New()
	h := srvgrpc.NewVaultHandler(service.NewSecretService(store))
	ctx := withUser("user-1")

	created, err := h.Create(ctx, pb.CreateRequest_builder{
		Kind: pb.SecretKind_SECRET_KIND_TEXT, Name: "n", Ciphertext: []byte("ct"),
	}.Build())
	require.NoError(t, err)
	require.Equal(t, int64(1), created.GetVersion())

	got, err := h.Get(ctx, pb.GetRequest_builder{Id: created.GetId()}.Build())
	require.NoError(t, err)
	require.Equal(t, created.GetId(), got.GetId())

	updated, err := h.Update(ctx, pb.UpdateRequest_builder{
		Id: created.GetId(), Name: "n2", Ciphertext: []byte("ct2"), ExpectedVersion: 1,
	}.Build())
	require.NoError(t, err)
	require.Equal(t, int64(2), updated.GetVersion())

	// Конфликт версии
	_, err = h.Update(ctx, pb.UpdateRequest_builder{
		Id: created.GetId(), Name: "n3", Ciphertext: []byte("ct3"), ExpectedVersion: 1,
	}.Build())
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	list, err := h.List(ctx, pb.ListRequest_builder{}.Build())
	require.NoError(t, err)
	require.Len(t, list.GetSecrets(), 1)

	sync, err := h.Sync(ctx, pb.SyncRequest_builder{}.Build())
	require.NoError(t, err)
	require.NotNil(t, sync.GetServerTime())

	del, err := h.Delete(ctx, pb.DeleteRequest_builder{Id: created.GetId()}.Build())
	require.NoError(t, err)
	require.NotNil(t, del.GetTombstone().GetDeletedAt())

	// NotFound после удаления
	_, err = h.Delete(ctx, pb.DeleteRequest_builder{Id: "ghost"}.Build())
	require.Equal(t, codes.NotFound, status.Code(err))
}

func TestVaultHandler_InvalidArgument(t *testing.T) {
	h := srvgrpc.NewVaultHandler(service.NewSecretService(storagetest.New()))
	ctx := withUser("u")
	_, err := h.Create(ctx, pb.CreateRequest_builder{Name: "", Ciphertext: []byte("y")}.Build())
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}
