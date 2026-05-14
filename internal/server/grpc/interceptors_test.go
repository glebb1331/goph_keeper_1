package grpc_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	gprc "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/goph-keeper/goph-keeper/internal/server/auth"
	srvgrpc "github.com/goph-keeper/goph-keeper/internal/server/grpc"
)

func TestAuthInterceptor_PublicMethodSkipsAuth(t *testing.T) {
	tokens := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Hour)
	itc := srvgrpc.AuthInterceptor(tokens, "/p.Public/Method")
	called := false
	_, err := itc(context.Background(), nil, &gprc.UnaryServerInfo{FullMethod: "/p.Public/Method"},
		func(ctx context.Context, req any) (any, error) { called = true; return "ok", nil })
	require.NoError(t, err)
	require.True(t, called)
}

func TestAuthInterceptor_RejectsMissingToken(t *testing.T) {
	tokens := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Hour)
	itc := srvgrpc.AuthInterceptor(tokens)
	_, err := itc(context.Background(), nil, &gprc.UnaryServerInfo{FullMethod: "/p.Private/Method"},
		func(ctx context.Context, req any) (any, error) { return nil, nil })
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestAuthInterceptor_AcceptsValidToken(t *testing.T) {
	tokens := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Hour)
	itc := srvgrpc.AuthInterceptor(tokens)
	tok, err := tokens.Issue("user-42")
	require.NoError(t, err)
	md := metadata.Pairs("authorization", "Bearer "+tok)
	ctx := metadata.NewIncomingContext(context.Background(), md)
	var gotUID string
	_, err = itc(ctx, nil, &gprc.UnaryServerInfo{FullMethod: "/p.Private/Method"},
		func(ctx context.Context, req any) (any, error) {
			uid, _ := srvgrpc.UserIDFromContext(ctx)
			gotUID = uid
			return nil, nil
		})
	require.NoError(t, err)
	require.Equal(t, "user-42", gotUID)
}

func TestAuthInterceptor_RejectsInvalidToken(t *testing.T) {
	tokens := auth.NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Hour)
	itc := srvgrpc.AuthInterceptor(tokens)
	md := metadata.Pairs("authorization", "Bearer not-a-jwt")
	ctx := metadata.NewIncomingContext(context.Background(), md)
	_, err := itc(ctx, nil, &gprc.UnaryServerInfo{FullMethod: "/p.Private/Method"},
		func(ctx context.Context, req any) (any, error) { return nil, nil })
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}
