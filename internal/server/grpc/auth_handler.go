package grpc

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/goph-keeper/goph-keeper/internal/proto/gophkeeperpb"
	"github.com/goph-keeper/goph-keeper/internal/server/service"
)

// AuthHandler адаптирует service.AuthService под сгенерированный
// AuthServiceServer.
type AuthHandler struct {
	pb.UnimplementedAuthServiceServer
	svc *service.AuthService
}

// NewAuthHandler возвращает новый обработчик AuthService.
func NewAuthHandler(s *service.AuthService) *AuthHandler { return &AuthHandler{svc: s} }

// Register обрабатывает RPC регистрации.
func (h *AuthHandler) Register(ctx context.Context, req *pb.RegisterRequest) (*pb.AuthResponse, error) {
	res, err := h.svc.Register(ctx, service.RegisterInput{
		Login:    req.GetLogin(),
		Password: req.GetPassword(),
		KDFSalt:  req.GetKdfSalt(),
		Verifier: req.GetVerifier(),
	})
	if err != nil {
		return nil, mapAuthError(err)
	}
	return authResponseFromResult(res), nil
}

// Login обрабатывает RPC логина.
func (h *AuthHandler) Login(ctx context.Context, req *pb.LoginRequest) (*pb.AuthResponse, error) {
	res, err := h.svc.Login(ctx, req.GetLogin(), req.GetPassword())
	if err != nil {
		return nil, mapAuthError(err)
	}
	return authResponseFromResult(res), nil
}

// authResponseFromResult собирает pb.AuthResponse через билдер
// Opaque API. Прямой доступ к полям сгенерированных сообщений
// в Opaque-режиме запрещён, и эта функция держит сборку ответа в одной
// точке, чтобы хендлеры не дублировали один и тот же литерал.
func authResponseFromResult(res *service.AuthResult) *pb.AuthResponse {
	return pb.AuthResponse_builder{
		Token:    res.Token,
		KdfSalt:  res.KDFSalt,
		UserId:   res.UserID,
		Verifier: res.Verifier,
	}.Build()
}

func mapAuthError(err error) error {
	switch {
	case errors.Is(err, service.ErrLoginTaken):
		return status.Error(codes.AlreadyExists, "login already taken")
	case errors.Is(err, service.ErrInvalidCredentials):
		return status.Error(codes.Unauthenticated, "invalid credentials")
	case errors.Is(err, service.ErrInvalidArgument):
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		return status.Error(codes.Internal, "internal error")
	}
}
