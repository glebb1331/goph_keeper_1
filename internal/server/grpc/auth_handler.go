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
	return &pb.AuthResponse{Token: res.Token, KdfSalt: res.KDFSalt, UserId: res.UserID, Verifier: res.Verifier}, nil
}

// Login обрабатывает RPC логина.
func (h *AuthHandler) Login(ctx context.Context, req *pb.LoginRequest) (*pb.AuthResponse, error) {
	res, err := h.svc.Login(ctx, req.GetLogin(), req.GetPassword())
	if err != nil {
		return nil, mapAuthError(err)
	}
	return &pb.AuthResponse{Token: res.Token, KdfSalt: res.KDFSalt, UserId: res.UserID, Verifier: res.Verifier}, nil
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
