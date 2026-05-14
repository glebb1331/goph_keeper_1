package grpc

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/goph-keeper/goph-keeper/internal/proto/gophkeeperpb"
	"github.com/goph-keeper/goph-keeper/internal/server/service"
	"github.com/goph-keeper/goph-keeper/internal/server/storage"
)

// VaultHandler — адаптер service.SecretService под VaultServiceServer.
type VaultHandler struct {
	pb.UnimplementedVaultServiceServer
	svc *service.SecretService
}

// NewVaultHandler собирает обработчик хранилища секретов.
func NewVaultHandler(s *service.SecretService) *VaultHandler { return &VaultHandler{svc: s} }

func (h *VaultHandler) Create(ctx context.Context, req *pb.CreateRequest) (*pb.Secret, error) {
	uid, ok := UserIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing user id")
	}
	out, err := h.svc.Create(ctx, uid, service.CreateInput{
		Kind:           int32(req.GetKind()),
		Name:           req.GetName(),
		Ciphertext:     req.GetCiphertext(),
		MetaCiphertext: req.GetMetaCiphertext(),
	})
	if err != nil {
		return nil, mapSecretError(err)
	}
	return secretToProto(out), nil
}

func (h *VaultHandler) Update(ctx context.Context, req *pb.UpdateRequest) (*pb.Secret, error) {
	uid, ok := UserIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing user id")
	}
	out, err := h.svc.Update(ctx, uid, service.UpdateInput{
		ID:              req.GetId(),
		Name:            req.GetName(),
		Ciphertext:      req.GetCiphertext(),
		MetaCiphertext:  req.GetMetaCiphertext(),
		ExpectedVersion: req.GetExpectedVersion(),
	})
	if err != nil {
		return nil, mapSecretError(err)
	}
	return secretToProto(out), nil
}

func (h *VaultHandler) Delete(ctx context.Context, req *pb.DeleteRequest) (*pb.DeleteResponse, error) {
	uid, ok := UserIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing user id")
	}
	out, err := h.svc.Delete(ctx, uid, req.GetId())
	if err != nil {
		return nil, mapSecretError(err)
	}
	return pb.DeleteResponse_builder{Tombstone: secretToProto(out)}.Build(), nil
}

func (h *VaultHandler) Get(ctx context.Context, req *pb.GetRequest) (*pb.Secret, error) {
	uid, ok := UserIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing user id")
	}
	out, err := h.svc.Get(ctx, uid, req.GetId())
	if err != nil {
		return nil, mapSecretError(err)
	}
	return secretToProto(out), nil
}

func (h *VaultHandler) List(ctx context.Context, _ *pb.ListRequest) (*pb.ListResponse, error) {
	uid, ok := UserIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing user id")
	}
	// Отсечку времени фиксируем ДО запроса в БД: клиент потом передаст
	// её в Sync.Since. Если бы мы брали time.Now() уже после возврата
	// списка, любые записи, появившиеся между чтением и фиксацией времени,
	// «выпали» бы из следующего инкрементального ответа.
	serverTime := time.Now().UTC()
	out, err := h.svc.List(ctx, uid)
	if err != nil {
		return nil, mapSecretError(err)
	}
	secrets := make([]*pb.Secret, 0, len(out))
	for _, s := range out {
		secrets = append(secrets, secretToProto(s))
	}
	return pb.ListResponse_builder{
		Secrets:    secrets,
		ServerTime: timestamppb.New(serverTime),
	}.Build(), nil
}

func (h *VaultHandler) Sync(ctx context.Context, req *pb.SyncRequest) (*pb.SyncResponse, error) {
	uid, ok := UserIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing user id")
	}
	since := time.Time{}
	if req.GetSince() != nil {
		since = req.GetSince().AsTime()
	}
	// См. List: отсечку фиксируем до запроса, чтобы не терять записи,
	// добавленные между ChangedSince и формированием ответа.
	serverTime := time.Now().UTC()
	out, err := h.svc.ChangedSince(ctx, uid, since)
	if err != nil {
		return nil, mapSecretError(err)
	}
	secrets := make([]*pb.Secret, 0, len(out))
	for _, s := range out {
		secrets = append(secrets, secretToProto(s))
	}
	return pb.SyncResponse_builder{
		Secrets:    secrets,
		ServerTime: timestamppb.New(serverTime),
	}.Build(), nil
}

func mapSecretError(err error) error {
	switch {
	case errors.Is(err, service.ErrSecretNotFound):
		return status.Error(codes.NotFound, "secret not found")
	case errors.Is(err, service.ErrVersionConflict):
		return status.Error(codes.FailedPrecondition, "version conflict")
	case errors.Is(err, service.ErrInvalidArgument):
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		return status.Error(codes.Internal, "internal error")
	}
}

func secretToProto(s *storage.Secret) *pb.Secret {
	b := pb.Secret_builder{
		Id:             s.ID,
		Kind:           pb.SecretKind(s.Kind),
		Name:           s.Name,
		Ciphertext:     s.Ciphertext,
		MetaCiphertext: s.MetaCiphertext,
		Version:        s.Version,
		UpdatedAt:      timestamppb.New(s.UpdatedAt),
	}
	if s.DeletedAt != nil {
		b.DeletedAt = timestamppb.New(*s.DeletedAt)
	}
	return b.Build()
}
