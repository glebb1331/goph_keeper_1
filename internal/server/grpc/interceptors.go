// Пакет grpc склеивает сервисный слой с gRPC-сервером: реализует
// серверы из сгенерированных .pb.go и предоставляет цепочку
// unary-interceptor-ов (request-id, logging, recovery, auth).
package grpc

import (
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/goph-keeper/goph-keeper/internal/server/auth"
)

// Имена metadata-заголовков, используемых сервером.
const (
	authMetadataKey      = "authorization"
	requestIDMetadataKey = "x-request-id"
)

type ctxKey string

// ctxUserID — ключ контекста, под которым interceptor кладёт UserID.
const ctxUserID ctxKey = "user_id"

// ctxRequestID — ключ контекста, под которым лежит request-id текущего RPC.
const ctxRequestID ctxKey = "request_id"

// UserIDFromContext извлекает идентификатор пользователя из контекста,
// проставленный AuthInterceptor.
func UserIDFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(ctxUserID).(string)
	return v, ok && v != ""
}

// RequestIDFromContext возвращает request-id, добавленный
// RequestIDInterceptor. Полезен в логах ниже по стеку.
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxRequestID).(string); ok {
		return v
	}
	return ""
}

// RequestIDInterceptor берёт x-request-id из metadata входящего
// запроса; если его нет — генерирует новый. ID кладётся в контекст и
// возвращается клиенту в response-trailer, чтобы оба конца могли
// сослаться на один и тот же RPC в логах.
func RequestIDInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		rid := ""
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			if v := md.Get(requestIDMetadataKey); len(v) > 0 {
				rid = v[0]
			}
		}
		if rid == "" {
			rid = uuid.NewString()
		}
		ctx = context.WithValue(ctx, ctxRequestID, rid)
		_ = grpc.SetHeader(ctx, metadata.Pairs(requestIDMetadataKey, rid))
		return handler(ctx, req)
	}
}

// RecoveryInterceptor ловит panic-и из обработчиков и превращает их в
// codes.Internal. Без него уцелевший runtime panic потащил бы за собой
// весь grpc.Server. Полный стек пишется в лог, наружу мы отдаём
// нейтральное сообщение.
func RecoveryInterceptor(log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if r := recover(); r != nil {
				log.ErrorContext(ctx, "panic in handler",
					slog.String("method", info.FullMethod),
					slog.String("request_id", RequestIDFromContext(ctx)),
					slog.Any("panic", r),
					slog.String("stack", string(debug.Stack())),
				)
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(ctx, req)
	}
}

// LoggingInterceptor пишет одну строку на каждый RPC с методом, кодом
// ответа и длительностью. Стандартный приём наблюдаемости: одна точка
// логирования вместо россыпи log-ов в каждом обработчике.
func LoggingInterceptor(log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := handler(ctx, req)
		st, _ := status.FromError(err)
		log.InfoContext(ctx, "rpc",
			slog.String("method", info.FullMethod),
			slog.String("code", st.Code().String()),
			slog.Duration("took", time.Since(start)),
			slog.String("request_id", RequestIDFromContext(ctx)),
		)
		return resp, err
	}
}

// AuthInterceptor возвращает unary-interceptor, который требует валидный
// JWT для всех методов, кроме явно перечисленных в публичном allow-list.
//
// Публичные методы — это полный путь gRPC ("/gophkeeper.v1.AuthService/Login"),
// которые сравниваются как есть.
func AuthInterceptor(tokens *auth.TokenIssuer, public ...string) grpc.UnaryServerInterceptor {
	allow := make(map[string]struct{}, len(public))
	for _, p := range public {
		allow[p] = struct{}{}
	}
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if _, ok := allow[info.FullMethod]; ok {
			return handler(ctx, req)
		}
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing metadata")
		}
		raw := tokenFromMD(md)
		if raw == "" {
			return nil, status.Error(codes.Unauthenticated, "missing token")
		}
		claims, err := tokens.Parse(raw)
		if err != nil {
			if errors.Is(err, auth.ErrInvalidToken) {
				return nil, status.Error(codes.Unauthenticated, "invalid token")
			}
			return nil, status.Error(codes.Unauthenticated, err.Error())
		}
		ctx = context.WithValue(ctx, ctxUserID, claims.UserID)
		return handler(ctx, req)
	}
}

func tokenFromMD(md metadata.MD) string {
	values := md.Get(authMetadataKey)
	if len(values) == 0 {
		return ""
	}
	v := values[0]
	if strings.HasPrefix(strings.ToLower(v), "bearer ") {
		return strings.TrimSpace(v[len("Bearer "):])
	}
	return strings.TrimSpace(v)
}
