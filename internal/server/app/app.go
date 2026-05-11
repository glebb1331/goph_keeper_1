// Пакет app собирает сервер из независимых компонентов и реализует
// graceful-shutdown.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/reflection"

	pb "github.com/goph-keeper/goph-keeper/internal/proto/gophkeeperpb"
	"github.com/goph-keeper/goph-keeper/internal/server/auth"
	"github.com/goph-keeper/goph-keeper/internal/server/config"
	srvgrpc "github.com/goph-keeper/goph-keeper/internal/server/grpc"
	"github.com/goph-keeper/goph-keeper/internal/server/service"
	"github.com/goph-keeper/goph-keeper/internal/server/storage/postgres"
)

// Run поднимает сервер и блокируется до получения SIGINT/SIGTERM.
//
// log — структурный логгер; пробрасывается во все интерсепторы.
// nil-логгер не допускается, чтобы случайно не потерять stack trace
// от RecoveryInterceptor.
func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	if log == nil {
		return errors.New("app: nil logger")
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := postgres.Migrate(ctx, cfg.DatabaseDSN); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}

	store, err := postgres.New(ctx, cfg.DatabaseDSN)
	if err != nil {
		return fmt.Errorf("init storage: %w", err)
	}
	defer store.Close()

	tokens := auth.NewTokenIssuer(cfg.JWTSecret, cfg.JWTTTL)
	authSvc, err := service.NewAuthService(store, tokens, auth.DefaultArgon2Params)
	if err != nil {
		return fmt.Errorf("init auth service: %w", err)
	}
	secretSvc := service.NewSecretService(store)

	publicMethods := []string{
		"/gophkeeper.v1.AuthService/Register",
		"/gophkeeper.v1.AuthService/Login",
		// health/reflection не требуют авторизации.
		"/grpc.health.v1.Health/Check",
		"/grpc.health.v1.Health/Watch",
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
	}

	// Цепочка interceptor-ов выстраивается так, чтобы каждый видел
	// результат последующих: сначала проставляем request-id, затем
	// логируем (видим всё), затем ловим панику (логгер уже работает),
	// и в самом конце — авторизация.
	opts := []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(
			srvgrpc.RequestIDInterceptor(),
			srvgrpc.LoggingInterceptor(log),
			srvgrpc.RecoveryInterceptor(log),
			srvgrpc.AuthInterceptor(tokens, publicMethods...),
		),
		grpc.MaxRecvMsgSize(cfg.MaxRecvMsgBytes),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle: 5 * time.Minute,
			Time:              30 * time.Second,
			Timeout:           20 * time.Second,
		}),
	}
	if cfg.TLSCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("load tls cert: %w", err)
		}
		opts = append(opts, grpc.Creds(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		})))
	}

	srv := grpc.NewServer(opts...)
	pb.RegisterAuthServiceServer(srv, srvgrpc.NewAuthHandler(authSvc))
	pb.RegisterVaultServiceServer(srv, srvgrpc.NewVaultHandler(secretSvc))

	// Health-сервис: пустой service-name == «весь сервер». В compose
	// и k8s-probe этого достаточно.
	healthSrv := health.NewServer()
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(srv, healthSrv)

	// Reflection — для grpcurl/grpcui и удобной отладки. В проде
	// можно отключить, но в учебном/служебном сервисе польза выше
	// потенциального риска.
	reflection.Register(srv)

	listener, err := net.Listen("tcp", cfg.GRPCAddress)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.GRPCAddress, err)
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("grpc server listening", slog.String("address", cfg.GRPCAddress), slog.Bool("tls", cfg.TLSCertFile != ""))
		errCh <- srv.Serve(listener)
	}()

	select {
	case <-ctx.Done():
		log.Info("shutdown signal received")
		// При остановке сначала уводим health в NOT_SERVING — чтобы
		// LB перестал слать новые запросы, — затем GracefulStop.
		healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
		shutdown := make(chan struct{})
		go func() {
			srv.GracefulStop()
			close(shutdown)
		}()
		select {
		case <-shutdown:
			return nil
		case <-time.After(15 * time.Second):
			srv.Stop()
			return errors.New("graceful shutdown timed out")
		}
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("grpc serve: %w", err)
		}
		return nil
	}
}
