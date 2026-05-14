package transport_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/goph-keeper/goph-keeper/internal/client/transport"
	pb "github.com/goph-keeper/goph-keeper/internal/proto/gophkeeperpb"
)

// echoAuthServer возвращает в AuthResponse полученный из metadata токен в
// поле Token, чтобы проверить, что bearerInterceptor добавил его в исходящий
// запрос.
type echoAuthServer struct {
	pb.UnimplementedAuthServiceServer
}

func (s *echoAuthServer) Login(ctx context.Context, _ *pb.LoginRequest) (*pb.AuthResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	tok := ""
	if v := md.Get("authorization"); len(v) > 0 {
		tok = v[0]
	}
	return pb.AuthResponse_builder{Token: tok}.Build(), nil
}

// hangServer никогда не отвечает на Login — нужен для проверки, что
// клиент ловит таймаут.
type hangServer struct {
	pb.UnimplementedAuthServiceServer
}

func (s *hangServer) Login(ctx context.Context, _ *pb.LoginRequest) (*pb.AuthResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func startEcho(t *testing.T) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterAuthServiceServer(srv, &echoAuthServer{})
	go srv.Serve(listener) //nolint:errcheck
	return listener.Addr().String(), srv.Stop
}

func TestDial_AppendsBearerToken(t *testing.T) {
	addr, stop := startEcho(t)
	defer stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := transport.Dial(ctx, addr,
		transport.WithToken("abc.def.ghi"),
		transport.WithInsecure(),
	)
	require.NoError(t, err)
	defer conn.Close()

	resp, err := conn.Auth.Login(ctx, pb.LoginRequest_builder{Login: "x", Password: "y"}.Build())
	require.NoError(t, err)
	require.Equal(t, "Bearer abc.def.ghi", resp.GetToken())
}

func TestDial_NoTokenStillWorks(t *testing.T) {
	addr, stop := startEcho(t)
	defer stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := transport.Dial(ctx, addr, transport.WithInsecure())
	require.NoError(t, err)
	defer conn.Close()
	resp, err := conn.Auth.Login(ctx, pb.LoginRequest_builder{}.Build())
	require.NoError(t, err)
	require.Empty(t, resp.GetToken())
}

// TestDial_TimeoutInterceptor — повисший сервер должен закончиться
// DeadlineExceeded, а не висеть бесконечно.
func TestDial_TimeoutInterceptor(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterAuthServiceServer(srv, &hangServer{})
	go srv.Serve(listener) //nolint:errcheck
	defer srv.Stop()

	conn, err := transport.Dial(context.Background(), listener.Addr().String(),
		transport.WithInsecure(),
		transport.WithRPCTimeout(150*time.Millisecond),
	)
	require.NoError(t, err)
	defer conn.Close()

	start := time.Now()
	_, err = conn.Auth.Login(context.Background(), pb.LoginRequest_builder{}.Build())
	elapsed := time.Since(start)
	require.Equal(t, codes.DeadlineExceeded, status.Code(err))
	require.Less(t, elapsed, 2*time.Second, "interceptor должен оборвать запрос быстро")
}

// TestDial_RespectsParentDeadline — если у вызывающего уже есть
// deadline, interceptor не должен его перезаписывать большим.
func TestDial_RespectsParentDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterAuthServiceServer(srv, &hangServer{})
	go srv.Serve(listener) //nolint:errcheck
	defer srv.Stop()

	conn, err := transport.Dial(context.Background(), listener.Addr().String(),
		transport.WithInsecure(),
		transport.WithRPCTimeout(10*time.Second),
	)
	require.NoError(t, err)
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = conn.Auth.Login(ctx, pb.LoginRequest_builder{}.Build())
	elapsed := time.Since(start)
	require.Equal(t, codes.DeadlineExceeded, status.Code(err))
	require.Less(t, elapsed, 1*time.Second)
}
