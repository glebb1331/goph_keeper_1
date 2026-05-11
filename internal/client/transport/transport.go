// Пакет transport инкапсулирует подключение к gRPC-серверу.
//
// Поверхность пакета — функция Dial и набор функциональных опций
// (WithToken, WithInsecure, WithRPCTimeout, WithTLS). Это даёт
// читаемые вызовы в стиле:
//
//	conn, err := transport.Dial(ctx, addr,
//	    transport.WithToken(tok),
//	    transport.WithRPCTimeout(30*time.Second),
//	)
//
// и упрощает добавление новых опций без слома сигнатуры.
package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	pb "github.com/goph-keeper/goph-keeper/internal/proto/gophkeeperpb"
)

// DefaultRPCTimeout — таймаут на одиночный gRPC-запрос по умолчанию.
const DefaultRPCTimeout = 30 * time.Second

// Conn оборачивает *grpc.ClientConn и stub-ы сгенерированных сервисов.
type Conn struct {
	cc    *grpc.ClientConn
	Auth  pb.AuthServiceClient
	Vault pb.VaultServiceClient
}

// Option настраивает Dial. Используйте предоставленные конструкторы
// (WithToken, WithInsecure, …) — структура options не экспортирована
// намеренно, чтобы клиенты пакета не зависели от её формы.
type Option func(*options)

type options struct {
	token      string
	insecure   bool
	tlsConfig  *tls.Config
	rpcTimeout time.Duration
}

// WithToken добавляет bearer-токен ко всем исходящим RPC.
func WithToken(t string) Option { return func(o *options) { o.token = t } }

// WithInsecure отключает TLS. Используется только для локальной разработки.
func WithInsecure() Option { return func(o *options) { o.insecure = true } }

// WithTLS задаёт пользовательский tls.Config (например, для self-signed
// сертификатов в dev-окружении). Если опция не указана, применяется
// дефолтный config с MinVersion=TLS1.2.
func WithTLS(cfg *tls.Config) Option { return func(o *options) { o.tlsConfig = cfg } }

// WithRPCTimeout задаёт максимальную длительность одного RPC. Если на
// контексте уже стоит deadline, опция не перезаписывает его.
func WithRPCTimeout(d time.Duration) Option { return func(o *options) { o.rpcTimeout = d } }

// Dial устанавливает соединение с сервером.
//
// По умолчанию: TLS включён, таймаут DefaultRPCTimeout, без токена.
// Перебить любой из дефолтов можно опциями.
func Dial(ctx context.Context, addr string, opts ...Option) (*Conn, error) {
	cfg := options{rpcTimeout: DefaultRPCTimeout}
	for _, opt := range opts {
		opt(&cfg)
	}

	dialOpts := []grpc.DialOption{}
	switch {
	case cfg.insecure:
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	case cfg.tlsConfig != nil:
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(credentials.NewTLS(cfg.tlsConfig)))
	default:
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS12,
		})))
	}

	chain := []grpc.UnaryClientInterceptor{}
	if cfg.rpcTimeout > 0 {
		chain = append(chain, timeoutInterceptor(cfg.rpcTimeout))
	}
	if cfg.token != "" {
		chain = append(chain, bearerInterceptor(cfg.token))
	}
	if len(chain) > 0 {
		dialOpts = append(dialOpts, grpc.WithChainUnaryInterceptor(chain...))
	}

	cc, err := grpc.NewClient(addr, dialOpts...)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	return &Conn{cc: cc, Auth: pb.NewAuthServiceClient(cc), Vault: pb.NewVaultServiceClient(cc)}, nil
}

// Close закрывает соединение.
func (c *Conn) Close() error { return c.cc.Close() }

// timeoutInterceptor проставляет deadline исходящему RPC, если на
// родительском контексте deadline-а ещё нет. Это защищает клиент от
// зависания, когда сервер не отвечает, но не мешает вызывающему коду
// при необходимости задавать собственный, более короткий deadline.
func timeoutInterceptor(timeout time.Duration) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

func bearerInterceptor(token string) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}
