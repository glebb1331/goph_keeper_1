// Пакет config загружает и валидирует конфигурацию сервера.
//
// Все настройки читаются из переменных окружения. Поверхность пакета
// сознательно держится узкой: чем тоньше конфигурация security-чувствительного
// сервиса, тем меньше шансов развернуть её неправильно.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

// Config содержит итоговую runtime-конфигурацию сервера GophKeeper.
type Config struct {
	// GRPCAddress — адрес, на котором поднимается gRPC-сервер (например, ":3200").
	GRPCAddress string
	// DatabaseDSN — libpq-подобная строка подключения к PostgreSQL.
	DatabaseDSN string
	// JWTSecret — HMAC-секрет для подписи выдаваемых JWT. Должен быть не
	// меньше 32 байт; более короткие значения отклоняются.
	JWTSecret []byte
	// JWTTTL — время жизни выдаваемых токенов.
	JWTTTL time.Duration
	// TLSCertFile / TLSKeyFile включают TLS, если оба заданы.
	TLSCertFile string
	TLSKeyFile  string
	// MaxRecvMsgBytes — верхняя граница размера одного gRPC-сообщения.
	// Защищает сервер от OOM при попытке прислать огромный
	// «бинарный» секрет.
	MaxRecvMsgBytes int
}

// Load читает конфигурацию из окружения и валидирует её.
//
// Распознаются переменные:
//
//	GOPHKEEPER_GRPC_ADDRESS  по умолчанию ":3200"
//	GOPHKEEPER_DATABASE_DSN  обязательная
//	GOPHKEEPER_JWT_SECRET    обязательная, >= 32 байт
//	GOPHKEEPER_JWT_TTL       по умолчанию "24h", синтаксис time.ParseDuration
//	GOPHKEEPER_TLS_CERT      опциональный путь к PEM-сертификату
//	GOPHKEEPER_TLS_KEY       опциональный путь к PEM-ключу
func Load() (*Config, error) {
	cfg := &Config{
		GRPCAddress: getenv("GOPHKEEPER_GRPC_ADDRESS", ":3200"),
		DatabaseDSN: os.Getenv("GOPHKEEPER_DATABASE_DSN"),
		TLSCertFile: os.Getenv("GOPHKEEPER_TLS_CERT"),
		TLSKeyFile:  os.Getenv("GOPHKEEPER_TLS_KEY"),
	}
	if cfg.DatabaseDSN == "" {
		return nil, errors.New("GOPHKEEPER_DATABASE_DSN is required")
	}
	secret := os.Getenv("GOPHKEEPER_JWT_SECRET")
	if len(secret) < 32 {
		return nil, fmt.Errorf("GOPHKEEPER_JWT_SECRET must be at least 32 bytes, got %d", len(secret))
	}
	cfg.JWTSecret = []byte(secret)

	ttl, err := parseDuration(getenv("GOPHKEEPER_JWT_TTL", "24h"))
	if err != nil {
		return nil, fmt.Errorf("invalid GOPHKEEPER_JWT_TTL: %w", err)
	}
	cfg.JWTTTL = ttl

	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		return nil, errors.New("GOPHKEEPER_TLS_CERT and GOPHKEEPER_TLS_KEY must be set together")
	}

	const defaultMaxRecv = 16 << 20 // 16 МиБ — с запасом на «бинарные» секреты
	maxRecv := defaultMaxRecv
	if v := os.Getenv("GOPHKEEPER_MAX_MSG_BYTES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid GOPHKEEPER_MAX_MSG_BYTES: %q", v)
		}
		maxRecv = n
	}
	cfg.MaxRecvMsgBytes = maxRecv

	return cfg, nil
}

func getenv(name, def string) string {
	if v, ok := os.LookupEnv(name); ok && v != "" {
		return v
	}
	return def
}

func parseDuration(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	return 0, fmt.Errorf("cannot parse duration %q", s)
}
