# GophKeeper

Менеджер паролей с end-to-end шифрованием на стороне клиента и
zero-knowledge сервером. Клиент-серверный обмен — бинарный gRPC поверх
Protobuf. Реализация дипломной работы по ТЗ Яндекс.Практикум.

## Что внутри

- `cmd/server`, `cmd/client` — точки входа сервера и CLI-клиента;
- `api/proto` — описание протокола (`gophkeeper.v1`);
- `internal/server` — конфигурация, аутентификация, хранилище
  (PostgreSQL), бизнес-логика и gRPC-обработчики;
- `internal/client` — крипто-слой (Argon2id KDF + AES-256-GCM), сессия,
  транспорт и команды cobra;
- `internal/server/storage/postgres/migrations` — SQL-миграции, встроенные
  в бинарник через `embed.FS` и применяемые библиотекой `pressly/goose/v3`;
- `pkg/version` — переменные `Version`/`BuildDate`, заполняемые `-ldflags`.

## Безопасность

- Мастер-пароль никогда не хранится. На клиенте из него и серверной
  KDF-соли (Argon2id) детерминированно выводится 32-байтный AES-ключ.
- Каждый секрет шифруется AES-256-GCM, nonce генерируется на лету и
  пишется в начало шифр-текста. Сервер видит только непрозрачные байты.
- Метаданные (`meta`) тоже шифруются клиентом.
- На сервере хранится отдельный Argon2id-хеш мастер-пароля для
  проверки логина.
- Сессионные токены — JWT HS256, время жизни задаётся
  `GOPHKEEPER_JWT_TTL`.
- Сервер поддерживает TLS (`GOPHKEEPER_TLS_CERT`/`GOPHKEEPER_TLS_KEY`).
  Для разработки клиент по умолчанию подключается без TLS
  (`GOPHKEEPER_INSECURE=true`).

## Сборка

```bash
make build               # сервер и клиент в ./bin
make cross               # клиент под Linux/macOS/Windows (amd64+arm64)
./bin/gophkeeper version # версия и дата сборки
```

`-ldflags` подставляет в бинарник:

- `pkg/version.Version` — git describe или `dev`;
- `pkg/version.BuildDate` — UTC RFC3339.

## Запуск окружения для разработки

```bash
docker compose up -d
export GOPHKEEPER_DATABASE_DSN="postgres://gophkeeper:gophkeeper@localhost:5433/gophkeeper?sslmode=disable"
export GOPHKEEPER_JWT_SECRET="$(openssl rand -base64 48)"
./bin/gophkeeper-server   # миграции применяются автоматически при старте
```

При желании миграции можно прогнать отдельно:

```bash
./bin/gophkeeper-server -migrate       # вверх до последней
./bin/gophkeeper-server -migrate-down  # один шаг вниз
```

## Использование клиента

```bash
./bin/gophkeeper register --login alice
./bin/gophkeeper login    --login alice

./bin/gophkeeper add credentials --name github --login alice --password 's3cret' --meta 'work account'
./bin/gophkeeper add text        --name notes  --file ./notes.txt
./bin/gophkeeper add binary      --name backup --file ./backup.tar.gz
./bin/gophkeeper add card        --name visa   --number '4111 1111 1111 1111' --holder 'ALICE' --expiry 12/30 --cvv 123

./bin/gophkeeper list
./bin/gophkeeper get <id>
./bin/gophkeeper get <id> --out ./restored.tar.gz
./bin/gophkeeper sync --since 2024-01-01T00:00:00Z
./bin/gophkeeper delete <id>
./bin/gophkeeper logout
```

Мастер-пароль запрашивается интерактивно. Для скриптов можно передать
его через переменную `GOPHKEEPER_MASTER`.

## Конфигурация

| Переменная                  | Назначение                                  | По умолчанию           |
| --------------------------- | ------------------------------------------- | ---------------------- |
| `GOPHKEEPER_GRPC_ADDRESS`   | адрес сервера (server only)                 | `:3200`                |
| `GOPHKEEPER_DATABASE_DSN`   | DSN PostgreSQL (server only, обязательная)  | —                      |
| `GOPHKEEPER_JWT_SECRET`     | HMAC-секрет JWT, ≥ 32 байт (обязательная)   | —                      |
| `GOPHKEEPER_JWT_TTL`        | TTL JWT, `time.ParseDuration` или секунды   | `24h`                  |
| `GOPHKEEPER_TLS_CERT/KEY`   | пути к сертификату и ключу (опционально)    | —                      |
| `GOPHKEEPER_SERVER`         | адрес сервера (client only)                 | `localhost:3200`       |
| `GOPHKEEPER_INSECURE`       | отключить TLS клиента                       | `true`                 |
| `GOPHKEEPER_HOME`           | каталог состояния клиента                   | `~/.gophkeeper`        |
| `GOPHKEEPER_MASTER`         | мастер-пароль (для скриптов)                | —                      |

## Тесты

```bash
make test          # go test -race ./...
make cover         # покрытие по пакетам
```

Покрытие на чистом репозитории — выше 70% по всем тестируемым бизнес-пакетам
(`crypto`, `session`, `auth`, `service`, `grpc`, `config`, `transport`,
`payloads`, `version`).

## Протокол

Полное описание — `api/proto/gophkeeper/v1/gophkeeper.proto`. Сервисы:

- `AuthService.Register`, `AuthService.Login` — публичные.
- `VaultService.{Create,Update,Delete,Get,List,Sync}` — требуют JWT в
  metadata-заголовке `authorization: Bearer <token>`.

Соответствие требованиям ТЗ:

- бинарный протокол — gRPC/Protobuf;
- хранилище — PostgreSQL;
- три типа полезной нагрузки + произвольная мета;
- кросс-платформенный CLI (Windows/Linux/macOS);
- команда `version` показывает версию и дату сборки.
