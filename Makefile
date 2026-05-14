SHELL := /usr/bin/env bash

# Версия и дата сборки внедряются через -ldflags. Версию берём из git-тега
# (если репозиторий чистый), иначе используем "dev". Дата всегда в UTC.
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILDDATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X github.com/goph-keeper/goph-keeper/pkg/version.Version=$(VERSION) \
	-X github.com/goph-keeper/goph-keeper/pkg/version.Commit=$(COMMIT) \
	-X github.com/goph-keeper/goph-keeper/pkg/version.BuildDate=$(BUILDDATE)

BIN := bin
SERVER := $(BIN)/gophkeeper-server
CLIENT := $(BIN)/gophkeeper

.PHONY: all proto build server client cross test cover lint clean migrate-up docker-up docker-down

all: build

# Перегенерация protobuf-кода. Требует protoc + protoc-gen-go + protoc-gen-go-grpc.
#
# `default_api_level=API_OPAQUE` включает Opaque API: внутренние поля
# сгенерированных message-структур становятся приватными, и весь доступ
# идёт через геттеры/сеттеры/билдеры (см.
# https://go.dev/blog/protobuf-opaque). Это де-факто стандарт для
# protoc-gen-go, мы его держим во всём проекте.
proto:
	protoc \
		--go_out=. --go_opt=module=github.com/goph-keeper/goph-keeper --go_opt=default_api_level=API_OPAQUE \
		--go-grpc_out=. --go-grpc_opt=module=github.com/goph-keeper/goph-keeper \
		--proto_path=api/proto \
		api/proto/gophkeeper/v1/gophkeeper.proto

build: server client

server:
	@mkdir -p $(BIN)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(SERVER) ./cmd/server

client:
	@mkdir -p $(BIN)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(CLIENT) ./cmd/client

# Кросс-сборка клиента под три платформы. Запускать целиком: `make cross`.
cross: cross-linux cross-darwin cross-windows

cross-linux:
	@mkdir -p $(BIN)
	GOOS=linux  GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/gophkeeper-linux-amd64  ./cmd/client
	GOOS=linux  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/gophkeeper-linux-arm64  ./cmd/client

cross-darwin:
	@mkdir -p $(BIN)
	GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/gophkeeper-darwin-amd64 ./cmd/client
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/gophkeeper-darwin-arm64 ./cmd/client

cross-windows:
	@mkdir -p $(BIN)
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/gophkeeper-windows-amd64.exe ./cmd/client

test:
	go test -race ./...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

clean:
	rm -rf $(BIN) coverage.out coverage.html

# Миграции применяются программно — через библиотеку goose, встроенную
# в бинарник сервера (SQL-файлы лежат в
# internal/server/storage/postgres/migrations и встроены через embed.FS).
# Сервер сам прогоняет goose.Up при старте; цель ниже нужна только для
# ручного применения. Откат миграций из бинарника не поддерживаем — это
# делается отдельно через goose CLI с прямым доступом к БД.
migrate-up: server
	GOPHKEEPER_DATABASE_DSN="$$GOPHKEEPER_DATABASE_DSN" $(SERVER) migrate

docker-up:
	docker compose up -d

docker-down:
	docker compose down -v
