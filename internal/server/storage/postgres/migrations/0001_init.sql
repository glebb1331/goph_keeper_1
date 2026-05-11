-- +goose Up
-- Схема GophKeeper: пользователи и зашифрованные секреты.
-- Сервер хранит только непрозрачные шифр-тексты и метаданные синхронизации.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    login         TEXT        NOT NULL UNIQUE,
    password_hash TEXT        NOT NULL,
    kdf_salt      BYTEA       NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS secrets (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind            INT         NOT NULL,
    name            TEXT        NOT NULL,
    ciphertext      BYTEA,
    meta_ciphertext BYTEA,
    version         BIGINT      NOT NULL DEFAULT 1,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS secrets_user_updated_idx
    ON secrets (user_id, updated_at DESC);

-- +goose Down
DROP TABLE IF EXISTS secrets;
DROP TABLE IF EXISTS users;
