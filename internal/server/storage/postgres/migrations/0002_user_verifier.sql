-- +goose Up
-- Колонка users.verifier хранит зашифрованный мастер-паролем sentinel.
-- Клиент использует её, чтобы убедиться в правильности введённого пароля
-- ещё до отправки данных на сервер. NOT NULL DEFAULT '' нужен только
-- ради совместимости со старыми записями, у новых регистраций колонка
-- всегда непустая.
ALTER TABLE users ADD COLUMN verifier BYTEA NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE users DROP COLUMN verifier;
