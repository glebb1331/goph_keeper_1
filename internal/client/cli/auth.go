package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/goph-keeper/goph-keeper/internal/client/crypto"
	"github.com/goph-keeper/goph-keeper/internal/client/session"
	pb "github.com/goph-keeper/goph-keeper/internal/proto/gophkeeperpb"
)

// minPasswordLen — минимальная длина мастер-пароля. Сервер проверяет
// то же значение; клиент дублирует валидацию, чтобы не идти в сеть с
// заведомо плохим вводом.
const minPasswordLen = 8

// newRegisterCmd возвращает команду регистрации пользователя.
//
// Мастер-пароль передаётся серверу в открытом виде по защищённому
// TLS-каналу; сервер сам считает Argon2id-хеш для аутентификации.
// Дополнительно клиент сразу формирует «verifier» — sentinel,
// зашифрованный мастер-паролем; сервер его сохраняет, а клиент потом
// использует для локальной проверки правильности ввода.
func newRegisterCmd(rc *runtimeCtx) *cobra.Command {
	var login string
	cmd := &cobra.Command{
		Use:   "register",
		Short: "Зарегистрировать нового пользователя",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if login == "" {
				return failf("--login обязателен")
			}
			password, err := readPassword(cmd.OutOrStdout(), "Мастер-пароль (>=8 символов): ")
			if err != nil {
				return err
			}
			if len(password) < minPasswordLen {
				return failf("мастер-пароль должен быть не короче %d символов", minPasswordLen)
			}
			confirm, err := readPassword(cmd.OutOrStdout(), "Повторите пароль: ")
			if err != nil {
				return err
			}
			if password != confirm {
				return failf("пароли не совпадают")
			}
			salt, err := crypto.NewSalt()
			if err != nil {
				return err
			}
			key := crypto.DeriveKey(password, salt)
			verifier, err := crypto.MakeVerifier(key)
			if err != nil {
				return failf("создание verifier: %v", err)
			}

			ctx := cmd.Context()
			conn, err := rc.dial(ctx, nil)
			if err != nil {
				return err
			}
			defer conn.Close()
			resp, err := conn.Auth.Register(ctx, pb.RegisterRequest_builder{
				Login:    login,
				Password: password,
				KdfSalt:  salt,
				Verifier: verifier,
			}.Build())
			if err != nil {
				return failf("регистрация не удалась: %v", err)
			}
			s := &session.Session{
				Login:         login,
				UserID:        resp.GetUserId(),
				Token:         resp.GetToken(),
				KDFSalt:       resp.GetKdfSalt(),
				Verifier:      resp.GetVerifier(),
				ServerAddress: rc.server,
				Insecure:      rc.insecure,
			}
			if err := session.Save(rc.defaults.SessionPath, s); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Пользователь создан, сессия сохранена.")
			return nil
		},
	}
	cmd.Flags().StringVar(&login, "login", "", "уникальный логин пользователя")
	return cmd
}

// newLoginCmd возвращает команду входа в существующий аккаунт.
func newLoginCmd(rc *runtimeCtx) *cobra.Command {
	var login string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Войти в существующий аккаунт",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if login == "" {
				return failf("--login обязателен")
			}
			password, err := readPassword(cmd.OutOrStdout(), "Мастер-пароль: ")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			conn, err := rc.dial(ctx, nil)
			if err != nil {
				return err
			}
			defer conn.Close()
			resp, err := conn.Auth.Login(ctx, pb.LoginRequest_builder{Login: login, Password: password}.Build())
			if err != nil {
				return failf("вход не удался: %v", err)
			}

			// Прежде чем считать вход успешным, проверяем sentinel:
			// сервер мог быть подменён или verifier мог рассинхронизироваться,
			// и пользователь должен узнать об этом сразу.
			key := crypto.DeriveKey(password, resp.GetKdfSalt())
			if err := crypto.CheckVerifier(key, resp.GetVerifier()); err != nil {
				return failf("verifier не сошёлся: %v", err)
			}

			s := &session.Session{
				Login:         login,
				UserID:        resp.GetUserId(),
				Token:         resp.GetToken(),
				KDFSalt:       resp.GetKdfSalt(),
				Verifier:      resp.GetVerifier(),
				ServerAddress: rc.server,
				Insecure:      rc.insecure,
			}
			if err := session.Save(rc.defaults.SessionPath, s); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Сессия сохранена.")
			return nil
		},
	}
	cmd.Flags().StringVar(&login, "login", "", "логин пользователя")
	return cmd
}

// newLogoutCmd удаляет файл сессии.
func newLogoutCmd(rc *runtimeCtx) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Удалить сохранённую сессию",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := session.Clear(rc.defaults.SessionPath); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Сессия удалена.")
			return nil
		},
	}
}

// readPassword читает пароль из stdin без эха. Если stdin не TTY
// (например, при pipe-вводе в тестах), возвращается обычная строка
// до конца файла или перевода строки.
func readPassword(out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		raw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(out)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return string(raw), nil
	}
	var s string
	if _, err := fmt.Fscanln(os.Stdin, &s); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return s, nil
}

// readMasterPassword берёт мастер-пароль либо из переменной окружения
// GOPHKEEPER_MASTER (для скриптов и тестов), либо запрашивает у
// пользователя через readPassword.
func readMasterPassword(out io.Writer) (string, error) {
	if pw := os.Getenv("GOPHKEEPER_MASTER"); pw != "" {
		return pw, nil
	}
	pw, err := readPassword(out, "Мастер-пароль: ")
	if err != nil {
		return "", err
	}
	if pw == "" {
		return "", errors.New("пустой мастер-пароль")
	}
	return pw, nil
}
