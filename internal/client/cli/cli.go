// Пакет cli собирает CLI-приложение клиента GophKeeper на базе cobra.
//
// Подкоманды лежат в этом же пакете, имена файлов соответствуют
// подкомандам (auth.go, secrets.go и т. п.).
package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/goph-keeper/goph-keeper/internal/client/config"
	"github.com/goph-keeper/goph-keeper/internal/client/session"
	"github.com/goph-keeper/goph-keeper/internal/client/transport"
	"github.com/goph-keeper/goph-keeper/internal/client/vault"
	"github.com/goph-keeper/goph-keeper/pkg/version"
)

// runtimeCtx — общая «коробка» зависимостей, которой пользуются
// все подкоманды. Поля заполняются в pre-run hook корневой команды.
//
// openVault — фабрика реального gRPC-клиента; в тестах её можно
// подменить, чтобы команды cobra работали против фейка.
type runtimeCtx struct {
	defaults  config.Defaults
	server    string
	insecure  bool
	openVault func(ctx context.Context, sess *session.Session, master string) (vault.API, error)
}

// New собирает корневую команду gophkeeper.
//
// При вызове без аргументов печатается help.
func New() *cobra.Command {
	rc := &runtimeCtx{
		openVault: defaultOpenVault,
	}
	root := &cobra.Command{
		Use:           "gophkeeper",
		Short:         "GophKeeper — менеджер паролей с end-to-end шифрованием",
		Long:          "GophKeeper хранит логины, тексты, бинарники и реквизиты карт под мастер-паролем; сервер видит только шифр-текст.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			d, err := config.Resolve()
			if err != nil {
				return err
			}
			rc.defaults = d
			if rc.server == "" {
				rc.server = d.ServerAddress
			}
			if !cmd.Flags().Changed("insecure") {
				rc.insecure = d.Insecure
			}
			return nil
		},
	}
	root.PersistentFlags().StringVar(&rc.server, "server", "", "адрес gRPC-сервера (host:port)")
	root.PersistentFlags().BoolVar(&rc.insecure, "insecure", false, "подключение без TLS (только для разработки)")

	root.AddCommand(newVersionCmd())
	root.AddCommand(newRegisterCmd(rc))
	root.AddCommand(newLoginCmd(rc))
	root.AddCommand(newLogoutCmd(rc))
	root.AddCommand(newAddCmd(rc))
	root.AddCommand(newListCmd(rc))
	root.AddCommand(newGetCmd(rc))
	root.AddCommand(newDeleteCmd(rc))
	root.AddCommand(newSyncCmd(rc))
	return root
}

// newVersionCmd печатает информацию о сборке.
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Показать версию и дату сборки",
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintln(cmd.OutOrStdout(), version.Info())
		},
	}
}

// loadSession считывает текущую сессию и сразу возвращает понятную
// ошибку, если её нет.
func (rc *runtimeCtx) loadSession() (*session.Session, error) {
	s, err := session.Load(rc.defaults.SessionPath)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// dial открывает gRPC-соединение для команд, которым не нужен
// мастер-пароль (login/register/logout). Команды над секретами ходят
// через vaultClient.
func (rc *runtimeCtx) dial(ctx context.Context, sess *session.Session) (*transport.Conn, error) {
	addr := rc.server
	insecureMode := rc.insecure
	tok := ""
	if sess != nil {
		if sess.ServerAddress != "" {
			addr = sess.ServerAddress
		}
		insecureMode = sess.Insecure
		tok = sess.Token
	}
	opts := []transport.Option{}
	if insecureMode {
		opts = append(opts, transport.WithInsecure())
	}
	if tok != "" {
		opts = append(opts, transport.WithToken(tok))
	}
	return transport.Dial(ctx, addr, opts...)
}

// vaultClient объединяет три скучных шага: загрузка сессии, чтение
// мастер-пароля и Open. Возвращает фасад, готовый к шифрованным RPC.
//
// Параметр prompt — куда печатать «Мастер-пароль:»; обычно это
// cmd.OutOrStdout(). Тестам удобнее перехватить через bytes.Buffer.
func (rc *runtimeCtx) vaultClient(ctx context.Context, prompt io.Writer) (vault.API, error) {
	sess, err := rc.loadSession()
	if err != nil {
		return nil, err
	}
	master, err := readMasterPassword(prompt)
	if err != nil {
		return nil, err
	}
	v, err := rc.openVault(ctx, sess, master)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// defaultOpenVault — производственная фабрика API: полный путь
// session → key → dial. Подмена в тестах позволяет вернуть mock.
func defaultOpenVault(ctx context.Context, sess *session.Session, master string) (vault.API, error) {
	return vault.Open(ctx, sess, master)
}

// failf оборачивает форматированное сообщение в error. Ничего не
// печатает напрямую: вывод ошибок — забота cmd/client/main.go.
//
// Сохраняем сигнатуру с printf-подобным API ради краткости вызова
// `return failf("...", err)` в подкомандах.
func failf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}
