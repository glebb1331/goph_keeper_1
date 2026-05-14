package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/goph-keeper/goph-keeper/internal/client/payloads"
	"github.com/goph-keeper/goph-keeper/internal/client/vault"
)

// newAddCmd возвращает родительскую команду `add` с подкомандами по
// типам секретов.
func newAddCmd(rc *runtimeCtx) *cobra.Command {
	cmd := &cobra.Command{Use: "add", Short: "Сохранить новый секрет"}
	cmd.AddCommand(newAddCredentialsCmd(rc))
	cmd.AddCommand(newAddTextCmd(rc))
	cmd.AddCommand(newAddBinaryCmd(rc))
	cmd.AddCommand(newAddCardCmd(rc))
	return cmd
}

func newAddCredentialsCmd(rc *runtimeCtx) *cobra.Command {
	var name, login, meta string
	cmd := &cobra.Command{
		Use:   "credentials",
		Short: "Сохранить пару логин/пароль",
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Пароль не принимаем флагом: значение из --password
			// остаётся в истории shell и в логах процессов. Читаем
			// напрямую из stdin без эха.
			password, err := readPassword(cmd.OutOrStdout(), "Пароль: ")
			if err != nil {
				return err
			}
			if password == "" {
				return failf("пароль не может быть пустым")
			}
			payload, err := json.Marshal(payloads.Credentials{Login: login, Password: password})
			if err != nil {
				return err
			}
			return runCreate(cmd, rc, vault.KindCredentials, name, meta, payload)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "название записи")
	cmd.Flags().StringVar(&login, "login", "", "логин")
	cmd.Flags().StringVar(&meta, "meta", "", "произвольная метка")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("login")
	return cmd
}

func newAddTextCmd(rc *runtimeCtx) *cobra.Command {
	var name, text, file, meta string
	cmd := &cobra.Command{
		Use:   "text",
		Short: "Сохранить произвольный текст",
		RunE: func(cmd *cobra.Command, _ []string) error {
			body := text
			if file != "" {
				b, err := os.ReadFile(file)
				if err != nil {
					return err
				}
				body = string(b)
			}
			if body == "" {
				return failf("укажите --text или --file")
			}
			payload, err := json.Marshal(payloads.Text{Text: body})
			if err != nil {
				return err
			}
			return runCreate(cmd, rc, vault.KindText, name, meta, payload)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "название записи")
	cmd.Flags().StringVar(&text, "text", "", "текст")
	cmd.Flags().StringVar(&file, "file", "", "путь к файлу с текстом")
	cmd.Flags().StringVar(&meta, "meta", "", "произвольная метка")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newAddBinaryCmd(rc *runtimeCtx) *cobra.Command {
	var name, file, meta string
	cmd := &cobra.Command{
		Use:   "binary",
		Short: "Сохранить бинарный файл",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if file == "" {
				return failf("--file обязателен")
			}
			data, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			payload, err := json.Marshal(payloads.Binary{Data: data})
			if err != nil {
				return err
			}
			return runCreate(cmd, rc, vault.KindBinary, name, meta, payload)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "название записи")
	cmd.Flags().StringVar(&file, "file", "", "путь к файлу")
	cmd.Flags().StringVar(&meta, "meta", "", "произвольная метка")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newAddCardCmd(rc *runtimeCtx) *cobra.Command {
	var name, number, holder, expiry, meta string
	cmd := &cobra.Command{
		Use:   "card",
		Short: "Сохранить данные банковской карты",
		RunE: func(cmd *cobra.Command, _ []string) error {
			// CVV — конфиденциальное поле, поэтому читаем из stdin без
			// эха, как и пароль; флагом не передаём, чтобы оно не
			// оседало в истории shell.
			cvv, err := readPassword(cmd.OutOrStdout(), "CVV: ")
			if err != nil {
				return err
			}
			if cvv == "" {
				return failf("CVV не может быть пустым")
			}
			payload, err := json.Marshal(payloads.Card{
				Number: strings.ReplaceAll(number, " ", ""),
				Holder: holder, ExpiryDate: expiry, CVV: cvv,
			})
			if err != nil {
				return err
			}
			return runCreate(cmd, rc, vault.KindCard, name, meta, payload)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "название записи")
	cmd.Flags().StringVar(&number, "number", "", "номер карты")
	cmd.Flags().StringVar(&holder, "holder", "", "держатель")
	cmd.Flags().StringVar(&expiry, "expiry", "", "срок действия MM/YY")
	cmd.Flags().StringVar(&meta, "meta", "", "произвольная метка")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("number")
	return cmd
}

// runCreate — общий хвост add-команд: открыть Vault, отправить Create,
// напечатать результат.
func runCreate(cmd *cobra.Command, rc *runtimeCtx, kind vault.Kind, name, meta string, payload []byte) error {
	v, err := rc.vaultClient(cmd.Context(), cmd.OutOrStdout())
	if err != nil {
		return err
	}
	defer v.Close()
	out, err := v.Create(cmd.Context(), kind, name, meta, payload)
	if err != nil {
		return failf("создание не удалось: %v", err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Создано: %s (%s)\n", out.ID, out.Name)
	return nil
}

// newListCmd выводит список секретов с расшифрованными name/meta.
func newListCmd(rc *runtimeCtx) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Показать все секреты пользователя",
		RunE: func(cmd *cobra.Command, _ []string) error {
			v, err := rc.vaultClient(cmd.Context(), cmd.OutOrStdout())
			if err != nil {
				return err
			}
			defer v.Close()
			items, err := v.List(cmd.Context())
			if err != nil {
				return failf("получение списка не удалось: %v", err)
			}
			if len(items) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "(пусто)")
				return nil
			}
			for _, s := range items {
				fmt.Fprintf(cmd.OutOrStdout(), "%s  %-12s  %-32s  v%d  %s\n",
					s.ID, kindString(s.Kind), truncate(s.Name, 32), s.Version, s.Meta)
			}
			return nil
		},
	}
}

// newGetCmd выводит расшифрованный payload одного секрета.
func newGetCmd(rc *runtimeCtx) *cobra.Command {
	var outFile string
	var reveal bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Показать содержимое секрета",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := rc.vaultClient(cmd.Context(), cmd.OutOrStdout())
			if err != nil {
				return err
			}
			defer v.Close()
			s, payload, err := v.Get(cmd.Context(), args[0])
			if err != nil {
				return failf("получение не удалось: %v", err)
			}
			return printPayload(cmd.OutOrStdout(), s, payload, outFile, reveal)
		},
	}
	cmd.Flags().StringVar(&outFile, "out", "", "файл для вывода (используется для binary)")
	cmd.Flags().BoolVar(&reveal, "reveal", false, "показать секретные поля (пароль, CVV) в открытом виде")
	return cmd
}

// newDeleteCmd помечает секрет удалённым.
func newDeleteCmd(rc *runtimeCtx) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Удалить секрет",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// delete не нуждается в дешифровке, но мы всё равно идём
			// через Vault: единый путь dial+verifier защищает от
			// случая «пытаемся удалить, имея сломанный мастер-пароль»,
			// и держит UX однородным.
			v, err := rc.vaultClient(cmd.Context(), cmd.OutOrStdout())
			if err != nil {
				return err
			}
			defer v.Close()
			if err := v.Delete(cmd.Context(), args[0]); err != nil {
				return failf("удаление не удалось: %v", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Удалено.")
			return nil
		},
	}
}

// newSyncCmd выполняет инкрементальный pull всех изменений.
func newSyncCmd(rc *runtimeCtx) *cobra.Command {
	var since string
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Получить все изменения с сервера",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var sinceT time.Time
			if since != "" {
				t, err := time.Parse(time.RFC3339, since)
				if err != nil {
					return failf("--since должен быть RFC3339")
				}
				sinceT = t
			}
			v, err := rc.vaultClient(cmd.Context(), cmd.OutOrStdout())
			if err != nil {
				return err
			}
			defer v.Close()
			res, err := v.Sync(cmd.Context(), sinceT)
			if err != nil {
				return failf("синхронизация не удалась: %v", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Получено записей: %d (server time: %s)\n",
				len(res.Items), res.ServerTime.Format(time.RFC3339))
			for _, s := range res.Items {
				flag := "live"
				if s.DeletedAt != nil {
					flag = "tombstone"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "  %s  %-12s  v%d  %s\n", s.ID, kindString(s.Kind), s.Version, flag)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&since, "since", "", "RFC3339-метка последней синхронизации")
	return cmd
}

// printPayload форматирует расшифрованный payload по типу секрета.
//
// По умолчанию конфиденциальные поля (password, CVV) маскируются —
// чтобы они не оседали в скроллбэке терминала, в логах и в записях
// `script`. С флагом --reveal значение выводится в открытом виде:
// иногда нужно скопировать пароль или продиктовать CVV, и пользователь
// должен явно об этом попросить.
func printPayload(out io.Writer, s vault.Secret, payload []byte, outFile string, reveal bool) error {
	switch s.Kind {
	case vault.KindCredentials:
		var c payloads.Credentials
		if err := json.Unmarshal(payload, &c); err != nil {
			return err
		}
		fmt.Fprintf(out, "name:     %s\nlogin:    %s\npassword: %s\nmeta:     %s\n",
			s.Name, c.Login, maskSecret(c.Password, reveal), s.Meta)
	case vault.KindText:
		var t payloads.Text
		if err := json.Unmarshal(payload, &t); err != nil {
			return err
		}
		fmt.Fprintf(out, "name: %s\nmeta: %s\n---\n%s\n", s.Name, s.Meta, t.Text)
	case vault.KindBinary:
		var b payloads.Binary
		if err := json.Unmarshal(payload, &b); err != nil {
			return err
		}
		if outFile == "" {
			fmt.Fprintf(out, "name: %s\nbytes: %d\nmeta: %s\n(используйте --out FILE для записи)\n", s.Name, len(b.Data), s.Meta)
			return nil
		}
		if err := os.WriteFile(outFile, b.Data, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(out, "Записано %d байт в %s\n", len(b.Data), outFile)
	case vault.KindCard:
		var c payloads.Card
		if err := json.Unmarshal(payload, &c); err != nil {
			return err
		}
		fmt.Fprintf(out, "name:    %s\nnumber:  %s\nholder:  %s\nexpiry:  %s\ncvv:     %s\nmeta:    %s\n",
			s.Name, c.Number, c.Holder, c.ExpiryDate, maskSecret(c.CVV, reveal), s.Meta)
	default:
		return fmt.Errorf("неизвестный тип секрета: %v", s.Kind)
	}
	return nil
}

// maskSecret возвращает оригинальное значение под флагом reveal, иначе —
// плейсхолдер "********" (либо пустую строку, если поле и так пустое).
func maskSecret(v string, reveal bool) string {
	if reveal {
		return v
	}
	if v == "" {
		return ""
	}
	return "********"
}

func kindString(k vault.Kind) string {
	switch k {
	case vault.KindCredentials:
		return "credentials"
	case vault.KindText:
		return "text"
	case vault.KindBinary:
		return "binary"
	case vault.KindCard:
		return "card"
	default:
		return "unknown"
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
