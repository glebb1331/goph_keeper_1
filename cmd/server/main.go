// Бинарник cmd/server — точка входа сервера GophKeeper.
//
// Подкоманды:
//
//	serve         (default) — поднять gRPC-сервер; миграции прогоняются автоматически
//	migrate                  — применить миграции и выйти
//	migrate-down             — откатить одну миграцию и выйти
//	version                  — напечатать версию/commit/дата сборки
//
// Конфигурация читается из переменных окружения (см. internal/server/config).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/goph-keeper/goph-keeper/internal/server/app"
	"github.com/goph-keeper/goph-keeper/internal/server/config"
	"github.com/goph-keeper/goph-keeper/internal/server/storage/postgres"
	"github.com/goph-keeper/goph-keeper/pkg/version"
)

func main() {
	if err := newRoot().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// newRoot собирает корневую cobra-команду. Команда без аргументов
// эквивалентна `serve`.
func newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "gophkeeper-server",
		Short:         "Сервер менеджера паролей GophKeeper",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runServe(cmd.Context())
		},
	}
	root.AddCommand(newServeCmd())
	root.AddCommand(newMigrateCmd())
	root.AddCommand(newMigrateDownCmd())
	root.AddCommand(newVersionCmd())
	return root
}

func newServeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Поднять gRPC-сервер (миграции применяются автоматически)",
		RunE:  func(cmd *cobra.Command, _ []string) error { return runServe(cmd.Context()) },
	}
}

func newMigrateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Применить миграции и выйти",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			return postgres.Migrate(cmd.Context(), cfg.DatabaseDSN)
		},
	}
}

func newMigrateDownCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate-down",
		Short: "Откатить одну миграцию и выйти",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			return postgres.MigrateDown(cmd.Context(), cfg.DatabaseDSN)
		},
	}
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Показать версию, commit и дату сборки",
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintln(cmd.OutOrStdout(), version.Info())
		},
	}
}

func runServe(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger := newLogger()
	return app.Run(ctx, cfg, logger)
}

// newLogger возвращает структурный slog-логгер с JSON-выводом по
// умолчанию. Уровень регулируется переменной GOPHKEEPER_LOG_LEVEL
// (debug/info/warn/error); неизвестные значения трактуются как info.
func newLogger() *slog.Logger {
	level := slog.LevelInfo
	switch os.Getenv("GOPHKEEPER_LOG_LEVEL") {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}
