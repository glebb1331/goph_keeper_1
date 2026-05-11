// Пакет config отвечает за расположение клиентского состояния на диске
// и парсинг переменных окружения.
package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// Defaults — значения по умолчанию для CLI.
type Defaults struct {
	// ServerAddress — адрес gRPC-сервера, к которому ходит клиент.
	ServerAddress string
	// Insecure — true, если соединение должно идти без TLS (только для dev).
	Insecure bool
	// SessionPath — путь к файлу с сохранённой сессией.
	SessionPath string
}

// Resolve возвращает Defaults с учётом переменных окружения и стандартного
// расположения каталога $HOME/.gophkeeper.
func Resolve() (Defaults, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Defaults{}, fmt.Errorf("user home: %w", err)
	}
	dir := filepath.Join(home, ".gophkeeper")
	if env := os.Getenv("GOPHKEEPER_HOME"); env != "" {
		dir = env
	}
	d := Defaults{
		ServerAddress: getenv("GOPHKEEPER_SERVER", "localhost:3200"),
		// По умолчанию TLS включён: «менеджер паролей без TLS» — это
		// дыра, выстреливающая ровно в худший момент. Отключение
		// допускается только явным GOPHKEEPER_INSECURE=true либо
		// флагом --insecure для локальной разработки.
		Insecure:    getenv("GOPHKEEPER_INSECURE", "false") == "true",
		SessionPath: filepath.Join(dir, "session.json"),
	}
	return d, nil
}

func getenv(name, def string) string {
	if v, ok := os.LookupEnv(name); ok && v != "" {
		return v
	}
	return def
}
