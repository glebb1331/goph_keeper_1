// Бинарник cmd/client — CLI-клиент GophKeeper.
//
// Собирается под Linux, macOS и Windows одной командой `go build`.
// Подкоманда `version` печатает версию и дату сборки, заданные через
// -ldflags.
package main

import (
	"fmt"
	"os"

	"github.com/goph-keeper/goph-keeper/internal/client/cli"
)

func main() {
	root := cli.New()
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
