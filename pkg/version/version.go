// Пакет version экспортирует идентификационные сведения о сборке.
//
// Переменные Version, Commit и BuildDate намеренно оставлены
// изменяемыми — они подменяются через "-ldflags -X" в момент сборки.
// В рантайме их следует считать read-only.
package version

// Version — семантическая версия бинарника (или git-describe). В
// сборке без ldflags принимает значение "dev".
var Version = "dev"

// Commit — короткий git SHA коммита, на котором сделана сборка.
// Полезен для воспроизводимости при инцидентах. Без ldflags — "none".
var Commit = "none"

// BuildDate — UTC-метка момента сборки в формате RFC3339. В сборке без
// ldflags принимает значение "unknown".
var BuildDate = "unknown"

// Info возвращает многострочное человекочитаемое описание сборки.
func Info() string {
	return "version: " + Version + "\ncommit:  " + Commit + "\nbuilt:   " + BuildDate
}
