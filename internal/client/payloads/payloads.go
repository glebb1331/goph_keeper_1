// Пакет payloads описывает структурированные полезные нагрузки секретов.
//
// До отправки на сервер payload сериализуется в JSON и шифруется
// клиентом. Сервер хранит непрозрачные шифр-тексты, поэтому никогда
// не «видит» эти структуры.
package payloads

// Credentials — пара логин/пароль, привязанная к, например, веб-сайту.
type Credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

// Text — произвольный текстовый секрет.
type Text struct {
	Text string `json:"text"`
}

// Binary — произвольный бинарный блоб (base64-кодируется при JSON-сериализации).
type Binary struct {
	Data []byte `json:"data"`
}

// Card — реквизиты банковской карты.
type Card struct {
	Number     string `json:"number"`
	Holder     string `json:"holder"`
	ExpiryDate string `json:"expiry"` // формат MM/YY
	CVV        string `json:"cvv"`
}
