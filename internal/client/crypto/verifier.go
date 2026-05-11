package crypto

import (
	"bytes"
	"errors"
)

// verifierPlaintext — фиксированный sentinel, который клиент шифрует
// при регистрации. Расшифровывая его при логине, клиент убеждается,
// что введён правильный мастер-пароль ещё до сетевых вызовов.
//
// Менять значение нельзя: ранее зарегистрированные пользователи имеют
// в БД verifier, шифрованный именно этой строкой.
var verifierPlaintext = []byte("GOPHKEEPER_VERIFIER_V1")

// ErrVerifierMismatch — расшифровка sentinel-а не удалась или вернула
// не то значение. Это означает либо опечатку в мастер-пароле, либо
// порчу/подмену verifier-а.
var ErrVerifierMismatch = errors.New("неверный мастер-пароль")

// MakeVerifier шифрует фиксированный sentinel ключом key, чтобы
// получившийся blob можно было сохранить рядом с пользователем.
func MakeVerifier(key []byte) ([]byte, error) {
	return Encrypt(key, verifierPlaintext)
}

// CheckVerifier проверяет, что blob расшифровывается ключом key и
// содержит ожидаемый sentinel. Возвращает ErrVerifierMismatch на любом
// негативном исходе — детальная ошибка скрывается, потому что для
// пользователя различие между «битый файл сессии» и «не тот пароль»
// неважно: оба требуют login заново.
func CheckVerifier(key, blob []byte) error {
	if len(blob) == 0 {
		return ErrVerifierMismatch
	}
	pt, err := Decrypt(key, blob)
	if err != nil {
		return ErrVerifierMismatch
	}
	if !bytes.Equal(pt, verifierPlaintext) {
		return ErrVerifierMismatch
	}
	return nil
}
