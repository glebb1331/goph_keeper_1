// Пакет service содержит бизнес-логику сервера: регистрацию,
// аутентификацию пользователей и операции над секретами.
package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/goph-keeper/goph-keeper/internal/server/auth"
	"github.com/goph-keeper/goph-keeper/internal/server/storage"
)

// Sentinel-ошибки сервисного слоя.
var (
	// ErrLoginTaken — логин уже занят другим пользователем.
	ErrLoginTaken = errors.New("login already taken")
	// ErrInvalidCredentials — пара логин/пароль не подходит ни к одному
	// аккаунту. Намеренно «бедная» формулировка, чтобы не подсказывать
	// атакующему, какая часть пары ошибочна.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrInvalidArgument — некорректный вход (пустой логин, короткий
	// пароль и т. п.).
	ErrInvalidArgument = errors.New("invalid argument")
)

// dummyPassword — фиксированная строка, по которой считается «пустышка»
// для defence-in-depth от timing-side-channel в Login. Содержимое
// безразлично, главное — устойчивость к перебору.
const dummyPassword = "GOPHKEEPER_TIMING_DUMMY"

// AuthService реализует регистрацию и логин.
type AuthService struct {
	users  storage.UserRepository
	tokens *auth.TokenIssuer
	params auth.Argon2Params

	// dummyHash — заранее посчитанный Argon2id-хеш фиксированной
	// строки. Используется в Login, когда пользователя нет: проверка
	// всё равно прогоняется, чтобы время ответа не выдавало
	// существование/отсутствие учётной записи.
	dummyHash string
}

// NewAuthService собирает сервис из репозитория пользователей,
// издателя токенов и параметров Argon2.
//
// Конструктор синхронно считает «dummy»-хеш на тех же параметрах,
// чтобы Login имел стабильное время ответа независимо от того, найден
// пользователь или нет. Если генерация почему-то упала, возвращается
// ошибка — без dummy-хеша timing-protection не работает, и поднимать
// сервис в таком виде небезопасно.
func NewAuthService(u storage.UserRepository, t *auth.TokenIssuer, p auth.Argon2Params) (*AuthService, error) {
	dummy, err := auth.Hash(dummyPassword, p)
	if err != nil {
		return nil, fmt.Errorf("precompute dummy hash: %w", err)
	}
	return &AuthService{users: u, tokens: t, params: p, dummyHash: dummy}, nil
}

// AuthResult — результат успешной регистрации/логина.
type AuthResult struct {
	Token    string
	UserID   string
	KDFSalt  []byte
	Verifier []byte
}

// RegisterInput собирает входные данные регистрации в одну структуру —
// иначе сигнатура Register разрастается до пяти позиционных параметров
// и вызовы становятся хрупкими.
type RegisterInput struct {
	Login    string
	Password string
	KDFSalt  []byte
	Verifier []byte
}

// Register создаёт нового пользователя и сразу возвращает выпущенный токен.
//
// password — открытый мастер-пароль клиента, передан поверх TLS;
// сервер хеширует его Argon2id перед сохранением. Verifier — это
// уже зашифрованный клиентом sentinel-блок, сервер хранит его непрозрачно.
func (s *AuthService) Register(ctx context.Context, in RegisterInput) (*AuthResult, error) {
	login := strings.TrimSpace(strings.ToLower(in.Login))
	if login == "" {
		return nil, fmt.Errorf("%w: empty login", ErrInvalidArgument)
	}
	if len(in.Password) < 8 {
		return nil, fmt.Errorf("%w: password too short", ErrInvalidArgument)
	}
	if len(in.Verifier) == 0 {
		return nil, fmt.Errorf("%w: empty verifier", ErrInvalidArgument)
	}

	salt := in.KDFSalt
	if len(salt) < 16 {
		// Соль ниже минимального порога — генерируем свою. Это
		// защита от случая, когда клиент пропустил шаг генерации.
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, fmt.Errorf("read salt: %w", err)
		}
	}

	hash, err := auth.Hash(in.Password, s.params)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}
	user := &storage.User{
		Login:        login,
		PasswordHash: hash,
		KDFSalt:      salt,
		Verifier:     in.Verifier,
	}
	if err := s.users.CreateUser(ctx, user); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, ErrLoginTaken
		}
		return nil, fmt.Errorf("create user: %w", err)
	}
	tok, err := s.tokens.Issue(user.ID)
	if err != nil {
		return nil, fmt.Errorf("issue token: %w", err)
	}
	return &AuthResult{Token: tok, UserID: user.ID, KDFSalt: user.KDFSalt, Verifier: user.Verifier}, nil
}

// Login проверяет пароль и выпускает токен.
//
// Возвращает ErrInvalidCredentials как для несуществующего пользователя,
// так и для неверного пароля — детали скрываются от клиента. Чтобы
// время ответа не разделяло эти два случая, при отсутствии пользователя
// функция всё равно прогоняет auth.Verify против заранее посчитанного
// dummyHash — без этого Argon2id оставлял бы характерный ~100-мс
// «провал» как сигнал «логина нет».
func (s *AuthService) Login(ctx context.Context, login, password string) (*AuthResult, error) {
	login = strings.TrimSpace(strings.ToLower(login))

	user, lookupErr := s.users.GetUserByLogin(ctx, login)

	switch {
	case errors.Is(lookupErr, storage.ErrNotFound):
		// Несуществующий пользователь: гоним пустышку для выравнивания
		// времени и уходим.
		_ = auth.Verify(password, s.dummyHash)
		return nil, ErrInvalidCredentials
	case lookupErr != nil:
		return nil, fmt.Errorf("lookup user: %w", lookupErr)
	}

	// Пустой логин уже отсеян выше: на пустую строку GetUserByLogin
	// вернёт ErrNotFound. Здесь страхуем только пустой пароль, который
	// в репозиторий не уходит.
	if password == "" {
		_ = auth.Verify(password, s.dummyHash)
		return nil, ErrInvalidCredentials
	}

	if err := auth.Verify(password, user.PasswordHash); err != nil {
		if errors.Is(err, auth.ErrPasswordMismatch) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("verify password: %w", err)
	}
	tok, err := s.tokens.Issue(user.ID)
	if err != nil {
		return nil, fmt.Errorf("issue token: %w", err)
	}
	return &AuthResult{Token: tok, UserID: user.ID, KDFSalt: user.KDFSalt, Verifier: user.Verifier}, nil
}
