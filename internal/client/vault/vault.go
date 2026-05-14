// Пакет vault — клиентский фасад над gRPC-сервисом VaultService.
//
// Назначение пакета — собрать в одной точке всё, что разбросано по
// CLI-командам: открытие соединения, расшифровка ключа из мастер-пароля,
// шифровка/дешифровка ciphertext-ов и метаданных. Команды получают
// API-интерфейс и оперируют доменными типами (Secret), не зная про
// proto и про крипто-слой.
//
// Это даёт два эффекта: команды cobra становятся короче (5–10 строк
// вместо 25), и появляется естественная точка подмены реализации в
// тестах через интерфейс API.
package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/goph-keeper/goph-keeper/internal/client/crypto"
	"github.com/goph-keeper/goph-keeper/internal/client/session"
	"github.com/goph-keeper/goph-keeper/internal/client/transport"
	pb "github.com/goph-keeper/goph-keeper/internal/proto/gophkeeperpb"
)

// Kind — тип секрета. Алиас на proto-enum, чтобы остальные пакеты
// клиента не тянули зависимость на сгенерированный код напрямую.
type Kind = pb.SecretKind

// Константы Kind* реэкспортированы для удобства вызывающего кода.
const (
	KindCredentials = pb.SecretKind_SECRET_KIND_CREDENTIALS
	KindText        = pb.SecretKind_SECRET_KIND_TEXT
	KindBinary      = pb.SecretKind_SECRET_KIND_BINARY
	KindCard        = pb.SecretKind_SECRET_KIND_CARD
)

// Secret — доменное представление секрета на стороне клиента.
// В отличие от pb.Secret, поля Meta и Payload здесь уже расшифрованы.
type Secret struct {
	ID        string
	Kind      Kind
	Name      string
	Meta      string
	Version   int64
	UpdatedAt time.Time
	DeletedAt *time.Time
}

// SyncResult — результат инкрементальной синхронизации.
type SyncResult struct {
	ServerTime time.Time
	Items      []Secret
}

// API — публичный интерфейс vault-клиента.
//
// Существование интерфейса в этом пакете оправдано: тесты
// CLI-команд могут передать собственную реализацию, не запуская gRPC.
type API interface {
	Create(ctx context.Context, kind Kind, name, meta string, payload []byte) (Secret, error)
	List(ctx context.Context) ([]Secret, error)
	Get(ctx context.Context, id string) (Secret, []byte, error)
	Delete(ctx context.Context, id string) error
	Sync(ctx context.Context, since time.Time) (SyncResult, error)
	Close() error
}

// Client — продакшн-реализация API: работает поверх transport.Conn и
// шифрует payload-ы ключом, выведенным из мастер-пароля.
type Client struct {
	conn *transport.Conn
	key  []byte
}

// Open открывает соединение, проверяет sentinel-verifier и возвращает
// готовый к работе Client.
//
// Если verifier не сходится — подключение к серверу не открывается и
// ошибка возвращается до сетевых вызовов; это защищает пользователя
// от случая «опечатался в пароле и перезаписал чужие секреты».
func Open(ctx context.Context, sess *session.Session, masterPassword string, dialOpts ...transport.Option) (*Client, error) {
	if sess == nil {
		return nil, errors.New("vault: nil session")
	}
	if masterPassword == "" {
		return nil, errors.New("vault: empty master password")
	}
	key := crypto.DeriveKey(masterPassword, sess.KDFSalt)
	if err := crypto.CheckVerifier(key, sess.Verifier); err != nil {
		return nil, err
	}
	opts := append([]transport.Option{}, dialOpts...)
	if sess.Token != "" {
		opts = append(opts, transport.WithToken(sess.Token))
	}
	if sess.Insecure {
		opts = append(opts, transport.WithInsecure())
	}
	conn, err := transport.Dial(ctx, addrOrFallback(sess), opts...)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, key: key}, nil
}

// Close закрывает gRPC-соединение.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Create шифрует payload и meta, отправляет Create RPC и возвращает
// серверный envelope в виде Secret (без payload — payload в этом
// потоке известен вызывающему).
func (c *Client) Create(ctx context.Context, kind Kind, name, meta string, payload []byte) (Secret, error) {
	ct, err := crypto.Encrypt(c.key, payload)
	if err != nil {
		return Secret{}, fmt.Errorf("encrypt payload: %w", err)
	}
	var metaCT []byte
	if meta != "" {
		metaCT, err = crypto.Encrypt(c.key, []byte(meta))
		if err != nil {
			return Secret{}, fmt.Errorf("encrypt meta: %w", err)
		}
	}
	resp, err := c.conn.Vault.Create(ctx, pb.CreateRequest_builder{
		Kind: kind, Name: name, Ciphertext: ct, MetaCiphertext: metaCT,
	}.Build())
	if err != nil {
		return Secret{}, err
	}
	return c.toDomain(resp)
}

// List возвращает все живые секреты пользователя с расшифрованными
// меткой meta. Сам payload остаётся зашифрованным до отдельного Get.
func (c *Client) List(ctx context.Context) ([]Secret, error) {
	resp, err := c.conn.Vault.List(ctx, pb.ListRequest_builder{}.Build())
	if err != nil {
		return nil, err
	}
	out := make([]Secret, 0, len(resp.GetSecrets()))
	for _, s := range resp.GetSecrets() {
		sec, err := c.toDomain(s)
		if err != nil {
			return nil, fmt.Errorf("decode secret %s: %w", s.GetId(), err)
		}
		out = append(out, sec)
	}
	return out, nil
}

// Get возвращает доменный Secret и расшифрованный payload.
func (c *Client) Get(ctx context.Context, id string) (Secret, []byte, error) {
	resp, err := c.conn.Vault.Get(ctx, pb.GetRequest_builder{Id: id}.Build())
	if err != nil {
		return Secret{}, nil, err
	}
	pt, err := crypto.Decrypt(c.key, resp.GetCiphertext())
	if err != nil {
		return Secret{}, nil, fmt.Errorf("decrypt payload: %w", err)
	}
	sec, err := c.toDomain(resp)
	if err != nil {
		return Secret{}, nil, err
	}
	return sec, pt, nil
}

// Delete помечает секрет удалённым.
func (c *Client) Delete(ctx context.Context, id string) error {
	_, err := c.conn.Vault.Delete(ctx, pb.DeleteRequest_builder{Id: id}.Build())
	return err
}

// Sync возвращает все изменения с момента since (включая tombstone).
func (c *Client) Sync(ctx context.Context, since time.Time) (SyncResult, error) {
	rb := pb.SyncRequest_builder{}
	if !since.IsZero() {
		rb.Since = timestamppb.New(since)
	}
	resp, err := c.conn.Vault.Sync(ctx, rb.Build())
	if err != nil {
		return SyncResult{}, err
	}
	out := SyncResult{
		ServerTime: resp.GetServerTime().AsTime(),
		Items:      make([]Secret, 0, len(resp.GetSecrets())),
	}
	for _, s := range resp.GetSecrets() {
		sec, err := c.toDomain(s)
		if err != nil {
			return SyncResult{}, fmt.Errorf("decode secret %s: %w", s.GetId(), err)
		}
		out.Items = append(out.Items, sec)
	}
	return out, nil
}

// Decode распарсивает payload-байты в указатель на структуру v
// (json.Unmarshal). Вынесено как метод фасада, чтобы вызывающий код
// не импортировал encoding/json только ради одной строчки.
func (c *Client) Decode(payload []byte, v any) error {
	return json.Unmarshal(payload, v)
}

// Encode сериализует v в JSON. Симметрично Decode.
func (c *Client) Encode(v any) ([]byte, error) {
	return json.Marshal(v)
}

// toDomain переводит pb.Secret в Secret, попутно расшифровывая meta.
// Если meta-блок битый или ключ не подходит — возвращает ошибку:
// раньше она глоталась молча, и пользователь видел пустую метку в
// ситуации, которая на самом деле сигнализирует о повреждении данных
// или подмене ключа. Лучше явно отказать, чем тихо терять данные.
func (c *Client) toDomain(s *pb.Secret) (Secret, error) {
	out := Secret{
		ID:        s.GetId(),
		Kind:      s.GetKind(),
		Name:      s.GetName(),
		Version:   s.GetVersion(),
		UpdatedAt: s.GetUpdatedAt().AsTime(),
	}
	if s.GetDeletedAt() != nil {
		t := s.GetDeletedAt().AsTime()
		out.DeletedAt = &t
	}
	if len(s.GetMetaCiphertext()) > 0 {
		pt, err := crypto.Decrypt(c.key, s.GetMetaCiphertext())
		if err != nil {
			return Secret{}, fmt.Errorf("decrypt meta: %w", err)
		}
		out.Meta = string(pt)
	}
	return out, nil
}

// addrOrFallback выбирает адрес сервера: предпочитаем тот, что был на
// момент логина (sess.ServerAddress); если он пуст, оставляем выбор
// вызывающему через transport.WithServer-подобную опцию (пока такой
// опции нет, поэтому fallback тривиален).
func addrOrFallback(sess *session.Session) string {
	return sess.ServerAddress
}
