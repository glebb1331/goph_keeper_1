package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/client/config"
	"github.com/goph-keeper/goph-keeper/internal/client/payloads"
	"github.com/goph-keeper/goph-keeper/internal/client/session"
	"github.com/goph-keeper/goph-keeper/internal/client/vault"
)

// fakeVault — тестовый двойник vault.API. Хранит секреты в памяти и
// позволяет управлять ответами, чтобы покрыть и happy-path, и ошибки.
type fakeVault struct {
	createCalls []createCall
	listResult  []vault.Secret
	listErr     error
	getSecret   vault.Secret
	getPayload  []byte
	getErr      error
	deleteCalls []string
	deleteErr   error
	syncResult  vault.SyncResult
	syncErr     error
	closeCalled bool
}

type createCall struct {
	Kind    vault.Kind
	Name    string
	Meta    string
	Payload []byte
}

func (f *fakeVault) Create(_ context.Context, kind vault.Kind, name, meta string, payload []byte) (vault.Secret, error) {
	f.createCalls = append(f.createCalls, createCall{Kind: kind, Name: name, Meta: meta, Payload: append([]byte(nil), payload...)})
	return vault.Secret{ID: "id-1", Name: name, Kind: kind, Version: 1, UpdatedAt: time.Unix(0, 0)}, nil
}
func (f *fakeVault) List(_ context.Context) ([]vault.Secret, error) {
	return f.listResult, f.listErr
}
func (f *fakeVault) Get(_ context.Context, _ string) (vault.Secret, []byte, error) {
	return f.getSecret, f.getPayload, f.getErr
}
func (f *fakeVault) Delete(_ context.Context, id string) error {
	f.deleteCalls = append(f.deleteCalls, id)
	return f.deleteErr
}
func (f *fakeVault) Sync(_ context.Context, _ time.Time) (vault.SyncResult, error) {
	return f.syncResult, f.syncErr
}
func (f *fakeVault) Close() error { f.closeCalled = true; return nil }

// newTestRuntime собирает runtimeCtx с фейковым vault и временным
// каталогом для сессии. Возвращает runtimeCtx, фейк и cleanup-функцию.
func newTestRuntime(t *testing.T, fake *fakeVault) *runtimeCtx {
	t.Helper()
	dir := t.TempDir()
	sessionPath := filepath.Join(dir, "session.json")
	require.NoError(t, session.Save(sessionPath, &session.Session{
		Login:         "alice",
		UserID:        "uid",
		Token:         "tok",
		KDFSalt:       []byte("0123456789abcdef"),
		Verifier:      []byte("v"),
		ServerAddress: "127.0.0.1:0",
		Insecure:      true,
	}))
	t.Setenv("GOPHKEEPER_MASTER", "test-master-password")
	return &runtimeCtx{
		defaults: config.Defaults{
			ServerAddress: "127.0.0.1:0",
			Insecure:      true,
			SessionPath:   sessionPath,
		},
		server:   "127.0.0.1:0",
		insecure: true,
		openVault: func(_ context.Context, _ *session.Session, _ string) (vault.API, error) {
			return fake, nil
		},
	}
}

func TestMaskSecret(t *testing.T) {
	require.Equal(t, "********", maskSecret("hunter2", false))
	require.Equal(t, "hunter2", maskSecret("hunter2", true))
	require.Equal(t, "", maskSecret("", false))
	require.Equal(t, "", maskSecret("", true))
}

func TestKindString(t *testing.T) {
	require.Equal(t, "credentials", kindString(vault.KindCredentials))
	require.Equal(t, "text", kindString(vault.KindText))
	require.Equal(t, "binary", kindString(vault.KindBinary))
	require.Equal(t, "card", kindString(vault.KindCard))
	require.Equal(t, "unknown", kindString(vault.Kind(99)))
}

func TestTruncate(t *testing.T) {
	require.Equal(t, "abc", truncate("abc", 5))
	require.Equal(t, "abcd…", truncate("abcdefgh", 5))
	require.Equal(t, "abcde", truncate("abcde", 5))
}

func TestPrintPayload_CredentialsMasksPasswordByDefault(t *testing.T) {
	payload, err := json.Marshal(payloads.Credentials{Login: "u", Password: "hunter2"})
	require.NoError(t, err)
	var buf bytes.Buffer
	s := vault.Secret{Name: "github", Kind: vault.KindCredentials, Meta: "m"}
	require.NoError(t, printPayload(&buf, s, payload, "", false))
	out := buf.String()
	require.Contains(t, out, "login:    u")
	require.Contains(t, out, "password: ********")
	require.NotContains(t, out, "hunter2")
}

func TestPrintPayload_CredentialsRevealShowsPassword(t *testing.T) {
	payload, err := json.Marshal(payloads.Credentials{Login: "u", Password: "hunter2"})
	require.NoError(t, err)
	var buf bytes.Buffer
	s := vault.Secret{Name: "github", Kind: vault.KindCredentials, Meta: "m"}
	require.NoError(t, printPayload(&buf, s, payload, "", true))
	require.Contains(t, buf.String(), "password: hunter2")
}

func TestPrintPayload_CardMasksCVVByDefault(t *testing.T) {
	payload, err := json.Marshal(payloads.Card{Number: "4242", Holder: "A", ExpiryDate: "12/30", CVV: "123"})
	require.NoError(t, err)
	var buf bytes.Buffer
	s := vault.Secret{Name: "visa", Kind: vault.KindCard}
	require.NoError(t, printPayload(&buf, s, payload, "", false))
	out := buf.String()
	require.Contains(t, out, "cvv:     ********")
	require.NotContains(t, out, "123\n")
}

func TestPrintPayload_CardRevealShowsCVV(t *testing.T) {
	payload, err := json.Marshal(payloads.Card{Number: "4242", Holder: "A", ExpiryDate: "12/30", CVV: "123"})
	require.NoError(t, err)
	var buf bytes.Buffer
	s := vault.Secret{Name: "visa", Kind: vault.KindCard}
	require.NoError(t, printPayload(&buf, s, payload, "", true))
	require.Contains(t, buf.String(), "cvv:     123")
}

func TestPrintPayload_TextPrintsBody(t *testing.T) {
	payload, err := json.Marshal(payloads.Text{Text: "hello world"})
	require.NoError(t, err)
	var buf bytes.Buffer
	s := vault.Secret{Name: "note", Kind: vault.KindText, Meta: "m"}
	require.NoError(t, printPayload(&buf, s, payload, "", false))
	require.Contains(t, buf.String(), "hello world")
}

func TestPrintPayload_BinaryWithoutOutFileSummary(t *testing.T) {
	payload, err := json.Marshal(payloads.Binary{Data: []byte("\x00\x01\x02\x03")})
	require.NoError(t, err)
	var buf bytes.Buffer
	s := vault.Secret{Name: "blob", Kind: vault.KindBinary, Meta: "m"}
	require.NoError(t, printPayload(&buf, s, payload, "", false))
	require.Contains(t, buf.String(), "bytes: 4")
	require.Contains(t, buf.String(), "--out FILE")
}

func TestPrintPayload_BinaryWritesFile(t *testing.T) {
	payload, err := json.Marshal(payloads.Binary{Data: []byte("BIN")})
	require.NoError(t, err)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.bin")
	var buf bytes.Buffer
	s := vault.Secret{Name: "blob", Kind: vault.KindBinary}
	require.NoError(t, printPayload(&buf, s, payload, outPath, false))
	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, []byte("BIN"), data)
}

func TestPrintPayload_UnknownKind(t *testing.T) {
	var buf bytes.Buffer
	err := printPayload(&buf, vault.Secret{Kind: vault.Kind(99)}, []byte("{}"), "", false)
	require.Error(t, err)
}

func TestListCmd_PrintsItems(t *testing.T) {
	fake := &fakeVault{listResult: []vault.Secret{
		{ID: "id-1", Name: "github", Kind: vault.KindCredentials, Version: 2, Meta: "m"},
	}}
	rc := newTestRuntime(t, fake)
	cmd := newListCmd(rc)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	require.NoError(t, cmd.RunE(cmd, nil))
	out := buf.String()
	require.Contains(t, out, "id-1")
	require.Contains(t, out, "github")
	require.Contains(t, out, "v2")
	require.True(t, fake.closeCalled)
}

func TestListCmd_EmptyPrintsPlaceholder(t *testing.T) {
	fake := &fakeVault{}
	rc := newTestRuntime(t, fake)
	cmd := newListCmd(rc)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	require.NoError(t, cmd.RunE(cmd, nil))
	require.Contains(t, buf.String(), "(пусто)")
}

func TestListCmd_PropagatesError(t *testing.T) {
	fake := &fakeVault{listErr: errors.New("boom")}
	rc := newTestRuntime(t, fake)
	cmd := newListCmd(rc)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	err := cmd.RunE(cmd, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "boom")
}

func TestDeleteCmd_CallsVault(t *testing.T) {
	fake := &fakeVault{}
	rc := newTestRuntime(t, fake)
	cmd := newDeleteCmd(rc)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	require.NoError(t, cmd.RunE(cmd, []string{"id-1"}))
	require.Equal(t, []string{"id-1"}, fake.deleteCalls)
	require.Contains(t, buf.String(), "Удалено")
}

func TestSyncCmd_RejectsBadSince(t *testing.T) {
	fake := &fakeVault{}
	rc := newTestRuntime(t, fake)
	cmd := newSyncCmd(rc)
	require.NoError(t, cmd.Flags().Set("since", "not-a-date"))
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	err := cmd.RunE(cmd, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "RFC3339")
}

func TestSyncCmd_PrintsSummary(t *testing.T) {
	fake := &fakeVault{syncResult: vault.SyncResult{
		ServerTime: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Items: []vault.Secret{
			{ID: "id-1", Kind: vault.KindText, Version: 1},
			{ID: "id-2", Kind: vault.KindCredentials, Version: 3, DeletedAt: ptrTime(time.Unix(1, 0))},
		},
	}}
	rc := newTestRuntime(t, fake)
	cmd := newSyncCmd(rc)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	require.NoError(t, cmd.RunE(cmd, nil))
	out := buf.String()
	require.Contains(t, out, "Получено записей: 2")
	require.Contains(t, out, "id-1")
	require.Contains(t, out, "tombstone")
	require.Contains(t, out, "live")
}

func TestAddTextCmd_SendsPayload(t *testing.T) {
	fake := &fakeVault{}
	rc := newTestRuntime(t, fake)
	cmd := newAddTextCmd(rc)
	require.NoError(t, cmd.Flags().Set("name", "note"))
	require.NoError(t, cmd.Flags().Set("text", "hello"))
	require.NoError(t, cmd.Flags().Set("meta", "tag"))
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	require.NoError(t, cmd.RunE(cmd, nil))
	require.Len(t, fake.createCalls, 1)
	call := fake.createCalls[0]
	require.Equal(t, vault.KindText, call.Kind)
	require.Equal(t, "note", call.Name)
	require.Equal(t, "tag", call.Meta)
	var p payloads.Text
	require.NoError(t, json.Unmarshal(call.Payload, &p))
	require.Equal(t, "hello", p.Text)
}

func TestAddTextCmd_RejectsEmpty(t *testing.T) {
	fake := &fakeVault{}
	rc := newTestRuntime(t, fake)
	cmd := newAddTextCmd(rc)
	require.NoError(t, cmd.Flags().Set("name", "note"))
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	err := cmd.RunE(cmd, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "--text")
}

func TestAddBinaryCmd_SendsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.bin")
	require.NoError(t, os.WriteFile(path, []byte("BIN"), 0o600))
	fake := &fakeVault{}
	rc := newTestRuntime(t, fake)
	cmd := newAddBinaryCmd(rc)
	require.NoError(t, cmd.Flags().Set("name", "blob"))
	require.NoError(t, cmd.Flags().Set("file", path))
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	require.NoError(t, cmd.RunE(cmd, nil))
	require.Len(t, fake.createCalls, 1)
	require.Equal(t, vault.KindBinary, fake.createCalls[0].Kind)
	var p payloads.Binary
	require.NoError(t, json.Unmarshal(fake.createCalls[0].Payload, &p))
	require.Equal(t, []byte("BIN"), p.Data)
}

// TestAddCredentialsCmd_ReadsPasswordFromStdin покрывает важный
// security-инвариант: пароль не приходит через --password (флаги видны
// в /proc и истории shell), а читается из stdin без эха.
func TestAddCredentialsCmd_ReadsPasswordFromStdin(t *testing.T) {
	fake := &fakeVault{}
	rc := newTestRuntime(t, fake)
	withStdin(t, "supersecret\n")

	cmd := newAddCredentialsCmd(rc)
	require.NoError(t, cmd.Flags().Set("name", "github"))
	require.NoError(t, cmd.Flags().Set("login", "alice"))
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	require.NoError(t, cmd.RunE(cmd, nil))

	require.Len(t, fake.createCalls, 1)
	var p payloads.Credentials
	require.NoError(t, json.Unmarshal(fake.createCalls[0].Payload, &p))
	require.Equal(t, "alice", p.Login)
	require.Equal(t, "supersecret", p.Password)
	require.NotContains(t, cmd.Flags().Lookup("name").Usage, "пароль", "флага --password быть не должно")
	require.Nil(t, cmd.Flags().Lookup("password"), "пароль не должен передаваться флагом")
}

func TestAddCredentialsCmd_RejectsEmptyPassword(t *testing.T) {
	fake := &fakeVault{}
	rc := newTestRuntime(t, fake)
	// Пустой stdin (закрытый сразу после открытия) — readPassword
	// получит io.EOF, вернёт пустую строку, а команда должна отказать.
	withStdin(t, "")

	cmd := newAddCredentialsCmd(rc)
	require.NoError(t, cmd.Flags().Set("name", "github"))
	require.NoError(t, cmd.Flags().Set("login", "alice"))
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	err := cmd.RunE(cmd, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "пароль")
	require.Empty(t, fake.createCalls, "при пустом пароле Create не должен вызываться")
}

// TestAddCardCmd_ReadsCVVFromStdin — аналогично паролю, CVV читается
// из stdin без эха.
func TestAddCardCmd_ReadsCVVFromStdin(t *testing.T) {
	fake := &fakeVault{}
	rc := newTestRuntime(t, fake)
	withStdin(t, "321\n")

	cmd := newAddCardCmd(rc)
	require.NoError(t, cmd.Flags().Set("name", "visa"))
	require.NoError(t, cmd.Flags().Set("number", "4242 4242 4242 4242"))
	require.NoError(t, cmd.Flags().Set("holder", "ALICE"))
	require.NoError(t, cmd.Flags().Set("expiry", "12/30"))
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	require.NoError(t, cmd.RunE(cmd, nil))

	require.Len(t, fake.createCalls, 1)
	var p payloads.Card
	require.NoError(t, json.Unmarshal(fake.createCalls[0].Payload, &p))
	require.Equal(t, "4242424242424242", p.Number, "пробелы из номера карты должны быть убраны")
	require.Equal(t, "321", p.CVV)
	require.Nil(t, cmd.Flags().Lookup("cvv"), "CVV не должен передаваться флагом")
}

func TestGetCmd_PrintsCredentialsMasked(t *testing.T) {
	payload, err := json.Marshal(payloads.Credentials{Login: "u", Password: "p"})
	require.NoError(t, err)
	fake := &fakeVault{
		getSecret:  vault.Secret{ID: "id-1", Kind: vault.KindCredentials, Name: "github"},
		getPayload: payload,
	}
	rc := newTestRuntime(t, fake)
	cmd := newGetCmd(rc)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(context.Background())
	require.NoError(t, cmd.RunE(cmd, []string{"id-1"}))
	out := buf.String()
	require.Contains(t, out, "password: ********")
	require.NotContains(t, out, "password: p")
}

// withStdin подменяет os.Stdin на pipe-конец с заданным содержимым.
// Восстанавливает оригинал через t.Cleanup. Несколько последовательных
// readPassword прочитают строки одну за другой.
func withStdin(t *testing.T, content string) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	_, err = w.WriteString(content)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	orig := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = orig
		_ = r.Close()
	})
}

func ptrTime(t time.Time) *time.Time { return &t }

// убедимся, что строковые проверки не зависят от незаметных пробелов.
var _ = strings.TrimSpace
