package payloads_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goph-keeper/goph-keeper/internal/client/payloads"
)

func TestPayloads_JSONRoundTrip(t *testing.T) {
	creds := payloads.Credentials{Login: "u", Password: "p"}
	b, err := json.Marshal(creds)
	require.NoError(t, err)
	var got payloads.Credentials
	require.NoError(t, json.Unmarshal(b, &got))
	require.Equal(t, creds, got)

	bin := payloads.Binary{Data: []byte{0x01, 0x02, 0x03}}
	b, err = json.Marshal(bin)
	require.NoError(t, err)
	var gotBin payloads.Binary
	require.NoError(t, json.Unmarshal(b, &gotBin))
	require.Equal(t, bin, gotBin)

	card := payloads.Card{Number: "4111111111111111", Holder: "A", ExpiryDate: "12/30", CVV: "123"}
	b, err = json.Marshal(card)
	require.NoError(t, err)
	var gotCard payloads.Card
	require.NoError(t, json.Unmarshal(b, &gotCard))
	require.Equal(t, card, gotCard)

	txt := payloads.Text{Text: "hello"}
	b, err = json.Marshal(txt)
	require.NoError(t, err)
	var gotTxt payloads.Text
	require.NoError(t, json.Unmarshal(b, &gotTxt))
	require.Equal(t, txt, gotTxt)
}
