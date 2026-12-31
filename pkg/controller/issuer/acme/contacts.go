package acme

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// removeContactsRoundTripper replaces the payload of account updates with
// an explicit empty contact list and re-signs them using the account key.
// golang.org/x/crypto/acme omits empty contacts from the request, which
// asks the CA to leave them unchanged.
type removeContactsRoundTripper struct {
	base       http.RoundTripper
	accountURL string
	key        crypto.Signer
}

func httpClientRemovingContacts(accountURL string, key crypto.Signer) *http.Client {
	return &http.Client{
		Transport: &removeContactsRoundTripper{
			base:       http.DefaultTransport,
			accountURL: accountURL,
			key:        key,
		},
	}
}

func (rt *removeContactsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost || req.URL.String() != rt.accountURL || req.Body == nil {
		return rt.base.RoundTrip(req)
	}

	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}

	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return nil, fmt.Errorf("acme: can't decode account update JWS: %w", err)
	}

	jws.Payload = base64.RawURLEncoding.EncodeToString([]byte(`{"contact":[]}`))
	// Account keys are always RSA, see helpers.PrivateKeyFromSecret, so the JWS algorithm is RS256.
	digest := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	signature, err := rt.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("acme: can't sign account update JWS: %w", err)
	}
	jws.Signature = base64.RawURLEncoding.EncodeToString(signature)

	body, err = json.Marshal(&jws)
	if err != nil {
		return nil, fmt.Errorf("acme: can't encode account update JWS: %w", err)
	}

	req = req.Clone(req.Context())
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	req.ContentLength = int64(len(body))
	return rt.base.RoundTrip(req)
}
