package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"

	api "github.com/gordon-code/openshift-acme/pkg/api"
	"github.com/gordon-code/openshift-acme/pkg/machinery/informers/kube"
	"sigs.k8s.io/yaml"
)

func TestAccountController_Sync_ContextTimeout(t *testing.T) {
	// Start a slow ACME server mock
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	client := fake.NewSimpleClientset()
	informers := kube.NewKubeInformersForNamespaces(client, []string{"default"})

	ac := &AccountController{
		kubeClient:                 client,
		kubeInformersForNamespaces: informers,
		acmeTimeout:                1 * time.Millisecond,
		recorder:                   &record.FakeRecorder{},
		queue:                      workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
	}

	// Create Issuer ConfigMap pointing to the slow server
	issuerData := api.CertIssuer{
		Type: api.CertIssuerTypeAcme,
		AcmeCertIssuer: &api.AcmeCertIssuer{
			DirectoryURL: ts.URL,
		},
	}
	issuerDataBytes, _ := yaml.Marshal(issuerData)

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-issuer",
			Namespace: "default",
		},
		Data: map[string]string{
			api.CertIssuerDataKey: string(issuerDataBytes),
		},
	}

	// Inject into informer cache
	informer := informers.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer()
	_ = informer.GetIndexer().Add(cm)

	err := ac.sync(context.Background(), "default/test-issuer")
	if err == nil {
		t.Fatalf("expected error from sync due to ACME timeout, got nil")
	}

	if !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Errorf("expected 'context deadline exceeded' error, got: %v", err)
	}
}

func TestAccountController_Sync_MismatchedLabels(t *testing.T) {
	tests := []struct {
		name           string
		data           map[string]string
		wantSubstrings []string
	}{
		{
			name: "missing cert issuer data key",
			data: map[string]string{},
			wantSubstrings: []string{
				"default/test-issuer",
				api.AccountLabelSet.String(),
				api.CertIssuerDataKey,
			},
		},
		{
			name: "invalid yaml in cert issuer data key",
			data: map[string]string{
				api.CertIssuerDataKey: ":\n  - [invalid",
			},
			wantSubstrings: []string{
				"default/test-issuer",
				api.AccountLabelSet.String(),
				"invalid object",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := fake.NewSimpleClientset()
			informers := kube.NewKubeInformersForNamespaces(client, []string{"default"})

			ac := &AccountController{
				kubeClient:                 client,
				kubeInformersForNamespaces: informers,
				acmeTimeout:                1 * time.Millisecond,
				recorder:                   &record.FakeRecorder{},
				queue:                      workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
			}

			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-issuer",
					Namespace: "default",
					Labels:    api.AccountLabelSet,
				},
				Data: tc.data,
			}

			informer := informers.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer()
			if err := informer.GetIndexer().Add(cm); err != nil {
				t.Fatalf("failed to add ConfigMap to informer: %v", err)
			}

			err := ac.sync(context.Background(), "default/test-issuer")
			if err == nil {
				t.Fatalf("expected error from sync, got nil")
			}

			errMsg := err.Error()
			for _, want := range tc.wantSubstrings {
				if !strings.Contains(errMsg, want) {
					t.Errorf("expected error %q to contain %q", errMsg, want)
				}
			}
		})
	}
}

// fakeACMEServer is a minimal RFC 8555 server handling only account requests.
type fakeACMEServer struct {
	*httptest.Server

	// echoContacts controls whether the account responses contain contacts.
	// Some CAs do not store them and omit the field.
	echoContacts bool

	// accountKey, when set, is used to verify signatures of account updates.
	accountKey *rsa.PublicKey

	// Optional HTTP status overrides for error-path tests.
	newAccountStatus    int
	updateAccountStatus int

	mu       sync.Mutex
	contacts []string
	requests int
	created  [][]string
	updated  [][]string
}

func newFakeACMEServer(t *testing.T, contacts []string, echoContacts bool) *fakeACMEServer {
	t.Helper()

	s := &fakeACMEServer{contacts: contacts, echoContacts: echoContacts}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.Close)
	return s
}

func (s *fakeACMEServer) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++

	w.Header().Set("Replay-Nonce", "test-nonce")
	w.Header().Set("Content-Type", "application/json")

	switch r.URL.Path {
	case "/directory":
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   s.URL + "/new-nonce",
			"newAccount": s.URL + "/new-account",
			"newOrder":   s.URL + "/new-order",
		})
		return
	case "/new-nonce":
		return
	case "/new-account":
		if s.newAccountStatus != 0 {
			w.WriteHeader(s.newAccountStatus)
			return
		}
	case "/account/1":
		if s.updateAccountStatus != 0 {
			w.WriteHeader(s.updateAccountStatus)
			return
		}
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}

	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var req struct {
		OnlyReturnExisting bool     `json:"onlyReturnExisting"`
		Contact            []string `json:"contact"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if r.URL.Path == "/account/1" && s.accountKey != nil {
		signature, err := base64.RawURLEncoding.DecodeString(jws.Signature)
		digest := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
		if err != nil || rsa.VerifyPKCS1v15(s.accountKey, crypto.SHA256, digest[:], signature) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}

	status := http.StatusOK
	if r.URL.Path == "/account/1" {
		// Location is only guaranteed for newAccount responses, so it is omitted here.
		s.updated = append(s.updated, req.Contact)
		// An omitted contact field leaves the contacts unchanged, only an explicit empty array removes them.
		if req.Contact != nil {
			s.contacts = req.Contact
		}
	} else {
		w.Header().Set("Location", s.URL+"/account/1")
		if !req.OnlyReturnExisting {
			s.created = append(s.created, req.Contact)
			s.contacts = req.Contact
			status = http.StatusCreated
		}
	}

	account := map[string]interface{}{"status": "valid", "orders": s.URL + "/orders/1"}
	if s.echoContacts {
		account["contact"] = s.contacts
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(account)
}

func newTestAccountController(t *testing.T, account api.AcmeAccount, server *fakeACMEServer) (*AccountController, *fake.Clientset, kube.Interface) {
	t.Helper()

	issuerData, err := yaml.Marshal(api.CertIssuer{
		Type:       api.CertIssuerTypeAcme,
		SecretName: "test-account",
		AcmeCertIssuer: &api.AcmeCertIssuer{
			DirectoryURL: server.URL + "/directory",
			Account:      account,
		},
	})
	if err != nil {
		t.Fatalf("failed to marshal issuer: %v", err)
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-issuer",
			Namespace: "default",
			Labels:    api.AccountLabelSet,
		},
		Data: map[string]string{
			api.CertIssuerDataKey: string(issuerData),
		},
	}

	client := fake.NewSimpleClientset(cm)
	informers := kube.NewKubeInformersForNamespaces(client, []string{"default"})
	if err := informers.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer().GetIndexer().Add(cm); err != nil {
		t.Fatalf("failed to add ConfigMap to informer: %v", err)
	}

	return &AccountController{
		kubeClient:                 client,
		kubeInformersForNamespaces: informers,
		acmeTimeout:                15 * time.Second,
		recorder:                   &record.FakeRecorder{},
		queue:                      workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
	}, client, informers
}

func addTestAccountSecret(t *testing.T, informers kube.Interface) *rsa.PublicKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-account",
			Namespace: "default",
		},
		Data: map[string][]byte{
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{
				Type:  "RSA PRIVATE KEY",
				Bytes: x509.MarshalPKCS1PrivateKey(key),
			}),
		},
	}
	if err := informers.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(secret); err != nil {
		t.Fatalf("failed to add Secret to informer: %v", err)
	}
	return &key.PublicKey
}

func getTestAccount(t *testing.T, client *fake.Clientset) (*corev1.ConfigMap, api.AcmeAccount) {
	t.Helper()

	cm, err := client.CoreV1().ConfigMaps("default").Get(context.Background(), "test-issuer", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get ConfigMap: %v", err)
	}
	issuer := &api.CertIssuer{}
	if err := yaml.Unmarshal([]byte(cm.Data[api.CertIssuerDataKey]), issuer); err != nil {
		t.Fatalf("failed to unmarshal issuer: %v", err)
	}
	return cm, issuer.AcmeCertIssuer.Account
}

func hexContactsHash(contacts []string) string {
	return fmt.Sprintf("%x", sha512.Sum512([]byte(fmt.Sprint(contacts))))
}

func TestAccountController_Sync_FirstRegistration(t *testing.T) {
	contacts := []string{"mailto:admin@example.com"}
	server := newFakeACMEServer(t, nil, true)
	ac, client, _ := newTestAccountController(t, api.AcmeAccount{Contacts: contacts}, server)

	if err := ac.sync(context.Background(), "default/test-issuer"); err != nil {
		t.Fatalf("expected first registration to succeed, got: %v", err)
	}

	if want := [][]string{contacts}; !reflect.DeepEqual(server.created, want) {
		t.Errorf("expected registrations %v, got %v", want, server.created)
	}
	if len(server.updated) != 0 {
		t.Errorf("expected no account update after registration, got %v", server.updated)
	}

	secret, err := client.CoreV1().Secrets("default").Get(context.Background(), "test-account", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected account Secret to be created: %v", err)
	}
	if len(secret.Data[corev1.TLSPrivateKeyKey]) == 0 {
		t.Error("expected account Secret to contain the private key")
	}

	_, account := getTestAccount(t, client)
	if want := server.URL + "/account/1"; account.Status.URI != want {
		t.Errorf("expected account URI %q, got %q", want, account.Status.URI)
	}
	if want := hexContactsHash(contacts); account.Status.Hash != want {
		t.Errorf("expected account hash %q, got %q", want, account.Status.Hash)
	}
}

func TestAccountController_Sync_ContactUpdate(t *testing.T) {
	oldContacts := []string{"mailto:old@example.com"}
	newContacts := []string{"mailto:new@example.com"}

	tests := []struct {
		name         string
		contacts     []string
		hash         string
		echoContacts bool
		wantUpdated  [][]string
		// wantContacts defaults to contacts.
		wantContacts []string
	}{
		{
			name:         "changed contacts are sent to the CA",
			contacts:     newContacts,
			hash:         hexContactsHash(oldContacts),
			echoContacts: true,
			wantUpdated:  [][]string{newContacts},
		},
		{
			name:         "changed contacts are kept when the CA does not return them",
			contacts:     newContacts,
			hash:         hexContactsHash(oldContacts),
			echoContacts: false,
			wantUpdated:  [][]string{newContacts},
		},
		{
			name:         "legacy hash format is migrated without contacting the CA",
			contacts:     newContacts,
			hash:         fmt.Sprint(sha512.Sum512([]byte(fmt.Sprint(newContacts)))),
			echoContacts: true,
		},
		{
			name:         "legacy empty-contacts hash is migrated without clearing CA contacts",
			contacts:     nil,
			hash:         fmt.Sprint(sha512.Sum512([]byte(fmt.Sprint([]string(nil))))),
			echoContacts: false,
		},
		{
			name:         "removed contacts from legacy hash are removed from the CA",
			contacts:     nil,
			hash:         fmt.Sprint(sha512.Sum512([]byte(fmt.Sprint(oldContacts)))),
			echoContacts: true,
			wantUpdated:  [][]string{{}},
		},
		{
			name:         "unchanged contacts are not sent to the CA",
			contacts:     newContacts,
			hash:         hexContactsHash(newContacts),
			echoContacts: true,
		},
		{
			name:         "emptied contacts are removed from the CA",
			contacts:     []string{},
			hash:         hexContactsHash(oldContacts),
			echoContacts: true,
			wantUpdated:  [][]string{{}},
		},
		{
			name:         "unset contacts are removed from the CA",
			contacts:     nil,
			hash:         hexContactsHash(oldContacts),
			echoContacts: true,
			wantUpdated:  [][]string{{}},
		},
		{
			name:         "removed contacts are sent to a CA that does not return them",
			contacts:     nil,
			hash:         hexContactsHash(oldContacts),
			echoContacts: false,
			wantUpdated:  [][]string{{}},
		},
		{
			name:         "contacts of an existing account are adopted when none were ever configured",
			contacts:     nil,
			hash:         "",
			echoContacts: true,
			wantUpdated:  [][]string{nil},
			wantContacts: oldContacts,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeACMEServer(t, oldContacts, tc.echoContacts)
			accountURI := server.URL + "/account/1"
			ac, client, informers := newTestAccountController(t, api.AcmeAccount{
				Contacts: tc.contacts,
				Status: api.AcmeAccountStatus{
					Hash:          tc.hash,
					URI:           accountURI,
					AccountStatus: "valid",
				},
			}, server)
			server.accountKey = addTestAccountSecret(t, informers)
			wantContacts := tc.wantContacts
			if wantContacts == nil {
				wantContacts = tc.contacts
			}

			if err := ac.sync(context.Background(), "default/test-issuer"); err != nil {
				t.Fatalf("sync failed: %v", err)
			}
			if !reflect.DeepEqual(server.updated, tc.wantUpdated) {
				t.Errorf("expected account updates %v, got %v", tc.wantUpdated, server.updated)
			}
			if tc.wantUpdated == nil && server.requests != 0 {
				t.Errorf("expected first sync not to contact the CA, got %d requests", server.requests)
			}

			cm, account := getTestAccount(t, client)
			if !reflect.DeepEqual(account.Contacts, wantContacts) {
				t.Errorf("expected contacts %v, got %v", wantContacts, account.Contacts)
			}
			if account.Status.URI != accountURI {
				t.Errorf("expected account URI %q, got %q", accountURI, account.Status.URI)
			}
			if want := hexContactsHash(wantContacts); account.Status.Hash != want {
				t.Errorf("expected account hash %q, got %q", want, account.Status.Hash)
			}

			// The stored state has to be settled, otherwise every sync would contact the CA.
			if err := informers.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer().GetIndexer().Update(cm); err != nil {
				t.Fatalf("failed to update ConfigMap in informer: %v", err)
			}
			requests := server.requests
			if err := ac.sync(context.Background(), "default/test-issuer"); err != nil {
				t.Fatalf("second sync failed: %v", err)
			}
			if server.requests != requests {
				t.Errorf("expected second sync not to contact the CA, got %d additional requests", server.requests-requests)
			}
		})
	}
}

func TestAccountController_Sync_ErrorsAndURIRefresh(t *testing.T) {
	contacts := []string{"mailto:admin@example.com"}

	t.Run("secret create failure after registration returns error", func(t *testing.T) {
		server := newFakeACMEServer(t, nil, true)
		ac, client, _ := newTestAccountController(t, api.AcmeAccount{Contacts: contacts}, server)
		client.PrependReactor("create", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("secret quota exceeded")
		})

		err := ac.sync(context.Background(), "default/test-issuer")
		if err == nil || !strings.Contains(err.Error(), "secret quota exceeded") {
			t.Fatalf("expected secret create error, got: %v", err)
		}
		if len(server.created) != 1 {
			t.Errorf("expected 1 registration attempt, got %d", len(server.created))
		}
	})

	t.Run("GetReg error returns error", func(t *testing.T) {
		server := newFakeACMEServer(t, contacts, true)
		server.newAccountStatus = http.StatusInternalServerError
		ac, _, informers := newTestAccountController(t, api.AcmeAccount{
			Contacts: contacts,
			Status:   api.AcmeAccountStatus{Hash: hexContactsHash(contacts)},
		}, server)
		addTestAccountSecret(t, informers)

		if err := ac.sync(context.Background(), "default/test-issuer"); err == nil {
			t.Fatal("expected GetReg error, got nil")
		}
	})

	t.Run("UpdateReg error returns error", func(t *testing.T) {
		server := newFakeACMEServer(t, contacts, true)
		server.updateAccountStatus = http.StatusInternalServerError
		ac, _, informers := newTestAccountController(t, api.AcmeAccount{
			Contacts: []string{"mailto:new@example.com"},
			Status: api.AcmeAccountStatus{
				URI:  server.URL + "/account/1",
				Hash: hexContactsHash(contacts),
			},
		}, server)
		addTestAccountSecret(t, informers)

		if err := ac.sync(context.Background(), "default/test-issuer"); err == nil {
			t.Fatal("expected UpdateReg error, got nil")
		}
	})

	t.Run("empty URI with unchanged hash refreshes via GetReg without UpdateReg", func(t *testing.T) {
		server := newFakeACMEServer(t, contacts, true)
		ac, client, informers := newTestAccountController(t, api.AcmeAccount{
			Contacts: contacts,
			Status:   api.AcmeAccountStatus{Hash: hexContactsHash(contacts)},
		}, server)
		addTestAccountSecret(t, informers)

		if err := ac.sync(context.Background(), "default/test-issuer"); err != nil {
			t.Fatalf("expected URI refresh to succeed, got: %v", err)
		}
		if len(server.updated) != 0 {
			t.Errorf("expected no UpdateReg call, got %v", server.updated)
		}
		_, account := getTestAccount(t, client)
		if want := server.URL + "/account/1"; account.Status.URI != want {
			t.Errorf("expected account URI %q, got %q", want, account.Status.URI)
		}
	})
}

type stubRoundTripper struct {
	gotReq *http.Request
}

func (s *stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	s.gotReq = req
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (failingReader) Close() error             { return nil }

type failingSigner struct{}

func (failingSigner) Public() crypto.PublicKey { return nil }
func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("sign boom")
}

func TestRemoveContactsRoundTripper(t *testing.T) {
	const accountURL = "https://acme.example/account/1"

	t.Run("passthrough for non-POST, non-matching URL, and nil body", func(t *testing.T) {
		cases := []struct {
			name   string
			method string
			url    string
			body   io.Reader
		}{
			{name: "GET request", method: http.MethodGet, url: accountURL, body: strings.NewReader("ignored")},
			{name: "different URL", method: http.MethodPost, url: "https://acme.example/new-order", body: strings.NewReader(`{}`)},
			{name: "nil body", method: http.MethodPost, url: accountURL, body: nil},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				base := &stubRoundTripper{}
				rt := &removeContactsRoundTripper{base: base, accountURL: accountURL, key: failingSigner{}}
				req, err := http.NewRequest(tc.method, tc.url, tc.body)
				if err != nil {
					t.Fatalf("failed to build request: %v", err)
				}
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Fatalf("expected passthrough without error, got: %v", err)
				}
				_ = resp.Body.Close()
				if base.gotReq != req {
					t.Error("expected original request to be forwarded unmodified")
				}
			})
		}
	})

	t.Run("body read error", func(t *testing.T) {
		rt := &removeContactsRoundTripper{base: &stubRoundTripper{}, accountURL: accountURL, key: failingSigner{}}
		req, _ := http.NewRequest(http.MethodPost, accountURL, nil)
		req.Body = failingReader{}
		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "read boom") {
			t.Fatalf("expected read error, got: %v", err)
		}
	})

	t.Run("malformed JWS JSON", func(t *testing.T) {
		rt := &removeContactsRoundTripper{base: &stubRoundTripper{}, accountURL: accountURL, key: failingSigner{}}
		req, _ := http.NewRequest(http.MethodPost, accountURL, bytes.NewBufferString("{invalid"))
		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "can't decode account update JWS") {
			t.Fatalf("expected decode error, got: %v", err)
		}
	})

	t.Run("signing error", func(t *testing.T) {
		rt := &removeContactsRoundTripper{base: &stubRoundTripper{}, accountURL: accountURL, key: failingSigner{}}
		req, _ := http.NewRequest(http.MethodPost, accountURL, bytes.NewBufferString(`{"protected":"eyJhbGciOiJSUzI1NiJ9","payload":"e30","signature":"abc"}`))
		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "can't sign account update JWS") {
			t.Fatalf("expected sign error, got: %v", err)
		}
	})

	t.Run("rewritten request updates GetBody to match rewritten Body", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("failed to generate key: %v", err)
		}
		base := &stubRoundTripper{}
		rt := &removeContactsRoundTripper{base: base, accountURL: accountURL, key: key}
		req, err := http.NewRequest(http.MethodPost, accountURL, bytes.NewBufferString(`{"protected":"eyJhbGciOiJSUzI1NiJ9","payload":"e30","signature":"abc"}`))
		if err != nil {
			t.Fatalf("failed to build request: %v", err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("expected rewrite to succeed, got: %v", err)
		}
		_ = resp.Body.Close()

		bodyBytes, err := io.ReadAll(base.gotReq.Body)
		if err != nil {
			t.Fatalf("failed to read rewritten body: %v", err)
		}
		if base.gotReq.GetBody == nil {
			t.Fatal("expected rewritten request to set GetBody")
		}
		replayReader, err := base.gotReq.GetBody()
		if err != nil {
			t.Fatalf("GetBody failed: %v", err)
		}
		defer func() { _ = replayReader.Close() }()
		replayBytes, err := io.ReadAll(replayReader)
		if err != nil {
			t.Fatalf("failed to read GetBody: %v", err)
		}
		if !bytes.Equal(bodyBytes, replayBytes) {
			t.Errorf("expected GetBody to match rewritten Body:\nbody:   %s\nreplay: %s", bodyBytes, replayBytes)
		}
	})
}
