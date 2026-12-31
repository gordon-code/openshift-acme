package controllerutils

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/gordon-code/openshift-acme/pkg/api"
	kubeinformers "github.com/gordon-code/openshift-acme/pkg/machinery/informers/kube"
)

func TestIssuerForObject_ErrorMessages(t *testing.T) {
	tests := []struct {
		name           string
		data           map[string]string
		wantSubstrings []string
	}{
		{
			name: "missing cert issuer data key",
			data: map[string]string{},
			wantSubstrings: []string{
				"lets-encrypt/letsencrypt-live",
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
				"lets-encrypt/letsencrypt-live",
				api.AccountLabelSet.String(),
				"invalid object",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := fake.NewSimpleClientset()
			informers := kubeinformers.NewKubeInformersForNamespaces(client, []string{"app-ns", "lets-encrypt"})

			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "letsencrypt-live",
					Namespace: "lets-encrypt",
					Labels:    api.AccountLabelSet,
				},
				Data: tc.data,
			}

			informer := informers.InformersForOrGlobal("lets-encrypt").Core().V1().ConfigMaps().Informer()
			if err := informer.GetIndexer().Add(cm); err != nil {
				t.Fatalf("failed to add ConfigMap to informer: %v", err)
			}

			obj := metav1.ObjectMeta{
				Name:      "my-route",
				Namespace: "app-ns",
			}

			_, _, err := IssuerForObject(obj, "lets-encrypt", informers)
			if err == nil {
				t.Fatalf("expected error from IssuerForObject, got nil")
			}

			errMsg := err.Error()
			if strings.Contains(errMsg, "app-ns/my-route") {
				t.Errorf("error should not reference Route app-ns/my-route, got: %v", errMsg)
			}
			for _, want := range tc.wantSubstrings {
				if !strings.Contains(errMsg, want) {
					t.Errorf("expected error %q to contain %q", errMsg, want)
				}
			}
		})
	}
}

func TestGetIssuerConfigMapsForObject_Order(t *testing.T) {
	const (
		localNamespace  = "app-ns"
		globalNamespace = "lets-encrypt"
	)
	older := time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)

	newIssuer := func(namespace, name, priority string, created time.Time) *corev1.ConfigMap {
		var annotations map[string]string
		if priority != "<absent>" {
			annotations = map[string]string{api.AcmePriorityAnnotation: priority}
		}
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:              name,
				Namespace:         namespace,
				Labels:            api.AccountLabelSet,
				Annotations:       annotations,
				CreationTimestamp: metav1.NewTime(created),
			},
		}
	}

	// Local issuers are always listed before global ones, so placing the issuers into
	// different namespaces makes the order in which they are passed to sort deterministic.
	tests := []struct {
		name    string
		issuers []*corev1.ConfigMap
		want    []string
	}{
		{
			name: "[staging, live] with newer live",
			issuers: []*corev1.ConfigMap{
				newIssuer(localNamespace, "staging", "50", older),
				newIssuer(globalNamespace, "live", "100", newer),
			},
			want: []string{"app-ns/staging", "lets-encrypt/live"},
		},
		{
			name: "[live, staging] with newer live",
			issuers: []*corev1.ConfigMap{
				newIssuer(localNamespace, "live", "100", newer),
				newIssuer(globalNamespace, "staging", "50", older),
			},
			want: []string{"lets-encrypt/staging", "app-ns/live"},
		},
		{
			name: "[staging, live] with newer staging",
			issuers: []*corev1.ConfigMap{
				newIssuer(localNamespace, "staging", "50", newer),
				newIssuer(globalNamespace, "live", "100", older),
			},
			want: []string{"app-ns/staging", "lets-encrypt/live"},
		},
		{
			name: "equal priority prefers the newer issuer when listed first",
			issuers: []*corev1.ConfigMap{
				newIssuer(localNamespace, "a", "50", newer),
				newIssuer(globalNamespace, "b", "50", older),
			},
			want: []string{"app-ns/a", "lets-encrypt/b"},
		},
		{
			name: "equal priority prefers the newer issuer when listed last",
			issuers: []*corev1.ConfigMap{
				newIssuer(localNamespace, "a", "50", older),
				newIssuer(globalNamespace, "b", "50", newer),
			},
			want: []string{"lets-encrypt/b", "app-ns/a"},
		},
		{
			name: "equal priority and timestamp falls back to namespace and name",
			issuers: []*corev1.ConfigMap{
				newIssuer(globalNamespace, "a", "50", older),
				newIssuer(localNamespace, "c", "50", older),
				newIssuer(localNamespace, "b", "50", older),
			},
			want: []string{"app-ns/b", "app-ns/c", "lets-encrypt/a"},
		},
		{
			name: "missing, empty, and invalid priorities default to 0 while negative sorts first",
			issuers: []*corev1.ConfigMap{
				newIssuer(globalNamespace, "staging", "50", newer),
				newIssuer(localNamespace, "missing", "<absent>", older),
				newIssuer(localNamespace, "empty", "", older),
				newIssuer(localNamespace, "invalid", "abc", older),
				newIssuer(globalNamespace, "negative", "-1", older),
			},
			want: []string{
				"lets-encrypt/negative",
				"app-ns/empty",
				"app-ns/invalid",
				"app-ns/missing",
				"lets-encrypt/staging",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			informers := kubeinformers.NewKubeInformersForNamespaces(fake.NewSimpleClientset(), []string{localNamespace, globalNamespace})
			for _, cm := range tc.issuers {
				if err := informers.InformersForOrGlobal(cm.Namespace).Core().V1().ConfigMaps().Informer().GetIndexer().Add(cm); err != nil {
					t.Fatalf("failed to add ConfigMap to informer: %v", err)
				}
			}

			sorted, err := getIssuerConfigMapsForObject(metav1.ObjectMeta{Name: "my-route", Namespace: localNamespace}, globalNamespace, informers)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			var got []string
			for _, cm := range sorted {
				got = append(got, cm.Namespace+"/"+cm.Name)
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("expected issuer order %v, got %v", tc.want, got)
			}
		})
	}
}
