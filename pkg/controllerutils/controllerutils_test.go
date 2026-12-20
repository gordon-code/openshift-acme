package controllerutils

import (
	"strings"
	"testing"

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
