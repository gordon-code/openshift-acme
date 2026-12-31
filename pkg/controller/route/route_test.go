package route

import (
	"bytes"
	"context"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/gordon-code/openshift-acme/pkg/api"
	kubeinformers "github.com/gordon-code/openshift-acme/pkg/machinery/informers/kube"
	routeinformers "github.com/gordon-code/openshift-acme/pkg/machinery/informers/route"
	routeclientset "github.com/openshift/client-go/route/clientset/versioned/fake"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	kapierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/api/validation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	apierrors "k8s.io/apimachinery/pkg/util/errors"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	utilvalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes/fake"
	coretesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"

	routev1 "github.com/openshift/api/route/v1"

	"github.com/gordon-code/openshift-acme/pkg/cert"
)

func init() {
	// Enable klog which is used in dependencies
	klog.InitFlags(nil)
	_ = flag.Set("logtostderr", "true")
	_ = flag.Set("v", "9")
}

func TestGetTemporaryName(t *testing.T) {
	tt := []struct {
		name string
		key  string
	}{
		{
			name: "empty key",
			key:  "",
		},
		{
			name: "simple key",
			key:  "my_route",
		},
		{
			name: "combined key",
			key:  "my_route:a.com/b/c/42",
		},
		{
			name: "long key",
			key:  utilrand.String(utilvalidation.DNS1035LabelMaxLength * 2),
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			r := getTemporaryName(tc.key)

			errs := validation.NameIsDNSSubdomain(r, false)
			if len(errs) != 0 {
				t.Errorf("name %q isn't DNS subdomain: %v", r, errs)
			}
		})
	}
}

func TestAdjustContainerResourceRequirements(t *testing.T) {
	tt := []struct {
		name                         string
		resourceRequirements         *corev1.ResourceRequirements
		limitRanges                  []*corev1.LimitRange
		expectedResourceRequirements *corev1.ResourceRequirements
		expectedErr                  error
	}{
		{
			name: "doesn't change with no LimitRange",
			resourceRequirements: &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("50Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("200m"),
					corev1.ResourceMemory: resource.MustParse("100Mi"),
				},
			},
			limitRanges: nil,
			expectedResourceRequirements: &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("50Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("200m"),
					corev1.ResourceMemory: resource.MustParse("100Mi"),
				},
			},
			expectedErr: nil,
		},
		{
			name: "doesn't change with unrelated LimitRange",
			resourceRequirements: &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("50Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("200m"),
					corev1.ResourceMemory: resource.MustParse("150Mi"),
				},
			},
			limitRanges: []*corev1.LimitRange{
				{
					Spec: corev1.LimitRangeSpec{
						Limits: []corev1.LimitRangeItem{
							{
								Type: corev1.LimitTypePod,
								Min: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("50m"),
									corev1.ResourceMemory: resource.MustParse("25Mi"),
								},
								Max: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("300m"),
									corev1.ResourceMemory: resource.MustParse("200Mi"),
								},
								MaxLimitRequestRatio: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("2"),
									corev1.ResourceMemory: resource.MustParse("3"),
								},
							},
						},
					},
				},
			},
			expectedResourceRequirements: &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("50Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("200m"),
					corev1.ResourceMemory: resource.MustParse("150Mi"),
				},
			},
			expectedErr: nil,
		},
		{
			name: "adjusts min to the LimitRange",
			resourceRequirements: &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("50Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("200m"),
					corev1.ResourceMemory: resource.MustParse("100Mi"),
				},
			},
			limitRanges: []*corev1.LimitRange{
				{
					Spec: corev1.LimitRangeSpec{
						Limits: []corev1.LimitRangeItem{
							{
								Type: corev1.LimitTypePod,
								Min: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("300m"),
									corev1.ResourceMemory: resource.MustParse("200Mi"),
								},
								Max: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("500m"),
									corev1.ResourceMemory: resource.MustParse("500Mi"),
								},
							},
						},
					},
				},
			},
			expectedResourceRequirements: &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("300m"),
					corev1.ResourceMemory: resource.MustParse("200Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("300m"),
					corev1.ResourceMemory: resource.MustParse("200Mi"),
				},
			},
			expectedErr: nil,
		},
		{
			name: "fails on higher resources then LimitRange max",
			resourceRequirements: &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("50Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("200m"),
					corev1.ResourceMemory: resource.MustParse("100Mi"),
				},
			},
			limitRanges: []*corev1.LimitRange{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "name",
						Namespace: "namespace",
					},
					Spec: corev1.LimitRangeSpec{
						Limits: []corev1.LimitRangeItem{
							{
								Type: corev1.LimitTypeContainer,
								Min: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("10m"),
									corev1.ResourceMemory: resource.MustParse("10Mi"),
								},
								Max: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("20m"),
									corev1.ResourceMemory: resource.MustParse("20Mi"),
								},
							},
						},
					},
				},
			},
			expectedResourceRequirements: nil,
			expectedErr: apierrors.NewAggregate([]error{
				fmt.Errorf("memory ask for 50Mi is higher then maximum memory from limitrange namespace/name"),
				fmt.Errorf("memory ask for 100Mi is higher then maximum memory from limitrange namespace/name"),
				fmt.Errorf("cpu ask for 100m is higher then maximum cpu from limitrange namespace/name"),
				fmt.Errorf("cpu ask for 200m is higher then maximum cpu from limitrange namespace/name"),
			}),
		},
		{
			name: "adjusts request to the LimitRange request ratio",
			resourceRequirements: &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("100Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("1000m"),
					corev1.ResourceMemory: resource.MustParse("1000Mi"),
				},
			},
			limitRanges: []*corev1.LimitRange{
				{
					Spec: corev1.LimitRangeSpec{
						Limits: []corev1.LimitRangeItem{
							{
								Type: corev1.LimitTypePod,
								MaxLimitRequestRatio: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("5"),
									corev1.ResourceMemory: resource.MustParse("4"),
								},
							},
						},
					},
				},
			},
			expectedResourceRequirements: &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("200m"),
					corev1.ResourceMemory: resource.MustParse("250Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("1000m"),
					corev1.ResourceMemory: resource.MustParse("1000Mi"),
				},
			},
			expectedErr: nil,
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			err := adjustContainerResourceRequirements(tc.resourceRequirements, tc.limitRanges)

			if !reflect.DeepEqual(err, tc.expectedErr) {
				t.Errorf("expected error %v, got %v", tc.expectedErr, err)
			}
			if err != nil {
				return
			}

			if !apiequality.Semantic.DeepEqual(tc.resourceRequirements, tc.expectedResourceRequirements) {
				t.Errorf("actual ResourceRequirements differed from expected: expected %+v, got %+v", tc.expectedResourceRequirements, tc.resourceRequirements)
			}
		})
	}
}

func TestFilterOutAnnotations(t *testing.T) {
	tt := []struct {
		name                string
		annotations         map[string]string
		expectedAnnotations map[string]string
	}{
		{
			name:                "nil annotations",
			annotations:         nil,
			expectedAnnotations: nil,
		},
		{
			name: "filters correctly",
			annotations: map[string]string{
				"http.exposer.acme.openshift.io/filter-out-annotations": "^matc[h]ing$",
				"foo": "bar",
				"haproxy.router.openshift.io/ip_whitelist": "10.0.0.0/16",
				"matching": "42",
			},
			expectedAnnotations: map[string]string{
				"http.exposer.acme.openshift.io/filter-out-annotations": "^matc[h]ing$",
				"foo": "bar",
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			filterOutAnnotations(tc.annotations)

			if !apiequality.Semantic.DeepEqual(tc.annotations, tc.expectedAnnotations) {
				t.Errorf("expected annotations differ: expected %+v, got %+v", tc.expectedAnnotations, tc.annotations)
			}
		})
	}
}

func TestFilterOutLabels(t *testing.T) {
	tt := []struct {
		name           string
		labels         map[string]string
		annotations    map[string]string
		expectedLabels map[string]string
	}{
		{
			name:           "nil annotations",
			labels:         nil,
			annotations:    nil,
			expectedLabels: nil,
		},
		{
			name: "filters correctly",
			annotations: map[string]string{
				"http.exposer.acme.openshift.io/filter-out-labels": "^matc[h]ing$",
			},
			labels: map[string]string{
				"foo":      "bar",
				"matching": "42",
			},
			expectedLabels: map[string]string{
				"foo": "bar",
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			var annotationsCopy map[string]string
			if tc.annotations != nil {
				annotationsCopy = map[string]string{}
				for k, v := range tc.annotations {
					annotationsCopy[k] = v
				}
			}

			filterOutLabels(tc.labels, tc.annotations)

			if !reflect.DeepEqual(tc.annotations, annotationsCopy) {
				t.Errorf("annotations were changed: expected %+v, got %+v", annotationsCopy, tc.annotations)
			}

			if !apiequality.Semantic.DeepEqual(tc.labels, tc.expectedLabels) {
				t.Errorf("expected labels differ: expected %+v, got %+v", tc.expectedLabels, tc.labels)
			}
		})
	}
}

func generateTestCertificate(t *testing.T, hosts []string, notBefore, notAfter time.Time) *cert.CertPemData {
	t.Helper()

	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := cryptorand.Int(cryptorand.Reader, serialNumberLimit)
	if err != nil {
		t.Fatalf("failed to generate serial number: %v", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"openshift-acme"},
		},
		NotBefore: notBefore,
		NotAfter:  notAfter,

		DNSNames: hosts,

		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(cryptorand.Reader, &template, &template, key.Public(), key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	certBuffer := &bytes.Buffer{}
	if err := pem.Encode(certBuffer, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		t.Fatalf("failed to encode certificate: %v", err)
	}

	return &cert.CertPemData{
		Crt: certBuffer.Bytes(),
		Key: pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key),
		}),
	}
}

func TestNeedsCertKey(t *testing.T) {
	// Use a fixed, zero-nanosecond timestamp: x509 certs round-trip NotBefore/
	// NotAfter at 1-second precision, so sub-second components here would
	// desync the in-memory "now" from the parsed certificate's timestamps.
	now := time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC)
	const host = "example.com"

	healthyCert := generateTestCertificate(t, []string{host}, now.Add(-20*24*time.Hour), now.Add(80*24*time.Hour))
	renewalCert := generateTestCertificate(t, []string{host}, now.Add(-70*24*time.Hour), now.Add(30*24*time.Hour))
	expiredCert := generateTestCertificate(t, []string{host}, now.Add(-1000*24*time.Hour), now.Add(-1*24*time.Hour))
	mismatchedHostCert := generateTestCertificate(t, []string{"other.example.com"}, now.Add(-1*time.Hour), now.Add(1000*time.Hour))

	// Generate a certificate and evaluate it both just inside and just outside its
	// deterministic proactive renewal threshold in [lifetime/3, lifetime/2).
	proactiveBaseCert := generateTestCertificate(t, []string{host}, now.Add(-60*24*time.Hour), now.Add(40*24*time.Hour))
	parsedProactiveCert, err := proactiveBaseCert.Certificate()
	if err != nil {
		t.Fatalf("failed to parse proactive test cert: %v", err)
	}
	proactiveThreshold := proactiveRenewalThreshold(parsedProactiveCert, 100*24*time.Hour)
	if proactiveThreshold < (100*24*time.Hour)/3 || proactiveThreshold >= (100*24*time.Hour)/2 {
		t.Fatalf("expected proactiveThreshold in [lifetime/3, lifetime/2), got %v", proactiveThreshold)
	}

	// 64-day, 47-day, and 160-hour (shortlived) Let's Encrypt certificate lifecycles
	healthy64DayCert := generateTestCertificate(t, []string{host}, now.Add(-14*24*time.Hour), now.Add(50*24*time.Hour))
	parsedHealthy64, _ := healthy64DayCert.Certificate()
	threshold64 := proactiveRenewalThreshold(parsedHealthy64, 64*24*time.Hour)

	renewal64DayCert := generateTestCertificate(t, []string{host}, now.Add(-44*24*time.Hour), now.Add(20*24*time.Hour))

	healthy47DayCert := generateTestCertificate(t, []string{host}, now.Add(-7*24*time.Hour), now.Add(40*24*time.Hour))
	parsedHealthy47, _ := healthy47DayCert.Certificate()
	threshold47 := proactiveRenewalThreshold(parsedHealthy47, 47*24*time.Hour)

	renewal47DayCert := generateTestCertificate(t, []string{host}, now.Add(-32*24*time.Hour), now.Add(15*24*time.Hour))

	healthyShortLivedCert := generateTestCertificate(t, []string{host}, now.Add(-40*time.Hour), now.Add(120*time.Hour))
	parsedHealthyShortLived, _ := healthyShortLivedCert.Certificate()
	thresholdShortLived := proactiveRenewalThreshold(parsedHealthyShortLived, 160*time.Hour)

	renewalShortLivedCert := generateTestCertificate(t, []string{host}, now.Add(-110*time.Hour), now.Add(50*time.Hour))

	futureCert := generateTestCertificate(t, []string{host}, now.Add(30*time.Minute), now.Add(90*24*time.Hour))
	farFutureCert := generateTestCertificate(t, []string{host}, now.Add(365*24*time.Hour), now.Add(455*24*time.Hour))
	invertedCert := generateTestCertificate(t, []string{host}, now.Add(30*time.Minute), now.Add(-30*time.Minute))

	parsedHealthy100, _ := healthyCert.Certificate()
	threshold100 := proactiveRenewalThreshold(parsedHealthy100, 100*24*time.Hour)

	tt := []struct {
		name            string
		evalTime        time.Time
		route           *routev1.Route
		expectedReason  string
		expectedRequeue time.Duration
		expectedErr     error
	}{
		{
			name:           "missing CertKey - nil TLS",
			evalTime:       now,
			route:          &routev1.Route{Spec: routev1.RouteSpec{Host: host}},
			expectedReason: "Route is missing CertKey",
		},
		{
			name:     "missing CertKey - empty cert and key",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{Host: host, TLS: &routev1.TLSConfig{}},
			},
			expectedReason: "Route is missing CertKey",
		},
		{
			name:     "missing CertKey - key present but certificate empty",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{Host: host, TLS: &routev1.TLSConfig{Key: "somekey"}},
			},
			expectedReason: "Route is missing CertKey",
		},
		{
			name:     "hostname mismatch",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(mismatchedHostCert.Crt),
						Key:         string(mismatchedHostCert.Key),
					},
				},
			},
			expectedReason: "Existing certificate doesn't match hostname",
		},
		{
			name:     "already expired",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(expiredCert.Crt),
						Key:         string(expiredCert.Key),
					},
				},
			},
			expectedReason: "Already expired",
		},
		{
			name:     "in renewal period",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(renewalCert.Crt),
						Key:         string(renewalCert.Key),
					},
				},
			},
			expectedReason: "In renewal period",
		},
		{
			name:     "proactive renewal window - at deterministic threshold triggers renewal",
			evalTime: parsedProactiveCert.NotAfter.Add(-proactiveThreshold),
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(proactiveBaseCert.Crt),
						Key:         string(proactiveBaseCert.Key),
					},
				},
			},
			expectedReason:  "Proactive renewal",
			expectedRequeue: 0,
		},
		{
			name:     "proactive renewal window - 1 hour before deterministic threshold schedules exact requeue",
			evalTime: parsedProactiveCert.NotAfter.Add(-proactiveThreshold - time.Hour),
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(proactiveBaseCert.Crt),
						Key:         string(proactiveBaseCert.Key),
					},
				},
			},
			expectedReason:  "",
			expectedRequeue: time.Hour,
		},
		{
			name:     "healthy cert - no renewal needed",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(healthyCert.Crt),
						Key:         string(healthyCert.Key),
					},
				},
			},
			expectedReason:  "",
			expectedRequeue: 80*24*time.Hour - threshold100,
		},
		{
			name:     "64-day cert - healthy schedules requeue at deterministic threshold",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(healthy64DayCert.Crt),
						Key:         string(healthy64DayCert.Key),
					},
				},
			},
			expectedReason:  "",
			expectedRequeue: 50*24*time.Hour - threshold64,
		},
		{
			name:     "64-day cert - in renewal period",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(renewal64DayCert.Crt),
						Key:         string(renewal64DayCert.Key),
					},
				},
			},
			expectedReason: "In renewal period",
		},
		{
			name:     "47-day cert - healthy schedules requeue at deterministic threshold",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(healthy47DayCert.Crt),
						Key:         string(healthy47DayCert.Key),
					},
				},
			},
			expectedReason:  "",
			expectedRequeue: 40*24*time.Hour - threshold47,
		},
		{
			name:     "47-day cert - in renewal period",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(renewal47DayCert.Crt),
						Key:         string(renewal47DayCert.Key),
					},
				},
			},
			expectedReason: "In renewal period",
		},
		{
			name:     "shortlived 160h cert - healthy schedules requeue at deterministic threshold",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(healthyShortLivedCert.Crt),
						Key:         string(healthyShortLivedCert.Key),
					},
				},
			},
			expectedReason:  "",
			expectedRequeue: 120*time.Hour - thresholdShortLived,
		},
		{
			name:     "shortlived 160h cert - in renewal period",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(renewalShortLivedCert.Crt),
						Key:         string(renewalShortLivedCert.Key),
					},
				},
			},
			expectedReason: "In renewal period",
		},
		{
			name:     "not yet valid - requeue at NotBefore",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(futureCert.Crt),
						Key:         string(futureCert.Key),
					},
				},
			},
			expectedReason:  "",
			expectedRequeue: 30 * time.Minute,
		},
		{
			name:     "not yet valid - requeue delay is bounded",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(farFutureCert.Crt),
						Key:         string(farFutureCert.Key),
					},
				},
			},
			expectedReason:  "",
			expectedRequeue: time.Hour,
		},
		{
			name:     "malformed cert with NotAfter before NotBefore is treated as expired",
			evalTime: now,
			route: &routev1.Route{
				Spec: routev1.RouteSpec{
					Host: host,
					TLS: &routev1.TLSConfig{
						Certificate: string(invertedCert.Crt),
						Key:         string(invertedCert.Key),
					},
				},
			},
			expectedReason: "Already expired",
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			reason, requeueAfter, err := needsCertKey(tc.evalTime, tc.route)

			if !reflect.DeepEqual(err, tc.expectedErr) {
				t.Errorf("expected error %v, got %v", tc.expectedErr, err)
			}
			if reason != tc.expectedReason {
				t.Errorf("expected reason %q, got %q", tc.expectedReason, reason)
			}
			if requeueAfter != tc.expectedRequeue {
				t.Errorf("expected requeueAfter %v, got %v", tc.expectedRequeue, requeueAfter)
			}
		})
	}
}

func TestExposerPodSecurityContext(t *testing.T) {
	trueVal := true
	expected := &corev1.PodSecurityContext{
		RunAsNonRoot: &trueVal,
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}

	got := exposerPodSecurityContext()

	if !apiequality.Semantic.DeepEqual(got, expected) {
		t.Errorf("unexpected PodSecurityContext: expected %+v, got %+v", expected, got)
	}
}

func TestExposerContainerSecurityContext(t *testing.T) {
	trueVal := true
	falseVal := false
	expected := &corev1.SecurityContext{
		AllowPrivilegeEscalation: &falseVal,
		ReadOnlyRootFilesystem:   &trueVal,
		Capabilities: &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
	}

	got := exposerContainerSecurityContext()

	if !apiequality.Semantic.DeepEqual(got, expected) {
		t.Errorf("unexpected SecurityContext: expected %+v, got %+v", expected, got)
	}
}

func newTestRouteController() (*RouteController, *routeclientset.Clientset, kubeinformers.Interface, routeinformers.Interface) {
	kubeClient := fake.NewSimpleClientset()
	routeClient := routeclientset.NewSimpleClientset()

	kubeInf := kubeinformers.NewKubeInformersForNamespaces(kubeClient, []string{""})
	routeInf := routeinformers.NewRouteInformersForNamespaces(routeClient, []string{""})

	rc := NewRouteController(
		"kubernetes.io/tls-acme",
		1*time.Second,
		1*time.Minute,
		2048,
		"",
		"exposer:latest",
		"default",
		kubeClient,
		kubeInf,
		routeClient,
		routeInf,
	)

	return rc, routeClient, kubeInf, routeInf
}

func TestSync_ContextTimeout(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	rc, _, kubeInf, routeInf := newTestRouteController()

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-issuer",
			Namespace: "default",
		},
		Data: map[string]string{
			"cert-issuer.types.acme.openshift.io": `type: ACME
secretName: letsencrypt-live
acmeCertIssuer:
  directoryURL: ` + ts.URL,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer().GetIndexer().Add(cm)

	key, _ := rsa.GenerateKey(cryptorand.Reader, 2048)
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "letsencrypt-live",
			Namespace: "default",
		},
		Data: map[string][]byte{
			corev1.TLSCertKey:       []byte(ts.URL),
			corev1.TLSPrivateKeyKey: keyPem,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(secret)

	route := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-route",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/tls-acme":             "true",
				"acme.openshift.io/cert-issuer-name": "test-issuer",
			},
		},
		Spec: routev1.RouteSpec{
			Host: "example.com",
		},
		Status: routev1.RouteStatus{
			Ingress: []routev1.RouteIngress{
				{
					Conditions: []routev1.RouteIngressCondition{
						{
							Type:   routev1.RouteAdmitted,
							Status: corev1.ConditionTrue,
						},
					},
				},
			},
		},
	}
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

	rc.acmeTimeout = 100 * time.Millisecond

	err := rc.sync(context.Background(), "default/test-route")

	if err == nil {
		t.Fatalf("Expected an error from sync due to ACME timeout, got nil")
	}
	if !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Errorf("Expected context deadline exceeded error, got: %v", err)
	}
}
func TestUpdateStatus_MergePatch(t *testing.T) {
	rc, routeClient, _, _ := newTestRouteController()
	ctx := context.TODO()

	route := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-route",
			Namespace: "default",
			// Annotations deliberately left nil to test the nil-map nil-pointer issue!
		},
	}
	_, _ = routeClient.RouteV1().Routes("default").Create(ctx, route, metav1.CreateOptions{})

	status := &api.Status{
		ObservedGeneration: 1,
		ProvisioningStatus: api.CertProvisioningStatus{
			StartedAt:   time.Now(),
			OrderURI:    "http://example.com/order",
			OrderStatus: "pending",
		},
	}

	patched := false
	routeClient.PrependReactor("patch", "routes", func(action coretesting.Action) (handled bool, ret runtime.Object, err error) {
		patchAction := action.(coretesting.PatchAction)

		if patchAction.GetPatchType() != types.MergePatchType {
			t.Errorf("Expected MergePatchType, got %v", patchAction.GetPatchType())
		}

		patchData := patchAction.GetPatch()
		var payload map[string]interface{}
		if err := json.Unmarshal(patchData, &payload); err != nil {
			t.Fatalf("Failed to parse patch data: %v", err)
		}

		metadata, ok := payload["metadata"].(map[string]interface{})
		if !ok {
			t.Fatalf("Patch missing metadata block: %v", payload)
		}

		annotations, ok := metadata["annotations"].(map[string]interface{})
		if !ok {
			t.Fatalf("Patch missing annotations block: %v", metadata)
		}

		if _, exists := annotations[api.AcmeStatusAnnotation]; !exists {
			t.Errorf("Patch missing %q annotation, got: %v", api.AcmeStatusAnnotation, annotations)
		}

		patched = true
		return true, route, nil
	})

	err := rc.updateStatus(ctx, route, status)
	if err != nil {
		t.Fatalf("updateStatus failed: %v", err)
	}

	if !patched {
		t.Error("Expected Patch reactor to be invoked")
	}
}

func TestSetStatus_CompactJSON(t *testing.T) {
	status := &api.Status{
		ObservedGeneration: 2,
		ProvisioningStatus: api.CertProvisioningStatus{
			OrderURI:    "https://acme.example/order/1",
			OrderStatus: "pending",
		},
	}
	obj := metav1.ObjectMeta{
		Name:       "test-route",
		Namespace:  "default",
		Generation: 7,
	}

	if err := setStatus(&obj, status); err != nil {
		t.Fatalf("setStatus failed: %v", err)
	}

	if status.ObservedGeneration != 2 {
		t.Errorf("expected caller status.ObservedGeneration to remain 2, got %d", status.ObservedGeneration)
	}

	ann, ok := obj.Annotations[api.AcmeStatusAnnotation]
	if !ok || ann == "" {
		t.Fatalf("expected %q annotation to be populated", api.AcmeStatusAnnotation)
	}
	if !json.Valid([]byte(ann)) {
		t.Fatalf("expected valid JSON in status annotation, got %q", ann)
	}
	if strings.Contains(ann, "\n") {
		t.Errorf("expected single-line compact JSON without newlines, got %q", ann)
	}
	if strings.Contains(ann, "0001-01-01T00:00:00Z") {
		t.Errorf("expected zero time.Time fields to be omitted, got %q", ann)
	}
	if strings.Contains(ann, "startedAt") || strings.Contains(ann, "earliestAttemptAt") {
		t.Errorf("expected zero startedAt and earliestAttemptAt keys to be omitted, got %q", ann)
	}

	var decoded api.Status
	if err := json.Unmarshal([]byte(ann), &decoded); err != nil {
		t.Fatalf("failed to unmarshal status annotation: %v", err)
	}
	if decoded.ObservedGeneration != 7 {
		t.Errorf("expected serialized observedGeneration 7, got %d", decoded.ObservedGeneration)
	}
	if decoded.ProvisioningStatus.OrderURI != status.ProvisioningStatus.OrderURI {
		t.Errorf("expected serialized orderURI %q, got %q", status.ProvisioningStatus.OrderURI, decoded.ProvisioningStatus.OrderURI)
	}
}

func TestUpdateStatus_NoOpWhenUnchanged(t *testing.T) {
	ctx := context.Background()
	startedAt := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

	t.Run("compact JSON unchanged records zero patch actions", func(t *testing.T) {
		rc, routeClient, _, _ := newTestRouteController()
		status := &api.Status{
			ProvisioningStatus: api.CertProvisioningStatus{
				StartedAt:   startedAt,
				OrderURI:    "https://acme.example/order/1",
				OrderStatus: "pending",
			},
		}
		route := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "test-route",
				Namespace:  "default",
				Generation: 3,
			},
		}
		if err := setStatus(&route.ObjectMeta, status); err != nil {
			t.Fatalf("setStatus failed: %v", err)
		}
		_, _ = routeClient.RouteV1().Routes("default").Create(ctx, route, metav1.CreateOptions{})
		routeClient.ClearActions()

		if err := rc.updateStatus(ctx, route, status); err != nil {
			t.Fatalf("updateStatus failed: %v", err)
		}

		for _, action := range routeClient.Actions() {
			if action.GetVerb() == "patch" {
				t.Errorf("expected 0 patch actions when status annotation is unchanged, got patch: %#v", action)
			}
		}
	})

	t.Run("legacy multi-line YAML migrates to compact JSON with one patch", func(t *testing.T) {
		rc, routeClient, _, _ := newTestRouteController()
		legacyYAML := "observedGeneration: 3\nprovisioningStatus:\n  orderStatus: pending\n  orderURI: https://acme.example/order/1\n  startedAt: \"2026-04-01T12:00:00Z\"\n"
		route := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "test-route",
				Namespace:  "default",
				Generation: 3,
				Annotations: map[string]string{
					api.AcmeStatusAnnotation: legacyYAML,
				},
			},
		}
		status, err := rc.getStatus(route)
		if err != nil {
			t.Fatalf("getStatus failed: %v", err)
		}

		_, _ = routeClient.RouteV1().Routes("default").Create(ctx, route, metav1.CreateOptions{})
		routeClient.ClearActions()

		if err := rc.updateStatus(ctx, route, status); err != nil {
			t.Fatalf("updateStatus failed: %v", err)
		}

		var patchActions []coretesting.PatchAction
		for _, action := range routeClient.Actions() {
			if action.GetVerb() == "patch" {
				patchActions = append(patchActions, action.(coretesting.PatchAction))
			}
		}
		if len(patchActions) != 1 {
			t.Fatalf("expected 1 patch action migrating legacy YAML to compact JSON, got %d", len(patchActions))
		}

		var payload struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(patchActions[0].GetPatch(), &payload); err != nil {
			t.Fatalf("failed to unmarshal patch payload: %v", err)
		}
		patchedAnn := payload.Metadata.Annotations[api.AcmeStatusAnnotation]
		if !json.Valid([]byte(patchedAnn)) {
			t.Errorf("expected patched annotation to be valid JSON, got %q", patchedAnn)
		}
		if strings.Contains(patchedAnn, "\n") {
			t.Errorf("expected patched annotation to be single-line compact JSON, got %q", patchedAnn)
		}
	})
}

func TestGetStatus_LegacyYAMLAndJSON(t *testing.T) {
	startedAt := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	earliestAttemptAt := time.Date(2026, 4, 1, 12, 5, 0, 0, time.UTC)

	expectedPopulated := &api.Status{
		ObservedGeneration: 4,
		ProvisioningStatus: api.CertProvisioningStatus{
			StartedAt:         startedAt,
			EarliestAttemptAt: earliestAttemptAt,
			Failures:          2,
			OrderURI:          "https://acme.example/order/42",
			OrderStatus:       "invalid",
			AccountHash:       "acct-hash-1",
		},
	}

	legacyYAML := `observedGeneration: 4
provisioningStatus:
  accountHash: acct-hash-1
  earliestAttemptAt: "2026-04-01T12:05:00Z"
  failures: 2
  orderStatus: invalid
  orderURI: https://acme.example/order/42
  startedAt: "2026-04-01T12:00:00Z"
`
	compactJSON := `{"observedGeneration":4,"provisioningStatus":{"startedAt":"2026-04-01T12:00:00Z","earliestAttemptAt":"2026-04-01T12:05:00Z","failures":2,"orderURI":"https://acme.example/order/42","orderStatus":"invalid","accountHash":"acct-hash-1"}}`

	tt := []struct {
		name        string
		annotations map[string]string
		expected    *api.Status
	}{
		{
			name: "legacy multi-line YAML",
			annotations: map[string]string{
				api.AcmeStatusAnnotation: legacyYAML,
			},
			expected: expectedPopulated,
		},
		{
			name: "compact JSON",
			annotations: map[string]string{
				api.AcmeStatusAnnotation: compactJSON,
			},
			expected: expectedPopulated,
		},
		{
			name: "empty annotation",
			annotations: map[string]string{
				api.AcmeStatusAnnotation: "",
			},
			expected: &api.Status{},
		},
		{
			name:        "nil annotations",
			annotations: nil,
			expected:    &api.Status{},
		},
	}

	rc, _, _, _ := newTestRouteController()
	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			route := &routev1.Route{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "test-route",
					Namespace:   "default",
					Annotations: tc.annotations,
				},
			}
			got, err := rc.getStatus(route)
			if err != nil {
				t.Fatalf("getStatus failed: %v", err)
			}
			if !reflect.DeepEqual(got, tc.expected) {
				t.Errorf("decoded status mismatch:\n got: %#v\nwant: %#v", got, tc.expected)
			}
		})
	}
}

type recordingRateLimitingQueue struct {
	workqueue.TypedRateLimitingInterface[string]
	addedAfter map[string]time.Duration
}

func (q *recordingRateLimitingQueue) AddAfter(item string, duration time.Duration) {
	q.addedAfter[item] = duration
	q.TypedRateLimitingInterface.AddAfter(item, duration)
}

func newAdmittedTestRouteWithCert(certData *cert.CertPemData) *routev1.Route {
	return &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-route",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/tls-acme": "true",
			},
		},
		Spec: routev1.RouteSpec{
			Host: "example.com",
			TLS: &routev1.TLSConfig{
				Certificate: string(certData.Crt),
				Key:         string(certData.Key),
			},
		},
		Status: routev1.RouteStatus{
			Ingress: []routev1.RouteIngress{
				{
					Conditions: []routev1.RouteIngressCondition{
						{
							Type:   routev1.RouteAdmitted,
							Status: corev1.ConditionTrue,
						},
					},
				},
			},
		},
	}
}

func attachRecordingQueue(rc *RouteController) *recordingRateLimitingQueue {
	recorderQueue := &recordingRateLimitingQueue{
		TypedRateLimitingInterface: rc.queue,
		addedAfter:                 make(map[string]time.Duration),
	}
	rc.queue = recorderQueue
	return recorderQueue
}

func TestSync_SchedulesRenewalRequeueForHealthyCert(t *testing.T) {
	rc, _, _, routeInf := newTestRouteController()
	recorderQueue := attachRecordingQueue(rc)

	now := time.Now()
	// 47-day Let's Encrypt certificate issued 7 days ago (40 days remaining;
	// proactive renewal window is [lifetime/3, lifetime/2)).
	certData := generateTestCertificate(t, []string{"example.com"}, now.Add(-7*24*time.Hour), now.Add(40*24*time.Hour))
	parsedCert, err := certData.Certificate()
	if err != nil {
		t.Fatalf("failed to parse test cert: %v", err)
	}
	threshold := proactiveRenewalThreshold(parsedCert, 47*24*time.Hour)

	route := newAdmittedTestRouteWithCert(certData)
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

	err = rc.sync(context.Background(), "default/test-route")
	if err != nil {
		t.Fatalf("sync failed: %v", err)
	}

	delay, ok := recorderQueue.addedAfter["default/test-route"]
	if !ok {
		t.Fatal("expected Route to be scheduled via queue.AddAfter for future renewal check, but it was not")
	}

	expectedDelay := 40*24*time.Hour - threshold
	// Allow a few seconds tolerance for wall-clock advancement between cert generation and sync().
	if diff := delay - expectedDelay; diff < -10*time.Second || diff > 10*time.Second {
		t.Errorf("expected requeue delay ~%v, got %v (diff %v)", expectedDelay, delay, diff)
	}
}

func TestSync_RequeuesNotYetValidCertInsteadOfReissuing(t *testing.T) {
	rc, _, _, routeInf := newTestRouteController()
	recorderQueue := attachRecordingQueue(rc)

	// The controller clock is 30 minutes behind the CA.
	notBefore := time.Now().Add(30 * time.Minute).Truncate(time.Second)
	certData := generateTestCertificate(t, []string{"example.com"}, notBefore, notBefore.Add(90*24*time.Hour))

	route := newAdmittedTestRouteWithCert(certData)
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

	// There is no issuer available, so trying to order a new certificate would fail.
	before := time.Now()
	if err := rc.sync(context.Background(), "default/test-route"); err != nil {
		t.Fatalf("expected sync not to order a new certificate, got: %v", err)
	}
	after := time.Now()

	delay, ok := recorderQueue.addedAfter["default/test-route"]
	if !ok {
		t.Fatal("expected Route to be requeued for when its certificate becomes valid, but it was not")
	}
	minDelay := notBefore.Sub(after)
	maxDelay := notBefore.Sub(before)
	if delay < minDelay || delay > maxDelay {
		t.Errorf("expected requeue delay in [%v, %v], got %v", minDelay, maxDelay, delay)
	}
}

func TestSync_DoesNotScheduleRenewalRequeueWhenContinuingPendingOrder(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	rc, routeClient, kubeInf, routeInf := newTestRouteController()
	recorderQueue := &recordingRateLimitingQueue{
		TypedRateLimitingInterface: rc.queue,
		addedAfter:                 make(map[string]time.Duration),
	}
	rc.queue = recorderQueue

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-issuer",
			Namespace: "default",
		},
		Data: map[string]string{
			"cert-issuer.types.acme.openshift.io": `type: ACME
secretName: letsencrypt-live
acmeCertIssuer:
  directoryURL: ` + ts.URL,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer().GetIndexer().Add(cm)

	key, _ := rsa.GenerateKey(cryptorand.Reader, 2048)
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "letsencrypt-live",
			Namespace: "default",
		},
		Data: map[string][]byte{
			corev1.TLSCertKey:       []byte(ts.URL),
			corev1.TLSPrivateKeyKey: keyPem,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(secret)

	now := time.Now()
	// Healthy certificate (lifetime=64d, remains=50d) with an active pending order in flight
	certData := generateTestCertificate(t, []string{"example.com"}, now.Add(-14*24*time.Hour), now.Add(50*24*time.Hour))

	route := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-route",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/tls-acme":             "true",
				"acme.openshift.io/cert-issuer-name": "test-issuer",
				api.AcmeStatusAnnotation:             `{"provisioningStatus":{"orderURI":"` + ts.URL + `/order/1","orderStatus":"pending"}}`,
			},
		},
		Spec: routev1.RouteSpec{
			Host: "example.com",
			TLS: &routev1.TLSConfig{
				Certificate: string(certData.Crt),
				Key:         string(certData.Key),
			},
		},
		Status: routev1.RouteStatus{
			Ingress: []routev1.RouteIngress{
				{
					Conditions: []routev1.RouteIngressCondition{
						{
							Type:   routev1.RouteAdmitted,
							Status: corev1.ConditionTrue,
						},
					},
				},
			},
		},
	}
	_, _ = routeClient.RouteV1().Routes("default").Create(context.Background(), route, metav1.CreateOptions{})
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

	err := rc.sync(context.Background(), "default/test-route")
	if err != nil {
		t.Fatalf("sync failed: %v", err)
	}

	if delay, ok := recorderQueue.addedAfter["default/test-route"]; ok {
		t.Errorf("expected no long-horizon renewal requeue while continuing pending order, got %v", delay)
	}
}

func TestProactiveRenewalThreshold(t *testing.T) {
	now := time.Now()
	certA := generateTestCertificate(t, []string{"a.example.com"}, now, now.Add(47*24*time.Hour))
	parsedA, err := certA.Certificate()
	if err != nil {
		t.Fatalf("failed to parse certA: %v", err)
	}

	if got := proactiveRenewalThreshold(parsedA, 0); got != 0 {
		t.Errorf("expected 0 threshold for zero lifetime, got %v", got)
	}
	if got := proactiveRenewalThreshold(parsedA, -6*time.Hour); got != -2*time.Hour {
		t.Errorf("expected lifetime/3 (-2h) for negative lifetime, got %v", got)
	}

	lifetime := 47 * 24 * time.Hour
	first := proactiveRenewalThreshold(parsedA, lifetime)
	second := proactiveRenewalThreshold(parsedA, lifetime)
	if first != second {
		t.Errorf("expected deterministic threshold for identical cert, got %v != %v", first, second)
	}

	seen := map[time.Duration]bool{first: true}
	for i := 0; i < 5; i++ {
		c := generateTestCertificate(t, []string{fmt.Sprintf("host-%d.example.com", i)}, now, now.Add(lifetime))
		parsed, err := c.Certificate()
		if err != nil {
			t.Fatalf("failed to parse cert %d: %v", i, err)
		}
		th := proactiveRenewalThreshold(parsed, lifetime)
		if th < lifetime/3 || th >= lifetime/2 {
			t.Errorf("expected threshold in [lifetime/3, lifetime/2), got %v", th)
		}
		seen[th] = true
	}
	if len(seen) < 2 {
		t.Errorf("expected distinct certificates to produce distinct thresholds across the window, got %d unique value(s)", len(seen))
	}
}

func TestCertProfileForRoute(t *testing.T) {
	routeWithOverride := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Annotations: map[string]string{
				api.AcmeCertProfile: "  shortlived  ",
			},
		},
	}
	routeWithWhitespaceOnly := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Annotations: map[string]string{
				api.AcmeCertProfile: "   ",
			},
		},
	}
	routeWithoutOverride := &routev1.Route{}

	if got := certProfileForRoute(routeWithOverride, "tlsserver"); got != "shortlived" {
		t.Errorf("expected trimmed route annotation override %q, got %q", "shortlived", got)
	}
	if got := certProfileForRoute(routeWithWhitespaceOnly, "  tlsserver  "); got != "tlsserver" {
		t.Errorf("expected whitespace-only annotation to fall back to trimmed default %q, got %q", "tlsserver", got)
	}
	if got := certProfileForRoute(routeWithoutOverride, "tlsserver"); got != "tlsserver" {
		t.Errorf("expected default profile fallback %q, got %q", "tlsserver", got)
	}
	if got := certProfileForRoute(nil, "  classic  "); got != "classic" {
		t.Errorf("expected nil route to return trimmed default profile %q, got %q", "classic", got)
	}
	if got := certProfileForRoute(routeWithoutOverride, "   "); got != "" {
		t.Errorf("expected empty profile when neither route nor default sets one, got %q", got)
	}
}

func TestRewriteNewOrderJWSWithProfile_EdgeCases(t *testing.T) {
	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	// Empty payload (e.g. POST-as-GET) should be returned unchanged
	postAsGet := []byte(`{"protected":"eyJhbGciOiJSUzI1NiJ9","payload":"","signature":"c2ln"}`)
	out, err := rewriteNewOrderJWSWithProfile(postAsGet, "tlsserver", key)
	if err != nil {
		t.Fatalf("unexpected error for empty payload JWS: %v", err)
	}
	if !bytes.Equal(out, postAsGet) {
		t.Errorf("expected empty-payload JWS to be returned unchanged, got %s", string(out))
	}

	// Malformed JSON should return an error
	if _, err := rewriteNewOrderJWSWithProfile([]byte(`not-json`), "tlsserver", key); err == nil {
		t.Errorf("expected error for malformed JWS JSON, got nil")
	}
}

func TestSync_AuthorizeOrderWithProfile(t *testing.T) {
	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	var (
		receivedProfile     string
		receivedIdentifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		}
		signatureVerifyErr error
		includeProfiles    = true
	)
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			if !includeProfiles {
				_, _ = fmt.Fprintf(w, `{
					"newNonce": %q,
					"newAccount": %q,
					"newOrder": %q
				}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
				return
			}
			_, _ = fmt.Fprintf(w, `{
				"newNonce": %q,
				"newAccount": %q,
				"newOrder": %q,
				"meta": {
					"profiles": {
						"classic": "Classic 64-day/45-day profile",
						"tlsserver": "Modern 45-day profile",
						"shortlived": "Short-lived 160-hour profile"
					}
				}
			}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/new-account":
			w.Header().Set("Location", ts.URL+"/account/1")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"valid"}`))
		case "/new-order":
			body, _ := io.ReadAll(r.Body)
			var jws struct {
				Protected string `json:"protected"`
				Payload   string `json:"payload"`
				Signature string `json:"signature"`
			}
			_ = json.Unmarshal(body, &jws)
			sigBytes, decErr := base64.RawURLEncoding.DecodeString(jws.Signature)
			if decErr != nil {
				signatureVerifyErr = decErr
			} else {
				digest := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
				signatureVerifyErr = rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sigBytes)
			}

			payloadBytes, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var orderReq struct {
				Profile     string `json:"profile"`
				Identifiers []struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"identifiers"`
			}
			_ = json.Unmarshal(payloadBytes, &orderReq)
			receivedProfile = orderReq.Profile
			receivedIdentifiers = orderReq.Identifiers

			w.Header().Set("Location", ts.URL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"status":"pending","authorizations":[%q]}`, ts.URL+"/authz/1")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	rc, routeClient, kubeInf, routeInf := newTestRouteController()
	rc.certDefaultProfile = "tlsserver"

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-issuer",
			Namespace: "default",
		},
		Data: map[string]string{
			"cert-issuer.types.acme.openshift.io": `type: ACME
secretName: letsencrypt-live
acmeCertIssuer:
  directoryURL: ` + ts.URL + `/directory`,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer().GetIndexer().Add(cm)

	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "letsencrypt-live",
			Namespace: "default",
		},
		Data: map[string][]byte{
			corev1.TLSCertKey:       []byte(ts.URL),
			corev1.TLSPrivateKeyKey: keyPem,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(secret)

	route := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-route",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/tls-acme":             "true",
				"acme.openshift.io/cert-issuer-name": "test-issuer",
				api.AcmeCertProfile:                  "shortlived",
			},
		},
		Spec: routev1.RouteSpec{
			Host: "example.com",
		},
		Status: routev1.RouteStatus{
			Ingress: []routev1.RouteIngress{
				{
					Conditions: []routev1.RouteIngressCondition{
						{
							Type:   routev1.RouteAdmitted,
							Status: corev1.ConditionTrue,
						},
					},
				},
			},
		},
	}
	_, _ = routeClient.RouteV1().Routes("default").Create(context.Background(), route, metav1.CreateOptions{})
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

	if err := rc.sync(context.Background(), "default/test-route"); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	if signatureVerifyErr != nil {
		t.Errorf("expected valid RSA SHA-256 signature on rewritten newOrder JWS, got error: %v", signatureVerifyErr)
	}
	if receivedProfile != "shortlived" {
		t.Errorf("expected new-order payload to include route override profile %q, got %q", "shortlived", receivedProfile)
	}
	if len(receivedIdentifiers) != 1 || receivedIdentifiers[0].Value != "example.com" {
		t.Errorf("expected new-order payload to preserve domain identifier example.com, got %+v", receivedIdentifiers)
	}

	// Verify controller default profile is used when Route annotation is omitted
	routeDefaultProfile := route.DeepCopy()
	delete(routeDefaultProfile.Annotations, api.AcmeCertProfile)
	delete(routeDefaultProfile.Annotations, api.AcmeStatusAnnotation)
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Update(routeDefaultProfile)

	if err := rc.sync(context.Background(), "default/test-route"); err != nil {
		t.Fatalf("sync with default profile failed: %v", err)
	}
	if signatureVerifyErr != nil {
		t.Errorf("expected valid RSA SHA-256 signature on rewritten newOrder JWS, got error: %v", signatureVerifyErr)
	}
	if receivedProfile != "tlsserver" {
		t.Errorf("expected new-order payload to include controller default profile %q, got %q", "tlsserver", receivedProfile)
	}

	// Verify unsupported profile is rejected before order creation
	routeUnsupported := route.DeepCopy()
	routeUnsupported.Annotations[api.AcmeCertProfile] = "nonexistent-profile"
	delete(routeUnsupported.Annotations, api.AcmeStatusAnnotation)
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Update(routeUnsupported)

	err = rc.sync(context.Background(), "default/test-route")
	if err == nil || !strings.Contains(err.Error(), "does not advertise profile") {
		t.Errorf("expected error for unsupported profile, got: %v", err)
	}

	// Verify CA directory without meta.profiles returns clear error
	includeProfiles = false
	routeNoProfiles := route.DeepCopy()
	routeNoProfiles.Annotations[api.AcmeCertProfile] = "tlsserver"
	delete(routeNoProfiles.Annotations, api.AcmeStatusAnnotation)
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Update(routeNoProfiles)

	err = rc.sync(context.Background(), "default/test-route")
	if err == nil || !strings.Contains(err.Error(), "does not advertise support for profiles") {
		t.Errorf("expected error when CA does not advertise support for profiles, got: %v", err)
	}
}

type bodyCapturingRoundTripper struct {
	base     http.RoundTripper
	lastBody []byte
}

func (rt *bodyCapturingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}
	bodyBytes, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	if readErr == nil {
		rt.lastBody = bodyBytes
	}
	return resp, nil
}

func TestLiveLetsEncryptStagingIntegration(t *testing.T) {
	if os.Getenv("RUN_LETSENCRYPT_STAGING_TESTS") == "" {
		t.Skip("skipping live Let's Encrypt Staging integration test; set RUN_LETSENCRYPT_STAGING_TESTS=1 to enable")
	}

	const stagingDirectoryURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Register an ephemeral ACME account against live Let's Encrypt Staging
	accountKey, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	capturingRT := &bodyCapturingRoundTripper{base: http.DefaultTransport}
	client := &acme.Client{
		DirectoryURL: stagingDirectoryURL,
		Key:          accountKey,
		HTTPClient:   &http.Client{Transport: capturingRT},
		UserAgent:    "github.com/gordon-code/openshift-acme-ci-test",
	}
	account, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if err != nil {
		t.Fatalf("failed to register ephemeral account with Let's Encrypt Staging: %v", err)
	}
	t.Logf("Registered ephemeral Let's Encrypt Staging account: %s (status=%s)", account.URI, account.Status)

	// Deactivate the ephemeral account when the test finishes so we leave Staging clean
	defer func() {
		deactivateCtx, deactivateCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer deactivateCancel()
		if err := client.DeactivateReg(deactivateCtx); err != nil {
			t.Logf("warning: failed to deactivate ephemeral staging account: %v", err)
		} else {
			t.Logf("Deactivated ephemeral Let's Encrypt Staging account: %s", account.URI)
		}
	}()

	// 2. Set up RouteController backed by the live Let's Encrypt Staging issuer
	rc, routeClient, kubeInf, routeInf := newTestRouteController()
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "letsencrypt-staging",
			Namespace: "default",
		},
		Data: map[string]string{
			"cert-issuer.types.acme.openshift.io": `type: ACME
secretName: letsencrypt-staging
acmeCertIssuer:
  directoryURL: ` + stagingDirectoryURL,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer().GetIndexer().Add(cm)

	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(accountKey)})
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "letsencrypt-staging",
			Namespace: "default",
		},
		Data: map[string][]byte{
			corev1.TLSPrivateKeyKey: keyPem,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(secret)

	profiles := []struct {
		name        string
		profile     string
		expectError string
	}{
		{name: "default (no profile specified)", profile: ""},
		{name: "classic profile (64-day)", profile: "classic"},
		{name: "tlsserver profile (45-day)", profile: "tlsserver"},
		{name: "shortlived profile (160-hour)", profile: "shortlived"},
		{name: "invalid profile rejected via live directory check", profile: "invalid-profile-name", expectError: "does not advertise profile"},
	}

	for i, tc := range profiles {
		t.Run(tc.name, func(t *testing.T) {
			routeName := fmt.Sprintf("staging-route-%d", i)
			// Use a syntactically valid public-TLD domain for ACME order creation
			domain := fmt.Sprintf("ci-%s-%d.openshift-acme-test.com", utilrand.String(8), i)

			annotations := map[string]string{
				"kubernetes.io/tls-acme":             "true",
				"acme.openshift.io/cert-issuer-name": "letsencrypt-staging",
			}
			if tc.profile != "" {
				annotations[api.AcmeCertProfile] = tc.profile
			}

			route := &routev1.Route{
				ObjectMeta: metav1.ObjectMeta{
					Name:        routeName,
					Namespace:   "default",
					Annotations: annotations,
				},
				Spec: routev1.RouteSpec{
					Host: domain,
				},
				Status: routev1.RouteStatus{
					Ingress: []routev1.RouteIngress{
						{
							Conditions: []routev1.RouteIngressCondition{
								{
									Type:   routev1.RouteAdmitted,
									Status: corev1.ConditionTrue,
								},
							},
						},
					},
				},
			}
			_, _ = routeClient.RouteV1().Routes("default").Create(ctx, route, metav1.CreateOptions{})
			_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

			syncErr := rc.sync(ctx, "default/"+routeName)
			if tc.expectError != "" {
				if syncErr == nil || !strings.Contains(syncErr.Error(), tc.expectError) {
					t.Fatalf("expected error containing %q, got: %v", tc.expectError, syncErr)
				}
				return
			}
			if syncErr != nil {
				t.Fatalf("sync against Let's Encrypt Staging failed for profile %q: %v", tc.profile, syncErr)
			}

			updatedRoute, err := routeClient.RouteV1().Routes("default").Get(ctx, routeName, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("failed to get updated Route: %v", err)
			}
			status, err := rc.getStatus(updatedRoute)
			if err != nil {
				t.Fatalf("failed to decode Route status: %v", err)
			}
			if status.ProvisioningStatus.OrderURI == "" {
				t.Fatalf("expected non-empty OrderURI from Let's Encrypt Staging, got empty")
			}
			if status.ProvisioningStatus.OrderStatus != acme.StatusPending {
				t.Errorf("expected OrderStatus %q, got %q", acme.StatusPending, status.ProvisioningStatus.OrderStatus)
			}

			// Fetch the order from Let's Encrypt Staging and inspect the raw JSON response
			// to verify Boulder recorded the expected certificate profile.
			capturingRT.lastBody = nil
			order, err := client.GetOrder(ctx, status.ProvisioningStatus.OrderURI)
			if err != nil {
				t.Fatalf("failed to fetch created order %q from Let's Encrypt Staging: %v", status.ProvisioningStatus.OrderURI, err)
			}
			var rawOrder struct {
				Profile string `json:"profile"`
			}
			if err := json.Unmarshal(capturingRT.lastBody, &rawOrder); err != nil {
				t.Fatalf("failed to unmarshal raw order response from Let's Encrypt Staging: %v", err)
			}
			if rawOrder.Profile != tc.profile {
				t.Errorf("expected Let's Encrypt Staging order profile %q, got %q", tc.profile, rawOrder.Profile)
			}
			t.Logf("Profile %q -> OrderURI=%s RecordedProfile=%s Status=%s AuthzCount=%d Expires=%s",
				tc.profile, status.ProvisioningStatus.OrderURI, rawOrder.Profile, order.Status, len(order.AuthzURLs), order.Expires.Format(time.RFC3339))
		})
	}
}

func TestSync_ReadyOrderPersistsStatusAndResetsFailures(t *testing.T) {
	now := time.Now()
	issuedCert := generateTestCertificate(t, []string{"example.com"}, now.Add(-1*time.Hour), now.Add(64*24*time.Hour))

	var orderQueries int
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{
				"newNonce": %q,
				"newAccount": %q,
				"newOrder": %q
			}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/order/1":
			orderQueries++
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"status":"ready","finalize":%q}`, ts.URL+"/finalize/1")
		case "/finalize/1":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"status":"valid","certificate":%q}`, ts.URL+"/cert/1")
		case "/cert/1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(issuedCert.Crt)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	rc, routeClient, kubeInf, routeInf := newTestRouteController()
	recorderQueue := &recordingRateLimitingQueue{
		TypedRateLimitingInterface: rc.queue,
		addedAfter:                 make(map[string]time.Duration),
	}
	rc.queue = recorderQueue

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-issuer",
			Namespace: "default",
		},
		Data: map[string]string{
			"cert-issuer.types.acme.openshift.io": `type: ACME
secretName: letsencrypt-live
acmeCertIssuer:
  directoryURL: ` + ts.URL + `/directory`,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer().GetIndexer().Add(cm)

	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "letsencrypt-live",
			Namespace: "default",
		},
		Data: map[string][]byte{
			corev1.TLSCertKey:       []byte(ts.URL),
			corev1.TLSPrivateKeyKey: keyPem,
		},
	}
	_ = kubeInf.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(secret)

	route := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-route",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/tls-acme":             "true",
				"acme.openshift.io/cert-issuer-name": "test-issuer",
				api.AcmeStatusAnnotation:             `{"provisioningStatus":{"orderURI":"` + ts.URL + `/order/1","orderStatus":"ready","failures":3}}`,
			},
		},
		Spec: routev1.RouteSpec{
			Host: "example.com",
		},
		Status: routev1.RouteStatus{
			Ingress: []routev1.RouteIngress{
				{
					Conditions: []routev1.RouteIngressCondition{
						{
							Type:   routev1.RouteAdmitted,
							Status: corev1.ConditionTrue,
						},
					},
				},
			},
		},
	}
	_, _ = routeClient.RouteV1().Routes("default").Create(context.Background(), route, metav1.CreateOptions{})
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

	// 1. First sync finalizes the ready order and persists both TLS cert/key and OrderStatus=valid (Failures=0)
	if err := rc.sync(context.Background(), "default/test-route"); err != nil {
		t.Fatalf("first sync failed: %v", err)
	}

	updatedRoute, err := routeClient.RouteV1().Routes("default").Get(context.Background(), "test-route", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get updated Route: %v", err)
	}
	if updatedRoute.Spec.TLS == nil || updatedRoute.Spec.TLS.Certificate == "" || updatedRoute.Spec.TLS.Key == "" {
		t.Fatalf("expected Route TLS certificate and key to be populated, got: %+v", updatedRoute.Spec.TLS)
	}
	statusAfterCert, err := rc.getStatus(updatedRoute)
	if err != nil {
		t.Fatalf("failed to decode status after cert issuance: %v", err)
	}
	if statusAfterCert.ProvisioningStatus.OrderStatus != acme.StatusValid {
		t.Errorf("expected OrderStatus %q to be persisted with certificate update, got %q", acme.StatusValid, statusAfterCert.ProvisioningStatus.OrderStatus)
	}
	if statusAfterCert.ProvisioningStatus.Failures != 0 {
		t.Errorf("expected Failures to be reset to 0 after successful issuance, got %d", statusAfterCert.ProvisioningStatus.Failures)
	}
	updatedStatusAnn := updatedRoute.Annotations[api.AcmeStatusAnnotation]
	if !json.Valid([]byte(updatedStatusAnn)) || strings.Contains(updatedStatusAnn, "\n") {
		t.Errorf("expected updatedRoute status annotation to be single-line compact JSON, got %q", updatedStatusAnn)
	}

	// 2. Subsequent sync (triggered by the Route Update watch event) must NOT re-query the ACME
	// order or hit the orphaned-Valid-order path; it should clear OrderURI/OrderStatus and schedule
	// the renewal requeue.
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Update(updatedRoute)
	orderQueriesBeforeSecondSync := orderQueries
	if err := rc.sync(context.Background(), "default/test-route"); err != nil {
		t.Fatalf("second sync failed: %v", err)
	}
	if orderQueries != orderQueriesBeforeSecondSync {
		t.Errorf("expected second sync not to query ACME order endpoint, but orderQueries increased from %d to %d", orderQueriesBeforeSecondSync, orderQueries)
	}
	if _, ok := recorderQueue.addedAfter["default/test-route"]; !ok {
		t.Errorf("expected second sync to schedule deterministic renewal requeue via queue.AddAfter")
	}

	finalRoute, err := routeClient.RouteV1().Routes("default").Get(context.Background(), "test-route", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get final Route: %v", err)
	}
	finalStatus, err := rc.getStatus(finalRoute)
	if err != nil {
		t.Fatalf("failed to decode final status: %v", err)
	}
	if finalStatus.ProvisioningStatus.OrderURI != "" || finalStatus.ProvisioningStatus.OrderStatus != "" {
		t.Errorf("expected OrderURI and OrderStatus to be cleared on settled Route, got OrderURI=%q OrderStatus=%q",
			finalStatus.ProvisioningStatus.OrderURI, finalStatus.ProvisioningStatus.OrderStatus)
	}
	if finalStatus.ProvisioningStatus.Failures != 0 {
		t.Errorf("expected Failures to remain 0 on settled Route, got %d", finalStatus.ProvisioningStatus.Failures)
	}
	finalStatusAnn := finalRoute.Annotations[api.AcmeStatusAnnotation]
	if !json.Valid([]byte(finalStatusAnn)) || strings.Contains(finalStatusAnn, "\n") {
		t.Errorf("expected finalRoute status annotation to be single-line compact JSON, got %q", finalStatusAnn)
	}
}

func TestSync_ReadyOrderAbandonsStaleRoute(t *testing.T) {
	now := time.Now()
	issuedCert := generateTestCertificate(t, []string{"example.com"}, now.Add(-1*time.Hour), now.Add(64*24*time.Hour))

	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	recreate := func(route *routev1.Route) { route.UID = "recreated-uid" }

	tt := []struct {
		name string
		// change is applied to the live Route while the controller works with the original one.
		change func(route *routev1.Route)
		// deleted removes the live Route instead of changing it.
		deleted bool
		// duringUpdate makes the change appear together with a conflict on the first update.
		duringUpdate bool
		// getErr injects a non-NotFound error on Routes().Get inside RetryOnConflict.
		getErr error
		// expectOrderCleared expects the stale order URI/status to be cleared without writing TLS.
		expectOrderCleared bool
		// expectSkipCleanup expects CleanupExposerObjects not to run.
		expectSkipCleanup bool
	}{
		{
			name:   "recreated",
			change: recreate,
		},
		{
			name:               "host changed",
			change:             func(route *routev1.Route) { route.Spec.Host = "other.example.com" },
			expectOrderCleared: true,
		},
		{
			name: "host changed with replaced order",
			change: func(route *routev1.Route) {
				route.Spec.Host = "other.example.com"
				route.Annotations[api.AcmeStatusAnnotation] = `{"provisioningStatus":{"orderURI":"https://acme.example/order/new","orderStatus":"pending"}}`
			},
			expectSkipCleanup: true,
		},
		{
			name:   "no longer managed",
			change: func(route *routev1.Route) { delete(route.Annotations, "kubernetes.io/tls-acme") },
		},
		{
			name: "being deleted",
			change: func(route *routev1.Route) {
				deletionTimestamp := metav1.NewTime(now.Truncate(time.Second))
				route.DeletionTimestamp = &deletionTimestamp
			},
		},
		{
			name:    "deleted",
			deleted: true,
		},
		{
			name:         "recreated between conflicting updates",
			change:       recreate,
			duringUpdate: true,
		},
		{
			name:   "get error is returned",
			getErr: kapierrors.NewInternalError(fmt.Errorf("apiserver unavailable")),
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			var ts *httptest.Server
			ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Replay-Nonce", "test-nonce")
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/directory":
					_, _ = fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
				case "/new-nonce":
					w.WriteHeader(http.StatusNoContent)
				case "/order/1":
					_, _ = fmt.Fprintf(w, `{"status":"ready","finalize":%q}`, ts.URL+"/finalize/1")
				case "/finalize/1":
					_, _ = fmt.Fprintf(w, `{"status":"valid","certificate":%q}`, ts.URL+"/cert/1")
				case "/cert/1":
					w.Header().Set("Content-Type", "application/pem-certificate-chain")
					_, _ = w.Write(issuedCert.Crt)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer ts.Close()

			rc, routeClient, kubeInf, routeInf := newTestRouteController()

			_ = kubeInf.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer().GetIndexer().Add(&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-issuer",
					Namespace: "default",
				},
				Data: map[string]string{
					api.CertIssuerDataKey: `type: ACME
secretName: letsencrypt-live
acmeCertIssuer:
  directoryURL: ` + ts.URL + `/directory`,
				},
			})
			_ = kubeInf.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "letsencrypt-live",
					Namespace: "default",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: keyPem,
				},
			})

			route := &routev1.Route{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-route",
					Namespace: "default",
					UID:       "original-uid",
					Annotations: map[string]string{
						"kubernetes.io/tls-acme":             "true",
						"acme.openshift.io/cert-issuer-name": "test-issuer",
						api.AcmeStatusAnnotation:             `{"provisioningStatus":{"orderURI":"` + ts.URL + `/order/1","orderStatus":"ready"}}`,
					},
				},
				Spec: routev1.RouteSpec{
					Host: "example.com",
				},
				Status: routev1.RouteStatus{
					Ingress: []routev1.RouteIngress{
						{
							Conditions: []routev1.RouteIngressCondition{
								{
									Type:   routev1.RouteAdmitted,
									Status: corev1.ConditionTrue,
								},
							},
						},
					},
				},
			}
			_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

			changedRoute := route.DeepCopy()
			if tc.change != nil {
				tc.change(changedRoute)
			}
			liveRoute := changedRoute
			if tc.duringUpdate {
				liveRoute = route
			}
			if !tc.deleted {
				if _, err := routeClient.RouteV1().Routes("default").Create(context.Background(), liveRoute, metav1.CreateOptions{}); err != nil {
					t.Fatalf("failed to create Route: %v", err)
				}
			}

			if tc.getErr != nil {
				routeClient.PrependReactor("get", "routes", func(action coretesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.getErr
				})
			}

			updates := 0
			routeClient.PrependReactor("update", "routes", func(action coretesting.Action) (bool, runtime.Object, error) {
				updates++
				if !tc.duringUpdate || updates > 1 {
					return false, nil, nil
				}
				if err := routeClient.Tracker().Update(action.GetResource(), changedRoute, "default"); err != nil {
					return true, nil, err
				}
				return true, nil, kapierrors.NewConflict(action.GetResource().GroupResource(), "test-route", fmt.Errorf("the object has been modified"))
			})

			err := rc.sync(context.Background(), "default/test-route")
			cleanups := 0
			for _, action := range routeClient.Actions() {
				if action.GetVerb() == "delete-collection" && action.GetResource().Resource == "routes" {
					cleanups++
				}
			}
			if tc.getErr != nil {
				if err == nil || !strings.Contains(err.Error(), tc.getErr.Error()) {
					t.Fatalf("expected error containing %q, got: %v", tc.getErr.Error(), err)
				}
				if cleanups != 0 {
					t.Errorf("expected 0 exposer cleanups on Get error, got %d", cleanups)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected stale finalization to be abandoned without an error, got: %v", err)
			}

			expectedCleanups := 1
			if tc.expectSkipCleanup {
				expectedCleanups = 0
			}
			if cleanups != expectedCleanups {
				t.Errorf("expected %d exposer cleanups, got %d", expectedCleanups, cleanups)
			}

			expectedUpdates := 0
			if tc.duringUpdate || tc.expectOrderCleared {
				expectedUpdates = 1
			}
			if updates != expectedUpdates {
				t.Errorf("expected %d Route updates, got %d", expectedUpdates, updates)
			}

			gotRoute, err := routeClient.RouteV1().Routes("default").Get(context.Background(), "test-route", metav1.GetOptions{})
			if tc.deleted {
				if !kapierrors.IsNotFound(err) {
					t.Fatalf("expected Route to stay deleted, got error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("failed to get Route: %v", err)
			}
			if gotRoute.Spec.TLS != nil {
				t.Error("expected TLS config not to be written to the changed Route")
			}
			if tc.expectOrderCleared {
				gotStatus, statusErr := rc.getStatus(gotRoute)
				if statusErr != nil {
					t.Fatalf("failed to decode Route status: %v", statusErr)
				}
				if gotStatus.ProvisioningStatus.OrderURI != "" || gotStatus.ProvisioningStatus.OrderStatus != "" {
					t.Errorf("expected stale order URI/status to be cleared, got URI=%q status=%q", gotStatus.ProvisioningStatus.OrderURI, gotStatus.ProvisioningStatus.OrderStatus)
				}
				if gotStatus.ProvisioningStatus.Failures != 0 {
					t.Errorf("expected failures to remain 0, got %d", gotStatus.ProvisioningStatus.Failures)
				}
			} else if !reflect.DeepEqual(gotRoute.Annotations, changedRoute.Annotations) {
				t.Errorf("expected annotations %v, got %v", changedRoute.Annotations, gotRoute.Annotations)
			}
		})
	}
}

func TestOrderBackoff(t *testing.T) {
	const (
		initial = 5 * time.Minute
		max     = 24 * time.Hour
	)

	tt := []struct {
		name     string
		failures int
		initial  time.Duration
		max      time.Duration
		want     time.Duration
	}{
		{name: "negative failures", failures: -5, initial: initial, max: max, want: 0},
		{name: "zero failures", failures: 0, initial: initial, max: max, want: 0},
		{name: "one failure", failures: 1, initial: initial, max: max, want: 5 * time.Minute},
		{name: "two failures", failures: 2, initial: initial, max: max, want: 10 * time.Minute},
		{name: "three failures", failures: 3, initial: initial, max: max, want: 20 * time.Minute},
		{name: "four failures", failures: 4, initial: initial, max: max, want: 40 * time.Minute},
		{name: "63 failures caps at max", failures: 63, initial: initial, max: max, want: max},
		{name: "1000 failures caps at max", failures: 1000, initial: initial, max: max, want: max},
		{name: "math.MaxInt failures caps at max without overflow", failures: math.MaxInt, initial: initial, max: max, want: max},
		{name: "math.MaxInt failures with MaxInt64 cap", failures: math.MaxInt, initial: time.Nanosecond, max: time.Duration(math.MaxInt64), want: time.Duration(math.MaxInt64)},
		{name: "zero initial returns 0", failures: 2, initial: 0, max: max, want: 0},
		{name: "negative initial returns 0", failures: 2, initial: -time.Second, max: max, want: 0},
		{name: "zero max returns 0", failures: 2, initial: initial, max: 0, want: 0},
		{name: "negative max returns 0", failures: 2, initial: initial, max: -time.Second, want: 0},
		{name: "initial greater than max caps at max", failures: 1, initial: 2 * time.Hour, max: time.Hour, want: time.Hour},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			got := orderBackoff(tc.failures, tc.initial, tc.max)
			if got != tc.want {
				t.Errorf("orderBackoff(%d, %v, %v) = %v, want %v", tc.failures, tc.initial, tc.max, got, tc.want)
			}
		})
	}
}

func TestSync_OrderBackoffGating(t *testing.T) {
	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	setupController := func(t *testing.T, serverURL string) (*RouteController, *routeclientset.Clientset, routeinformers.Interface, *recordingRateLimitingQueue) {
		t.Helper()
		rc, routeClient, kubeInf, routeInf := newTestRouteController()
		rc.certOrderBackoffInitial = 5 * time.Minute
		rc.certOrderBackoffMax = 24 * time.Hour
		recorderQueue := &recordingRateLimitingQueue{
			TypedRateLimitingInterface: rc.queue,
			addedAfter:                 make(map[string]time.Duration),
		}
		rc.queue = recorderQueue

		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-issuer",
				Namespace: "default",
			},
			Data: map[string]string{
				"cert-issuer.types.acme.openshift.io": `type: ACME
secretName: letsencrypt-live
acmeCertIssuer:
  directoryURL: ` + serverURL + `/directory`,
			},
		}
		_ = kubeInf.InformersForOrGlobal("default").Core().V1().ConfigMaps().Informer().GetIndexer().Add(cm)

		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "letsencrypt-live",
				Namespace: "default",
			},
			Data: map[string][]byte{
				corev1.TLSCertKey:       []byte(serverURL),
				corev1.TLSPrivateKeyKey: keyPem,
			},
		}
		_ = kubeInf.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(secret)

		return rc, routeClient, routeInf, recorderQueue
	}

	makeRoute := func(name string, status *api.Status, tls *routev1.TLSConfig) *routev1.Route {
		r := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: "default",
				UID:       types.UID(name + "-uid"),
				Annotations: map[string]string{
					"kubernetes.io/tls-acme":             "true",
					"acme.openshift.io/cert-issuer-name": "test-issuer",
				},
			},
			Spec: routev1.RouteSpec{
				Host: "example.com",
				TLS:  tls,
			},
			Status: routev1.RouteStatus{
				Ingress: []routev1.RouteIngress{
					{
						Conditions: []routev1.RouteIngressCondition{
							{
								Type:   routev1.RouteAdmitted,
								Status: corev1.ConditionTrue,
							},
						},
					},
				},
			},
		}
		if status != nil {
			if err := setStatus(&r.ObjectMeta, status); err != nil {
				t.Fatalf("setStatus failed: %v", err)
			}
		}
		return r
	}

	seedRoute := func(ctx context.Context, routeClient *routeclientset.Clientset, routeInf routeinformers.Interface, r *routev1.Route) {
		_, _ = routeClient.RouteV1().Routes(r.Namespace).Create(ctx, r, metav1.CreateOptions{})
		_ = routeInf.InformersForOrGlobal(r.Namespace).Route().V1().Routes().Informer().GetIndexer().Add(r)
	}

	t.Run("active backoff gates non-active statuses without ACME calls and preserves OrderURI/OrderStatus", func(t *testing.T) {
		cases := []struct {
			name        string
			orderURI    string
			orderStatus string
		}{
			{name: "StatusInvalid", orderURI: "https://acme.example/order/1", orderStatus: acme.StatusInvalid},
			{name: "StatusExpired", orderURI: "https://acme.example/order/2", orderStatus: acme.StatusExpired},
			{name: "StatusRevoked", orderURI: "https://acme.example/order/3", orderStatus: acme.StatusRevoked},
			{name: "StatusDeactivated", orderURI: "https://acme.example/order/4", orderStatus: acme.StatusDeactivated},
			{name: "orphaned StatusValid", orderURI: "https://acme.example/order/5", orderStatus: acme.StatusValid},
			{name: "empty OrderStatus with Failures > 0", orderURI: "", orderStatus: ""},
			{name: "stale pending OrderStatus with empty OrderURI", orderURI: "", orderStatus: acme.StatusPending},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				var acmeCalls atomic.Int32
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					acmeCalls.Add(1)
					w.WriteHeader(http.StatusInternalServerError)
				}))
				defer ts.Close()

				rc, routeClient, routeInf, recorderQueue := setupController(t, ts.URL)
				route := makeRoute("test-route", &api.Status{
					ProvisioningStatus: api.CertProvisioningStatus{
						StartedAt:   time.Now().UTC(),
						Failures:    1,
						OrderURI:    tc.orderURI,
						OrderStatus: tc.orderStatus,
					},
				}, nil)
				seedRoute(ctx, routeClient, routeInf, route)

				if err := rc.sync(ctx, "default/test-route"); err != nil {
					t.Fatalf("expected nil error when rate-limited, got: %v", err)
				}
				if gotCalls := acmeCalls.Load(); gotCalls != 0 {
					t.Errorf("expected 0 ACME HTTP calls when gated, got %d", gotCalls)
				}
				delay, ok := recorderQueue.addedAfter["default/test-route"]
				if !ok || delay <= 0 {
					t.Errorf("expected queue.AddAfter > 0 when gated, got ok=%v delay=%v", ok, delay)
				}

				gotRoute, err := routeClient.RouteV1().Routes("default").Get(ctx, "test-route", metav1.GetOptions{})
				if err != nil {
					t.Fatalf("failed to get route: %v", err)
				}
				gotStatus, err := rc.getStatus(gotRoute)
				if err != nil {
					t.Fatalf("getStatus failed: %v", err)
				}
				if gotStatus.ProvisioningStatus.OrderURI != tc.orderURI || gotStatus.ProvisioningStatus.OrderStatus != tc.orderStatus {
					t.Errorf("expected OrderURI=%q OrderStatus=%q to be preserved while rate-limited, got OrderURI=%q OrderStatus=%q",
						tc.orderURI, tc.orderStatus, gotStatus.ProvisioningStatus.OrderURI, gotStatus.ProvisioningStatus.OrderStatus)
				}
			})
		}
	})

	t.Run("in-flight StatusPending with non-empty OrderURI and Failures > 0 is not gated", func(t *testing.T) {
		ctx := context.Background()
		var getOrderCalls atomic.Int32
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "test-nonce")
			switch r.URL.Path {
			case "/directory":
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
			case "/new-nonce":
				w.WriteHeader(http.StatusNoContent)
			case "/order/1":
				getOrderCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"pending","authorizations":[]}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer ts.Close()

		rc, routeClient, routeInf, recorderQueue := setupController(t, ts.URL)
		route := makeRoute("test-route", &api.Status{
			ProvisioningStatus: api.CertProvisioningStatus{
				StartedAt:   time.Now().UTC(),
				Failures:    2,
				OrderURI:    ts.URL + "/order/1",
				OrderStatus: acme.StatusPending,
			},
		}, nil)
		seedRoute(ctx, routeClient, routeInf, route)

		if err := rc.sync(ctx, "default/test-route"); err != nil {
			t.Fatalf("sync failed: %v", err)
		}
		if gotCalls := getOrderCalls.Load(); gotCalls != 1 {
			t.Errorf("expected active pending order to reach GetOrder (1 call), got %d", gotCalls)
		}
		if delay, ok := recorderQueue.addedAfter["default/test-route"]; ok {
			t.Errorf("expected active pending order not to be backoff-gated, got AddAfter %v", delay)
		}
	})

	t.Run("failure transitions persist failures, StartedAt, EarliestAttemptAt in one PATCH and gate subsequent sync", func(t *testing.T) {
		cases := []struct {
			name            string
			serverStatus    string
			initialFailures int
			initialStarted  time.Time
			wantFailures    int
			wantClearedURI  bool
		}{
			{
				name:            "orphaned StatusValid increments Failures and clears OrderURI/OrderStatus",
				serverStatus:    acme.StatusValid,
				initialFailures: 0,
				initialStarted:  time.Now().UTC().Add(-10 * time.Second).Truncate(time.Second),
				wantFailures:    1,
				wantClearedURI:  true,
			},
			{
				name:            "StatusInvalid with zero StartedAt initializes StartedAt and sets EarliestAttemptAt",
				serverStatus:    acme.StatusInvalid,
				initialFailures: 1,
				initialStarted:  time.Time{},
				wantFailures:    2,
				wantClearedURI:  false,
			},
			{
				name:            "StatusInvalid with math.MaxInt saturates Failures without wrapping negative",
				serverStatus:    acme.StatusInvalid,
				initialFailures: math.MaxInt,
				initialStarted:  time.Now().UTC().Add(-10 * time.Second).Truncate(time.Second),
				wantFailures:    math.MaxInt,
				wantClearedURI:  false,
			},
			{
				name:            "StatusExpired records failure",
				serverStatus:    acme.StatusExpired,
				initialFailures: 2,
				initialStarted:  time.Now().UTC().Add(-10 * time.Second).Truncate(time.Second),
				wantFailures:    3,
				wantClearedURI:  false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				var newOrderCalls atomic.Int32
				var ts *httptest.Server
				ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Replay-Nonce", "test-nonce")
					switch r.URL.Path {
					case "/directory":
						w.Header().Set("Content-Type", "application/json")
						_, _ = fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
					case "/new-nonce":
						w.WriteHeader(http.StatusNoContent)
					case "/new-order":
						newOrderCalls.Add(1)
						w.Header().Set("Location", ts.URL+"/order/new")
						w.WriteHeader(http.StatusCreated)
						_, _ = w.Write([]byte(`{"status":"pending","authorizations":[]}`))
					case "/order/1":
						w.Header().Set("Content-Type", "application/json")
						_, _ = fmt.Fprintf(w, `{"status":%q}`, tc.serverStatus)
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
				defer ts.Close()

				rc, routeClient, routeInf, recorderQueue := setupController(t, ts.URL)
				route := makeRoute("test-route", &api.Status{
					ProvisioningStatus: api.CertProvisioningStatus{
						StartedAt:   tc.initialStarted,
						Failures:    tc.initialFailures,
						OrderURI:    ts.URL + "/order/1",
						OrderStatus: acme.StatusPending,
					},
				}, nil)
				seedRoute(ctx, routeClient, routeInf, route)
				routeClient.ClearActions()

				if err := rc.sync(ctx, "default/test-route"); err != nil {
					t.Fatalf("first sync failed: %v", err)
				}

				var patchCount int
				for _, action := range routeClient.Actions() {
					if action.GetVerb() == "patch" {
						patchCount++
					}
				}
				if patchCount != 1 {
					t.Errorf("expected 1 PATCH action on failure transition, got %d", patchCount)
				}

				updatedRoute, err := routeClient.RouteV1().Routes("default").Get(ctx, "test-route", metav1.GetOptions{})
				if err != nil {
					t.Fatalf("failed to get updated route: %v", err)
				}
				gotStatus, err := rc.getStatus(updatedRoute)
				if err != nil {
					t.Fatalf("getStatus failed: %v", err)
				}
				if gotStatus.ProvisioningStatus.Failures != tc.wantFailures {
					t.Errorf("Failures = %d, want %d", gotStatus.ProvisioningStatus.Failures, tc.wantFailures)
				}
				if gotStatus.ProvisioningStatus.StartedAt.IsZero() {
					t.Errorf("expected StartedAt to be populated, got zero")
				}
				wantBackoff := orderBackoff(tc.wantFailures, rc.certOrderBackoffInitial, rc.certOrderBackoffMax)
				wantEarliest := gotStatus.ProvisioningStatus.StartedAt.UTC().Add(wantBackoff)
				if !gotStatus.ProvisioningStatus.EarliestAttemptAt.Equal(wantEarliest) {
					t.Errorf("EarliestAttemptAt = %v, want %v", gotStatus.ProvisioningStatus.EarliestAttemptAt, wantEarliest)
				}
				if tc.wantClearedURI {
					if gotStatus.ProvisioningStatus.OrderURI != "" || gotStatus.ProvisioningStatus.OrderStatus != "" {
						t.Errorf("expected OrderURI and OrderStatus to be cleared for orphaned valid order, got OrderURI=%q OrderStatus=%q",
							gotStatus.ProvisioningStatus.OrderURI, gotStatus.ProvisioningStatus.OrderStatus)
					}
				}

				// Immediate next sync must be gated via AddAfter > 0 with 0 AuthorizeOrder calls
				_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Update(updatedRoute)
				recorderQueue.addedAfter = make(map[string]time.Duration)
				newOrderCallsBefore := newOrderCalls.Load()
				if err := rc.sync(ctx, "default/test-route"); err != nil {
					t.Fatalf("second sync failed: %v", err)
				}
				if gotCalls := newOrderCalls.Load(); gotCalls != newOrderCallsBefore {
					t.Errorf("expected 0 AuthorizeOrder calls on immediate subsequent sync, got %d", gotCalls-newOrderCallsBefore)
				}
				if delay, ok := recorderQueue.addedAfter["default/test-route"]; !ok || delay <= 0 {
					t.Errorf("expected immediate subsequent sync to schedule queue.AddAfter > 0, got ok=%v delay=%v", ok, delay)
				}
			})
		}
	})

	t.Run("backoff elapsed clears old order and creates new order with updated EarliestAttemptAt", func(t *testing.T) {
		ctx := context.Background()
		var authorizeCalls atomic.Int32
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "test-nonce")
			switch r.URL.Path {
			case "/directory":
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
			case "/new-nonce":
				w.WriteHeader(http.StatusNoContent)
			case "/new-account":
				w.Header().Set("Location", ts.URL+"/account/1")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"valid"}`))
			case "/new-order":
				authorizeCalls.Add(1)
				w.Header().Set("Location", ts.URL+"/order/new")
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprintf(w, `{"status":"pending","authorizations":[%q]}`, ts.URL+"/authz/1")
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer ts.Close()

		rc, routeClient, routeInf, _ := setupController(t, ts.URL)
		// Failures == 3 -> orderBackoff(3, 5m, 24h) == 20m; StartedAt 25m ago means backoff elapsed
		oldStartedAt := time.Now().UTC().Add(-25 * time.Minute)
		route := makeRoute("test-route", &api.Status{
			ProvisioningStatus: api.CertProvisioningStatus{
				StartedAt:   oldStartedAt,
				Failures:    3,
				OrderURI:    ts.URL + "/order/old",
				OrderStatus: acme.StatusInvalid,
			},
		}, nil)
		seedRoute(ctx, routeClient, routeInf, route)

		if err := rc.sync(ctx, "default/test-route"); err != nil {
			t.Fatalf("sync failed: %v", err)
		}
		if gotCalls := authorizeCalls.Load(); gotCalls != 1 {
			t.Errorf("expected 1 AuthorizeOrder call once backoff elapsed, got %d", gotCalls)
		}

		updatedRoute, err := routeClient.RouteV1().Routes("default").Get(ctx, "test-route", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("failed to get updated route: %v", err)
		}
		gotStatus, err := rc.getStatus(updatedRoute)
		if err != nil {
			t.Fatalf("getStatus failed: %v", err)
		}
		if gotStatus.ProvisioningStatus.OrderURI != ts.URL+"/order/new" {
			t.Errorf("OrderURI = %q, want %q", gotStatus.ProvisioningStatus.OrderURI, ts.URL+"/order/new")
		}
		if gotStatus.ProvisioningStatus.OrderStatus != acme.StatusPending {
			t.Errorf("OrderStatus = %q, want %q", gotStatus.ProvisioningStatus.OrderStatus, acme.StatusPending)
		}
		if !gotStatus.ProvisioningStatus.StartedAt.After(oldStartedAt) {
			t.Errorf("expected StartedAt to be updated after %v, got %v", oldStartedAt, gotStatus.ProvisioningStatus.StartedAt)
		}
		wantEarliest := gotStatus.ProvisioningStatus.StartedAt.UTC().Add(20 * time.Minute)
		if !gotStatus.ProvisioningStatus.EarliestAttemptAt.Equal(wantEarliest) {
			t.Errorf("EarliestAttemptAt = %v, want %v", gotStatus.ProvisioningStatus.EarliestAttemptAt, wantEarliest)
		}
	})

	t.Run("negative Failures in annotation is clamped to 0 and not gated", func(t *testing.T) {
		ctx := context.Background()
		var authorizeCalls atomic.Int32
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "test-nonce")
			switch r.URL.Path {
			case "/directory":
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
			case "/new-nonce":
				w.WriteHeader(http.StatusNoContent)
			case "/new-account":
				w.Header().Set("Location", ts.URL+"/account/1")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"valid"}`))
			case "/new-order":
				authorizeCalls.Add(1)
				w.Header().Set("Location", ts.URL+"/order/new")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"status":"pending","authorizations":[]}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer ts.Close()

		rc, routeClient, routeInf, recorderQueue := setupController(t, ts.URL)
		route := makeRoute("test-route", &api.Status{
			ProvisioningStatus: api.CertProvisioningStatus{
				StartedAt:   time.Now().UTC(),
				Failures:    -3,
				OrderURI:    ts.URL + "/order/bad",
				OrderStatus: acme.StatusInvalid,
			},
		}, nil)
		decoded, err := rc.getStatus(route)
		if err != nil {
			t.Fatalf("getStatus failed: %v", err)
		}
		if decoded.ProvisioningStatus.Failures != 0 {
			t.Fatalf("expected getStatus to clamp negative Failures to 0, got %d", decoded.ProvisioningStatus.Failures)
		}
		seedRoute(ctx, routeClient, routeInf, route)

		if err := rc.sync(ctx, "default/test-route"); err != nil {
			t.Fatalf("sync failed: %v", err)
		}
		if gotCalls := authorizeCalls.Load(); gotCalls != 1 {
			t.Errorf("expected clamped Failures=0 not to gate new order (1 AuthorizeOrder call), got %d", gotCalls)
		}
		if delay, ok := recorderQueue.addedAfter["default/test-route"]; ok {
			t.Errorf("expected no backoff AddAfter when negative Failures is clamped to 0, got %v", delay)
		}
	})

	t.Run("GetOrder 404 clears OrderURI/OrderStatus and records failure backoff", func(t *testing.T) {
		ctx := context.Background()
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "test-nonce")
			switch r.URL.Path {
			case "/directory":
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
			case "/new-nonce":
				w.WriteHeader(http.StatusNoContent)
			default:
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"order not found"}`))
			}
		}))
		defer ts.Close()

		rc, routeClient, routeInf, _ := setupController(t, ts.URL)
		route := makeRoute("test-route", &api.Status{
			ProvisioningStatus: api.CertProvisioningStatus{
				StartedAt:   time.Now().UTC(),
				OrderURI:    ts.URL + "/order/missing",
				OrderStatus: acme.StatusPending,
			},
		}, nil)
		seedRoute(ctx, routeClient, routeInf, route)

		if err := rc.sync(ctx, "default/test-route"); err != nil {
			t.Fatalf("sync failed: %v", err)
		}

		updatedRoute, err := routeClient.RouteV1().Routes("default").Get(ctx, "test-route", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("failed to get updated route: %v", err)
		}
		gotStatus, err := rc.getStatus(updatedRoute)
		if err != nil {
			t.Fatalf("getStatus failed: %v", err)
		}
		if gotStatus.ProvisioningStatus.OrderURI != "" || gotStatus.ProvisioningStatus.OrderStatus != "" {
			t.Errorf("expected both OrderURI and OrderStatus to be cleared on 404, got OrderURI=%q OrderStatus=%q",
				gotStatus.ProvisioningStatus.OrderURI, gotStatus.ProvisioningStatus.OrderStatus)
		}
		if gotStatus.ProvisioningStatus.Failures != 1 {
			t.Errorf("Failures = %d, want 1", gotStatus.ProvisioningStatus.Failures)
		}
		wantBackoff := orderBackoff(1, rc.certOrderBackoffInitial, rc.certOrderBackoffMax)
		wantEarliest := gotStatus.ProvisioningStatus.StartedAt.UTC().Add(wantBackoff)
		if gotStatus.ProvisioningStatus.EarliestAttemptAt.IsZero() || !gotStatus.ProvisioningStatus.EarliestAttemptAt.Equal(wantEarliest) {
			t.Errorf("EarliestAttemptAt = %v, want %v", gotStatus.ProvisioningStatus.EarliestAttemptAt, wantEarliest)
		}
	})

	t.Run("settled healthy cert resets stale Failures and EarliestAttemptAt once", func(t *testing.T) {
		ctx := context.Background()
		rc, routeClient, routeInf, _ := setupController(t, "https://unused.example")

		now := time.Now()
		certData := generateTestCertificate(t, []string{"example.com"}, now.Add(-14*24*time.Hour), now.Add(50*24*time.Hour))
		route := makeRoute("test-route", &api.Status{
			ProvisioningStatus: api.CertProvisioningStatus{
				StartedAt:         now.UTC().Add(-1 * time.Hour),
				EarliestAttemptAt: now.UTC().Add(1 * time.Hour),
				Failures:          4,
				OrderError: &api.OrderError{
					StatusCode: 400,
					Detail:     "stale error",
				},
			},
		}, &routev1.TLSConfig{
			Certificate: string(certData.Crt),
			Key:         string(certData.Key),
		})
		seedRoute(ctx, routeClient, routeInf, route)
		routeClient.ClearActions()

		if err := rc.sync(ctx, "default/test-route"); err != nil {
			t.Fatalf("sync failed: %v", err)
		}

		var patchCount int
		for _, action := range routeClient.Actions() {
			if action.GetVerb() == "patch" {
				patchCount++
			}
		}
		if patchCount != 1 {
			t.Errorf("expected 1 PATCH action resetting stale failures on settled healthy cert, got %d", patchCount)
		}

		updatedRoute, err := routeClient.RouteV1().Routes("default").Get(ctx, "test-route", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("failed to get updated route: %v", err)
		}
		gotStatus, err := rc.getStatus(updatedRoute)
		if err != nil {
			t.Fatalf("getStatus failed: %v", err)
		}
		if gotStatus.ProvisioningStatus.Failures != 0 {
			t.Errorf("Failures = %d, want 0", gotStatus.ProvisioningStatus.Failures)
		}
		if !gotStatus.ProvisioningStatus.EarliestAttemptAt.IsZero() {
			t.Errorf("EarliestAttemptAt = %v, want zero", gotStatus.ProvisioningStatus.EarliestAttemptAt)
		}
		if gotStatus.ProvisioningStatus.OrderError != nil {
			t.Errorf("OrderError = %+v, want nil", gotStatus.ProvisioningStatus.OrderError)
		}
	})
}

func TestSyncRouteToSecret(t *testing.T) {
	trueVal := true
	falseVal := false

	countSecretWrites := func(actions []coretesting.Action) (creates, updates int) {
		for _, a := range actions {
			if a.GetResource().Resource != "secrets" {
				continue
			}
			switch a.GetVerb() {
			case "create":
				creates++
			case "update":
				updates++
			}
		}
		return creates, updates
	}

	assertCollidingSecretEvent := func(t *testing.T, recorder *record.FakeRecorder) {
		t.Helper()
		select {
		case event := <-recorder.Events:
			if !strings.Contains(event, "Warning CollidingSecret") {
				t.Errorf("expected Warning CollidingSecret event, got %q", event)
			}
		default:
			t.Errorf("expected CollidingSecret warning event to be emitted, got none")
		}
	}

	t.Run("custom acme.openshift.io/secret-name creates Secret by secretName", func(t *testing.T) {
		ctx := context.Background()
		rc, _, _, routeInf := newTestRouteController()
		recorder := record.NewFakeRecorder(10)
		rc.recorder = recorder
		kubeClient := rc.kubeClient.(*fake.Clientset)

		route := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-route",
				Namespace: "default",
				UID:       "route-uid-1",
				Annotations: map[string]string{
					"kubernetes.io/tls-acme": "true",
					api.AcmeSecretName:       "custom-tls-secret",
				},
			},
			Spec: routev1.RouteSpec{
				Host: "example.com",
				TLS: &routev1.TLSConfig{
					Certificate: "cert-pem",
					Key:         "key-pem",
				},
			},
		}
		_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)
		kubeClient.ClearActions()

		if err := rc.syncRouteToSecret(ctx, "default/test-route"); err != nil {
			t.Fatalf("syncRouteToSecret failed: %v", err)
		}

		creates, updates := countSecretWrites(kubeClient.Actions())
		if creates != 1 || updates != 0 {
			t.Fatalf("expected 1 create and 0 updates, got creates=%d updates=%d", creates, updates)
		}

		secret, err := kubeClient.CoreV1().Secrets("default").Get(ctx, "custom-tls-secret", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("expected Secret default/custom-tls-secret to be created, got error: %v", err)
		}
		if secret.Type != corev1.SecretTypeTLS {
			t.Errorf("Secret.Type = %q, want %q", secret.Type, corev1.SecretTypeTLS)
		}
		if string(secret.Data[corev1.TLSCertKey]) != "cert-pem" || string(secret.Data[corev1.TLSPrivateKeyKey]) != "key-pem" {
			t.Errorf("unexpected Secret TLS data: %+v", secret.Data)
		}
		if len(secret.OwnerReferences) != 1 || secret.OwnerReferences[0].UID != route.UID || secret.OwnerReferences[0].Controller == nil || !*secret.OwnerReferences[0].Controller {
			t.Errorf("expected controller OwnerReference pointing to UID %q, got %+v", route.UID, secret.OwnerReferences)
		}
	})

	t.Run("default empty acme.openshift.io/secret-name creates Secret with route name", func(t *testing.T) {
		ctx := context.Background()
		rc, _, _, routeInf := newTestRouteController()
		rc.recorder = record.NewFakeRecorder(10)
		kubeClient := rc.kubeClient.(*fake.Clientset)

		route := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-route",
				Namespace: "default",
				UID:       "route-uid-2",
				Annotations: map[string]string{
					"kubernetes.io/tls-acme": "true",
					api.AcmeSecretName:       "",
				},
			},
			Spec: routev1.RouteSpec{
				Host: "example.com",
				TLS: &routev1.TLSConfig{
					Certificate: "cert-pem",
					Key:         "key-pem",
				},
			},
		}
		_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)
		kubeClient.ClearActions()

		if err := rc.syncRouteToSecret(ctx, "default/test-route"); err != nil {
			t.Fatalf("syncRouteToSecret failed: %v", err)
		}

		secret, err := kubeClient.CoreV1().Secrets("default").Get(ctx, "test-route", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("expected Secret default/test-route to be created, got error: %v", err)
		}
		if string(secret.Data[corev1.TLSCertKey]) != "cert-pem" || string(secret.Data[corev1.TLSPrivateKeyKey]) != "key-pem" {
			t.Errorf("unexpected Secret TLS data: %+v", secret.Data)
		}
	})

	t.Run("empty TLS returns nil with zero Secret writes", func(t *testing.T) {
		cases := []struct {
			name string
			tls  *routev1.TLSConfig
		}{
			{name: "nil TLS", tls: nil},
			{name: "empty Certificate", tls: &routev1.TLSConfig{Certificate: "", Key: "key-pem"}},
			{name: "empty Key", tls: &routev1.TLSConfig{Certificate: "cert-pem", Key: ""}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				rc, _, _, routeInf := newTestRouteController()
				rc.recorder = record.NewFakeRecorder(10)
				kubeClient := rc.kubeClient.(*fake.Clientset)

				route := &routev1.Route{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "test-route",
						Namespace: "default",
						UID:       "route-uid-3",
						Annotations: map[string]string{
							"kubernetes.io/tls-acme": "true",
							api.AcmeSecretName:       "custom-tls-secret",
						},
					},
					Spec: routev1.RouteSpec{
						Host: "example.com",
						TLS:  tc.tls,
					},
				}
				_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)
				kubeClient.ClearActions()

				if err := rc.syncRouteToSecret(ctx, "default/test-route"); err != nil {
					t.Fatalf("expected nil error for %s, got: %v", tc.name, err)
				}

				creates, updates := countSecretWrites(kubeClient.Actions())
				if creates != 0 || updates != 0 {
					t.Errorf("expected 0 Secret create/update actions for %s, got creates=%d updates=%d", tc.name, creates, updates)
				}
			})
		}
	})

	t.Run("unmanaged Route returns nil with zero Secret writes", func(t *testing.T) {
		ctx := context.Background()
		rc, _, _, routeInf := newTestRouteController()
		rc.recorder = record.NewFakeRecorder(10)
		kubeClient := rc.kubeClient.(*fake.Clientset)

		route := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-route",
				Namespace: "default",
				UID:       "route-uid-4",
				Annotations: map[string]string{
					api.AcmeSecretName: "custom-tls-secret",
				},
			},
			Spec: routev1.RouteSpec{
				Host: "example.com",
				TLS: &routev1.TLSConfig{
					Certificate: "cert-pem",
					Key:         "key-pem",
				},
			},
		}
		_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)
		kubeClient.ClearActions()

		if err := rc.syncRouteToSecret(ctx, "default/test-route"); err != nil {
			t.Fatalf("expected nil error for unmanaged Route, got: %v", err)
		}

		creates, updates := countSecretWrites(kubeClient.Actions())
		if creates != 0 || updates != 0 {
			t.Errorf("expected 0 Secret create/update actions for unmanaged Route, got creates=%d updates=%d", creates, updates)
		}
	})

	t.Run("managed Route without acme.openshift.io/secret-name returns nil with zero Secret writes", func(t *testing.T) {
		ctx := context.Background()
		rc, _, _, routeInf := newTestRouteController()
		rc.recorder = record.NewFakeRecorder(10)
		kubeClient := rc.kubeClient.(*fake.Clientset)

		route := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-route",
				Namespace: "default",
				UID:       "route-uid-no-secret-ann",
				Annotations: map[string]string{
					"kubernetes.io/tls-acme": "true",
				},
			},
			Spec: routev1.RouteSpec{
				Host: "example.com",
				TLS: &routev1.TLSConfig{
					Certificate: "cert-pem",
					Key:         "key-pem",
				},
			},
		}
		_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)
		kubeClient.ClearActions()

		if err := rc.syncRouteToSecret(ctx, "default/test-route"); err != nil {
			t.Fatalf("expected nil error for Route without secret-name annotation, got: %v", err)
		}

		creates, updates := countSecretWrites(kubeClient.Actions())
		if creates != 0 || updates != 0 {
			t.Errorf("expected 0 Secret create/update actions without secret-name annotation, got creates=%d updates=%d", creates, updates)
		}
	})

	t.Run("Secret collision cases reject writes and emit CollidingSecret", func(t *testing.T) {
		owningRoute := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "owning-route",
				Namespace: "default",
				UID:       "owning-route-uid",
			},
		}

		cases := []struct {
			name        string
			routeName   string
			routeUID    types.UID
			secretName  string
			extraRoutes []*routev1.Route
			ownerRefs   []metav1.OwnerReference
			secretData  map[string][]byte
		}{
			{
				name:        "cross-Route collision rejects takeover",
				routeName:   "requesting-route",
				routeUID:    "requesting-route-uid",
				secretName:  "shared-secret",
				extraRoutes: []*routev1.Route{owningRoute},
				ownerRefs: []metav1.OwnerReference{
					{
						APIVersion: controllerKind.GroupVersion().String(),
						Kind:       controllerKind.Kind,
						Name:       owningRoute.Name,
						UID:        owningRoute.UID,
						Controller: &trueVal,
					},
				},
				secretData: map[string][]byte{
					corev1.TLSCertKey:       []byte("owner-cert"),
					corev1.TLSPrivateKeyKey: []byte("owner-key"),
				},
			},
			{
				name:       "unowned Secret collision",
				routeName:  "test-route",
				routeUID:   "route-uid-6",
				secretName: "unowned-secret",
			},
			{
				name:       "wrong APIVersion controllerRef collision",
				routeName:  "test-route",
				routeUID:   "route-uid-7",
				secretName: "wrong-apiversion-secret",
				ownerRefs: []metav1.OwnerReference{
					{
						APIVersion: "example.io/v1",
						Kind:       "Route",
						Name:       "test-route",
						UID:        "route-uid-7",
						Controller: &trueVal,
					},
				},
			},
			{
				name:       "non-Route Kind controllerRef collision",
				routeName:  "test-route",
				routeUID:   "route-uid-9",
				secretName: "wrong-kind-secret",
				ownerRefs: []metav1.OwnerReference{
					{
						APIVersion: controllerKind.GroupVersion().String(),
						Kind:       "Ingress",
						Name:       "test-route",
						UID:        "route-uid-9",
						Controller: &trueVal,
					},
				},
			},
			{
				name:       "empty controllerRef UID with empty route UID",
				routeName:  "test-route",
				routeUID:   "",
				secretName: "empty-uid-secret",
				ownerRefs: []metav1.OwnerReference{
					{
						APIVersion: controllerKind.GroupVersion().String(),
						Kind:       controllerKind.Kind,
						Name:       "test-route",
						UID:        "",
						Controller: &trueVal,
					},
				},
			},
			{
				name:        "empty route UID against owned Secret",
				routeName:   "test-route",
				routeUID:    "",
				secretName:  "owned-secret-empty-route-uid",
				extraRoutes: []*routev1.Route{owningRoute},
				ownerRefs: []metav1.OwnerReference{
					{
						APIVersion: controllerKind.GroupVersion().String(),
						Kind:       controllerKind.Kind,
						Name:       owningRoute.Name,
						UID:        owningRoute.UID,
						Controller: &trueVal,
					},
				},
			},
			{
				name:       "recreated Route with same name but different UID",
				routeName:  "test-route",
				routeUID:   "recreated-route-uid",
				secretName: "recreated-route-secret",
				ownerRefs: []metav1.OwnerReference{
					{
						APIVersion: controllerKind.GroupVersion().String(),
						Kind:       controllerKind.Kind,
						Name:       "test-route",
						UID:        "previous-route-uid",
						Controller: &trueVal,
					},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				rc, _, kubeInf, routeInf := newTestRouteController()
				recorder := record.NewFakeRecorder(10)
				rc.recorder = recorder
				kubeClient := rc.kubeClient.(*fake.Clientset)

				for _, extra := range tc.extraRoutes {
					_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(extra.DeepCopy())
				}

				route := &routev1.Route{
					ObjectMeta: metav1.ObjectMeta{
						Name:      tc.routeName,
						Namespace: "default",
						UID:       tc.routeUID,
						Annotations: map[string]string{
							"kubernetes.io/tls-acme": "true",
							api.AcmeSecretName:       tc.secretName,
						},
					},
					Spec: routev1.RouteSpec{
						Host: "example.com",
						TLS: &routev1.TLSConfig{
							Certificate: "cert-pem",
							Key:         "key-pem",
						},
					},
				}
				_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

				existingSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:            tc.secretName,
						Namespace:       "default",
						OwnerReferences: tc.ownerRefs,
					},
					Type: corev1.SecretTypeTLS,
					Data: tc.secretData,
				}
				_, _ = kubeClient.CoreV1().Secrets("default").Create(ctx, existingSecret, metav1.CreateOptions{})
				_ = kubeInf.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(existingSecret)
				kubeClient.ClearActions()

				err := rc.syncRouteToSecret(ctx, "default/"+tc.routeName)
				if err == nil {
					t.Fatalf("expected error on %s, got nil", tc.name)
				}

				creates, updates := countSecretWrites(kubeClient.Actions())
				if creates != 0 || updates != 0 {
					t.Errorf("expected 0 Secret create/update actions on %s, got creates=%d updates=%d", tc.name, creates, updates)
				}
				assertCollidingSecretEvent(t, recorder)
			})
		}
	})

	t.Run("no-op update suppression and cert update preserving extra non-controller OwnerReference", func(t *testing.T) {
		ctx := context.Background()
		rc, _, kubeInf, routeInf := newTestRouteController()
		rc.recorder = record.NewFakeRecorder(10)
		kubeClient := rc.kubeClient.(*fake.Clientset)

		route := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-route",
				Namespace: "default",
				UID:       "route-uid-8",
				Annotations: map[string]string{
					"kubernetes.io/tls-acme": "true",
					api.AcmeSecretName:       "synced-secret",
				},
			},
			Spec: routev1.RouteSpec{
				Host: "example.com",
				TLS: &routev1.TLSConfig{
					Certificate: "cert-v1",
					Key:         "key-v1",
				},
			},
		}
		_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(route)

		extraOwnerRef := metav1.OwnerReference{
			APIVersion: "v1",
			Kind:       "ConfigMap",
			Name:       "extra-owner",
			UID:        "extra-owner-uid",
			Controller: &falseVal,
		}
		existingSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "synced-secret",
				Namespace: "default",
				OwnerReferences: []metav1.OwnerReference{
					{
						APIVersion: controllerKind.GroupVersion().String(),
						Kind:       controllerKind.Kind,
						Name:       route.Name,
						UID:        route.UID,
						Controller: &trueVal,
					},
					extraOwnerRef,
				},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{
				corev1.TLSCertKey:       []byte("cert-v1"),
				corev1.TLSPrivateKeyKey: []byte("key-v1"),
			},
		}
		_, _ = kubeClient.CoreV1().Secrets("default").Create(ctx, existingSecret, metav1.CreateOptions{})
		_ = kubeInf.InformersForOrGlobal("default").Core().V1().Secrets().Informer().GetIndexer().Add(existingSecret)
		kubeClient.ClearActions()

		// 1. Unchanged cert/key must suppress update
		if err := rc.syncRouteToSecret(ctx, "default/test-route"); err != nil {
			t.Fatalf("no-op syncRouteToSecret failed: %v", err)
		}
		creates, updates := countSecretWrites(kubeClient.Actions())
		if creates != 0 || updates != 0 {
			t.Fatalf("expected 0 Secret create/update actions on no-op sync, got creates=%d updates=%d", creates, updates)
		}

		// 2. Updating Route cert must update Secret while preserving extra OwnerReference
		updatedRoute := route.DeepCopy()
		updatedRoute.Spec.TLS.Certificate = "cert-v2"
		updatedRoute.Spec.TLS.Key = "key-v2"
		_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Update(updatedRoute)
		kubeClient.ClearActions()

		if err := rc.syncRouteToSecret(ctx, "default/test-route"); err != nil {
			t.Fatalf("cert-update syncRouteToSecret failed: %v", err)
		}
		creates, updates = countSecretWrites(kubeClient.Actions())
		if creates != 0 || updates != 1 {
			t.Fatalf("expected 0 creates and 1 update on cert update, got creates=%d updates=%d", creates, updates)
		}

		updatedSecret, err := kubeClient.CoreV1().Secrets("default").Get(ctx, "synced-secret", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("failed to get updated Secret: %v", err)
		}
		if string(updatedSecret.Data[corev1.TLSCertKey]) != "cert-v2" || string(updatedSecret.Data[corev1.TLSPrivateKeyKey]) != "key-v2" {
			t.Errorf("expected updated TLS data cert-v2/key-v2, got %+v", updatedSecret.Data)
		}
		if len(updatedSecret.OwnerReferences) != 2 || !apiequality.Semantic.DeepEqual(updatedSecret.OwnerReferences[1], extraOwnerRef) {
			t.Errorf("expected extra non-controller OwnerReference %+v to be preserved, got %+v", extraOwnerRef, updatedSecret.OwnerReferences)
		}
	})
}

func TestResolveControllerRef(t *testing.T) {
	rc, _, _, routeInf := newTestRouteController()
	trueVal := true

	validRoute := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "valid-route",
			Namespace: "default",
			UID:       "valid-route-uid",
		},
	}
	emptyUIDRoute := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "empty-uid-route",
			Namespace: "default",
			UID:       "",
		},
	}
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(validRoute)
	_ = routeInf.InformersForOrGlobal("default").Route().V1().Routes().Informer().GetIndexer().Add(emptyUIDRoute)

	if got := rc.resolveControllerRef("default", nil); got != nil {
		t.Errorf("expected nil for nil controllerRef, got %+v", got)
	}

	emptyUIDRef := &metav1.OwnerReference{
		APIVersion: controllerKind.GroupVersion().String(),
		Kind:       controllerKind.Kind,
		Name:       emptyUIDRoute.Name,
		UID:        "",
		Controller: &trueVal,
	}
	if got := rc.resolveControllerRef("default", emptyUIDRef); got != nil {
		t.Errorf("expected nil for empty controllerRef UID, got %+v", got)
	}

	wrongKindRef := &metav1.OwnerReference{
		APIVersion: controllerKind.GroupVersion().String(),
		Kind:       "Ingress",
		Name:       validRoute.Name,
		UID:        validRoute.UID,
		Controller: &trueVal,
	}
	if got := rc.resolveControllerRef("default", wrongKindRef); got != nil {
		t.Errorf("expected nil for non-Route Kind controllerRef, got %+v", got)
	}

	wrongAPIVersionRef := &metav1.OwnerReference{
		APIVersion: "example.io/v1",
		Kind:       controllerKind.Kind,
		Name:       validRoute.Name,
		UID:        validRoute.UID,
		Controller: &trueVal,
	}
	if got := rc.resolveControllerRef("default", wrongAPIVersionRef); got != nil {
		t.Errorf("expected nil for wrong APIVersion controllerRef, got %+v", got)
	}

	missingRouteRef := &metav1.OwnerReference{
		APIVersion: controllerKind.GroupVersion().String(),
		Kind:       controllerKind.Kind,
		Name:       "missing-route",
		UID:        "missing-route-uid",
		Controller: &trueVal,
	}
	if got := rc.resolveControllerRef("default", missingRouteRef); got != nil {
		t.Errorf("expected nil for missing Route controllerRef, got %+v", got)
	}

	mismatchedUIDRef := &metav1.OwnerReference{
		APIVersion: controllerKind.GroupVersion().String(),
		Kind:       controllerKind.Kind,
		Name:       validRoute.Name,
		UID:        "different-route-uid",
		Controller: &trueVal,
	}
	if got := rc.resolveControllerRef("default", mismatchedUIDRef); got != nil {
		t.Errorf("expected nil for mismatched Route UID controllerRef, got %+v", got)
	}

	validRef := &metav1.OwnerReference{
		APIVersion: controllerKind.GroupVersion().String(),
		Kind:       controllerKind.Kind,
		Name:       validRoute.Name,
		UID:        validRoute.UID,
		Controller: &trueVal,
	}
	got := rc.resolveControllerRef("default", validRef)
	if got == nil || got.UID != validRoute.UID {
		t.Errorf("expected validRoute (UID=%q), got %+v", validRoute.UID, got)
	}
}

func TestSync_ExposerErrorMessages(t *testing.T) {
	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	trueVal := true
	const (
		namespace = "default"
		routeName = "test-route"
		routeUID  = types.UID("route-uid")
		exposerID = "example.com:/.well-known/acme-challenge/test-token"
	)
	tmpName := getTemporaryName(exposerID)
	expectedKey := namespace + "/" + tmpName

	newTestServer := func() *httptest.Server {
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "test-nonce")
			switch r.URL.Path {
			case "/directory":
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`, ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
			case "/new-nonce":
				w.WriteHeader(http.StatusNoContent)
			case "/order/1":
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"status":"pending","authorizations":[%q]}`, ts.URL+"/authz/1")
			case "/authz/1":
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"status":"pending","challenges":[{"type":"http-01","url":%q,"token":"test-token","status":"pending"}]}`, ts.URL+"/challenge/1")
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		return ts
	}

	setupFixture := func(t *testing.T, serverURL string) (*RouteController, kubeinformers.Interface, routeinformers.Interface) {
		t.Helper()
		rc, _, kubeInf, routeInf := newTestRouteController()

		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-issuer",
				Namespace: namespace,
			},
			Data: map[string]string{
				"cert-issuer.types.acme.openshift.io": `type: ACME
secretName: letsencrypt-live
acmeCertIssuer:
  directoryURL: ` + serverURL + `/directory`,
			},
		}
		_ = kubeInf.InformersForOrGlobal(namespace).Core().V1().ConfigMaps().Informer().GetIndexer().Add(cm)

		accountSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "letsencrypt-live",
				Namespace: namespace,
			},
			Data: map[string][]byte{
				corev1.TLSPrivateKeyKey: keyPem,
			},
		}
		_ = kubeInf.InformersForOrGlobal(namespace).Core().V1().Secrets().Informer().GetIndexer().Add(accountSecret)

		route := &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:      routeName,
				Namespace: namespace,
				UID:       routeUID,
				Annotations: map[string]string{
					"kubernetes.io/tls-acme":             "true",
					"acme.openshift.io/cert-issuer-name": "test-issuer",
				},
			},
			Spec: routev1.RouteSpec{
				Host: "example.com",
			},
			Status: routev1.RouteStatus{
				Ingress: []routev1.RouteIngress{
					{
						Conditions: []routev1.RouteIngressCondition{
							{
								Type:   routev1.RouteAdmitted,
								Status: corev1.ConditionTrue,
							},
						},
					},
				},
			},
		}
		if err := setStatus(&route.ObjectMeta, &api.Status{
			ProvisioningStatus: api.CertProvisioningStatus{
				OrderURI:    serverURL + "/order/1",
				OrderStatus: acme.StatusPending,
			},
		}); err != nil {
			t.Fatalf("setStatus failed: %v", err)
		}
		_ = routeInf.InformersForOrGlobal(namespace).Route().V1().Routes().Informer().GetIndexer().Add(route)

		return rc, kubeInf, routeInf
	}

	validExposerRoute := func() *routev1.Route {
		return &routev1.Route{
			ObjectMeta: metav1.ObjectMeta{
				Name:      tmpName,
				Namespace: namespace,
				UID:       "exposer-route-uid",
				OwnerReferences: []metav1.OwnerReference{
					{
						APIVersion: controllerKind.GroupVersion().String(),
						Kind:       controllerKind.Kind,
						Name:       routeName,
						UID:        routeUID,
						Controller: &trueVal,
					},
				},
				Annotations: map[string]string{
					api.AcmeExposerID: exposerID,
				},
			},
		}
	}

	validExposerOwnerRef := func(er *routev1.Route) []metav1.OwnerReference {
		return []metav1.OwnerReference{
			{
				APIVersion: controllerKind.GroupVersion().String(),
				Kind:       controllerKind.Kind,
				Name:       er.Name,
				UID:        er.UID,
				Controller: &trueVal,
			},
		}
	}

	validExposerSecret := func(er *routev1.Route) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:            tmpName,
				Namespace:       namespace,
				OwnerReferences: validExposerOwnerRef(er),
				Annotations: map[string]string{
					api.AcmeExposerID: exposerID,
				},
			},
		}
	}

	validExposerRS := func(er *routev1.Route) *appsv1.ReplicaSet {
		return &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:            tmpName,
				Namespace:       namespace,
				OwnerReferences: validExposerOwnerRef(er),
				Annotations: map[string]string{
					api.AcmeExposerID: exposerID,
				},
			},
		}
	}

	validExposerService := func(er *routev1.Route) *corev1.Service {
		return &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:            tmpName,
				Namespace:       namespace,
				OwnerReferences: validExposerOwnerRef(er),
				Annotations: map[string]string{
					api.AcmeExposerID: exposerID,
				},
			},
		}
	}

	assertErr := func(t *testing.T, err error, wantSubstrings []string, forbidSubstrings []string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected non-nil error, got nil")
		}
		msg := err.Error()
		for _, want := range wantSubstrings {
			if !strings.Contains(msg, want) {
				t.Errorf("expected error %q to contain %q", msg, want)
			}
		}
		for _, forbid := range forbidSubstrings {
			if strings.Contains(msg, forbid) {
				t.Errorf("expected error %q not to contain %q", msg, forbid)
			}
		}
	}

	t.Run("exposerRoute ID mismatch", func(t *testing.T) {
		ts := newTestServer()
		defer ts.Close()

		rc, _, routeInf := setupFixture(t, ts.URL)
		er := validExposerRoute()
		er.Annotations[api.AcmeExposerID] = "wrong-id"
		_ = routeInf.InformersForOrGlobal(namespace).Route().V1().Routes().Informer().GetIndexer().Add(er)

		err := rc.sync(context.Background(), namespace+"/"+routeName)
		assertErr(t, err, []string{"exposer route " + expectedKey, "id mismatch"}, []string{"id missmatch"})
	})

	t.Run("exposerSecret error messages", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(s *corev1.Secret)
			wants  []string
			forbid []string
		}{
			{
				name: "missing OwnerReferences",
				mutate: func(s *corev1.Secret) {
					s.OwnerReferences = nil
				},
				wants:  []string{"secret " + expectedKey, "exposer route " + expectedKey},
				forbid: []string{"expúoser"},
			},
			{
				name: "mismatched OwnerReferences",
				mutate: func(s *corev1.Secret) {
					s.OwnerReferences[0].UID = "other-uid"
				},
				wants:  []string{"secret " + expectedKey, "exposer route " + expectedKey},
				forbid: []string{"expúoser"},
			},
			{
				name: "missing AcmeExposerID",
				mutate: func(s *corev1.Secret) {
					delete(s.Annotations, api.AcmeExposerID)
				},
				wants: []string{"exposer secret " + expectedKey, "misses exposer id"},
			},
			{
				name: "mismatched AcmeExposerID",
				mutate: func(s *corev1.Secret) {
					s.Annotations[api.AcmeExposerID] = "wrong-id"
				},
				wants:  []string{"exposer secret " + expectedKey, "id mismatch"},
				forbid: []string{"id missmatch"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ts := newTestServer()
				defer ts.Close()

				rc, kubeInf, routeInf := setupFixture(t, ts.URL)
				er := validExposerRoute()
				_ = routeInf.InformersForOrGlobal(namespace).Route().V1().Routes().Informer().GetIndexer().Add(er)

				es := validExposerSecret(er)
				tc.mutate(es)
				_ = kubeInf.InformersForOrGlobal(namespace).Core().V1().Secrets().Informer().GetIndexer().Add(es)

				err := rc.sync(context.Background(), namespace+"/"+routeName)
				assertErr(t, err, tc.wants, tc.forbid)
			})
		}
	})

	t.Run("exposerRS error messages", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(rs *appsv1.ReplicaSet)
			wants  []string
			forbid []string
		}{
			{
				name: "missing OwnerReferences",
				mutate: func(rs *appsv1.ReplicaSet) {
					rs.OwnerReferences = nil
				},
				wants: []string{"RS " + expectedKey, "exposer route " + expectedKey},
			},
			{
				name: "mismatched OwnerReferences",
				mutate: func(rs *appsv1.ReplicaSet) {
					rs.OwnerReferences[0].UID = "other-uid"
				},
				wants: []string{"RS " + expectedKey, "exposer route " + expectedKey},
			},
			{
				name: "missing AcmeExposerID",
				mutate: func(rs *appsv1.ReplicaSet) {
					delete(rs.Annotations, api.AcmeExposerID)
				},
				wants: []string{"exposer RS " + expectedKey, "misses exposer id"},
			},
			{
				name: "mismatched AcmeExposerID",
				mutate: func(rs *appsv1.ReplicaSet) {
					rs.Annotations[api.AcmeExposerID] = "wrong-id"
				},
				wants:  []string{"exposer RS " + expectedKey, "id mismatch"},
				forbid: []string{"id missmatch"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ts := newTestServer()
				defer ts.Close()

				rc, kubeInf, routeInf := setupFixture(t, ts.URL)
				er := validExposerRoute()
				_ = routeInf.InformersForOrGlobal(namespace).Route().V1().Routes().Informer().GetIndexer().Add(er)
				_ = kubeInf.InformersForOrGlobal(namespace).Core().V1().Secrets().Informer().GetIndexer().Add(validExposerSecret(er))

				ers := validExposerRS(er)
				tc.mutate(ers)
				_ = kubeInf.InformersForOrGlobal(namespace).Apps().V1().ReplicaSets().Informer().GetIndexer().Add(ers)

				err := rc.sync(context.Background(), namespace+"/"+routeName)
				assertErr(t, err, tc.wants, tc.forbid)
			})
		}
	})

	t.Run("exposerService error messages", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(svc *corev1.Service)
			wants  []string
			forbid []string
		}{
			{
				name: "missing OwnerReferences",
				mutate: func(svc *corev1.Service) {
					svc.OwnerReferences = nil
				},
				wants: []string{"service " + expectedKey, "exposer route " + expectedKey},
			},
			{
				name: "mismatched OwnerReferences",
				mutate: func(svc *corev1.Service) {
					svc.OwnerReferences[0].UID = "other-uid"
				},
				wants: []string{"service " + expectedKey, "exposer route " + expectedKey},
			},
			{
				name: "missing AcmeExposerID",
				mutate: func(svc *corev1.Service) {
					delete(svc.Annotations, api.AcmeExposerID)
				},
				wants: []string{"exposer service " + expectedKey, "misses exposer id"},
			},
			{
				name: "mismatched AcmeExposerID",
				mutate: func(svc *corev1.Service) {
					svc.Annotations[api.AcmeExposerID] = "wrong-id"
				},
				wants:  []string{"exposer service " + expectedKey, "id mismatch"},
				forbid: []string{"id missmatch"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ts := newTestServer()
				defer ts.Close()

				rc, kubeInf, routeInf := setupFixture(t, ts.URL)
				er := validExposerRoute()
				_ = routeInf.InformersForOrGlobal(namespace).Route().V1().Routes().Informer().GetIndexer().Add(er)
				_ = kubeInf.InformersForOrGlobal(namespace).Core().V1().Secrets().Informer().GetIndexer().Add(validExposerSecret(er))
				_ = kubeInf.InformersForOrGlobal(namespace).Apps().V1().ReplicaSets().Informer().GetIndexer().Add(validExposerRS(er))

				esvc := validExposerService(er)
				tc.mutate(esvc)
				_ = kubeInf.InformersForOrGlobal(namespace).Core().V1().Services().Informer().GetIndexer().Add(esvc)

				err := rc.sync(context.Background(), namespace+"/"+routeName)
				assertErr(t, err, tc.wants, tc.forbid)
			})
		}
	})
}
