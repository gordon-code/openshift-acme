// Package acme implements the ACME CertIssuer that drives certificate
// ordering and account management via golang.org/x/crypto/acme.
package acme

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"
	"sigs.k8s.io/yaml"

	"github.com/gordon-code/openshift-acme/pkg/api"
	"github.com/gordon-code/openshift-acme/pkg/helpers"
	kubeinformers "github.com/gordon-code/openshift-acme/pkg/machinery/informers/kube"
)

const (
	ControllerName = "openshift-acme-acme-account-controller"
)

var (
	KeyFunc = cache.DeletionHandlingMetaNamespaceKeyFunc
)

var once sync.Once

func acceptTerms(tosURL string) bool {
	once.Do(func() {
		klog.Infof("By continuing running this program you agree to the CA's Terms of Service (%s). If you do not agree exit the program immediately!", tosURL)
	})

	return true
}

type AccountController struct {
	kubeClient                 kubernetes.Interface
	kubeInformersForNamespaces kubeinformers.Interface
	acmeTimeout                time.Duration

	cachesToSync []cache.InformerSynced

	recorder record.EventRecorder

	queue workqueue.TypedRateLimitingInterface[string]
}

func NewAccountController(
	kubeClient kubernetes.Interface,
	kubeInformersForNamespaces kubeinformers.Interface,
) *AccountController {
	eventBroadcaster := record.NewBroadcaster()
	eventBroadcaster.StartLogging(klog.Infof)
	eventBroadcaster.StartRecordingToSink(&typedcorev1.EventSinkImpl{Interface: kubeClient.CoreV1().Events("")})

	ac := &AccountController{
		kubeClient:                 kubeClient,
		kubeInformersForNamespaces: kubeInformersForNamespaces,
		acmeTimeout:                15 * time.Second,

		recorder: eventBroadcaster.NewRecorder(scheme.Scheme, corev1.EventSource{Component: ControllerName}),

		queue: workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
	}

	if len(kubeInformersForNamespaces.Namespaces()) < 1 {
		panic("no namespace set up")
	}

	for _, namespace := range kubeInformersForNamespaces.Namespaces() {
		klog.V(4).Infof("Setting up kube informers for namespace %q", namespace)
		informers := kubeInformersForNamespaces.InformersFor(namespace)

		_, err := informers.Core().V1().ConfigMaps().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    ac.addConfigMap,
			UpdateFunc: ac.updateConfigMap,
			DeleteFunc: ac.deleteConfigMap,
		})
		if err != nil {
			utilruntime.HandleError(fmt.Errorf("can't add ConfigMap event handler: %w", err))
		}
		ac.cachesToSync = append(ac.cachesToSync, informers.Core().V1().ConfigMaps().Informer().HasSynced)

		_, err = informers.Core().V1().Secrets().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
			// Controller is only provisioning new secret if it is missing so it only cares to reconcile deletes.
			DeleteFunc: ac.deleteSecret,
		})
		if err != nil {
			utilruntime.HandleError(fmt.Errorf("can't add Secret event handler: %w", err))
		}
		ac.cachesToSync = append(ac.cachesToSync, informers.Core().V1().Secrets().Informer().HasSynced)
	}

	return ac
}

func (ac *AccountController) Run(ctx context.Context, workers int) {
	defer utilruntime.HandleCrash()
	defer ac.queue.ShutDown()

	var wg sync.WaitGroup
	klog.Info("Starting Account controller")
	defer func() {
		klog.Info("Shutting down Account controller")
		ac.queue.ShutDown()
		wg.Wait()
		klog.Info("Account controller shut down")
	}()

	synced := cache.WaitForNamedCacheSync("account controller", ctx.Done(), ac.cachesToSync...)
	if !synced {
		return
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wait.UntilWithContext(ctx, ac.runWorker, time.Second)
		}()
	}

	<-ctx.Done()
}

func (ac *AccountController) runWorker(ctx context.Context) {
	for ac.processNextItem(ctx) {
	}
}

func (ac *AccountController) processNextItem(ctx context.Context) bool {
	key, quit := ac.queue.Get()
	if quit {
		return false
	}
	defer ac.queue.Done(key)

	err := ac.sync(ctx, key)

	if err == nil {
		ac.queue.Forget(key)
		return true
	}

	utilruntime.HandleError(fmt.Errorf("%v failed with : %v", key, err))
	ac.queue.AddRateLimited(key)

	return true
}

func (ac *AccountController) enqueueAccount(cm *corev1.ConfigMap) {
	key, err := KeyFunc(cm)
	if err != nil {
		utilruntime.HandleError(fmt.Errorf("couldn't get key for account object: %w", err))
		return
	}

	ac.queue.Add(key)
}

func (ac *AccountController) addConfigMap(obj interface{}) {
	cm := obj.(*corev1.ConfigMap)

	if !api.AccountLabelSet.AsSelector().Matches(labels.Set(cm.Labels)) {
		return
	}

	klog.V(4).Infof("Adding ConfigMap %s/%s UID=%s RV=%s", cm.Namespace, cm.Name, cm.UID, cm.ResourceVersion)
	ac.enqueueAccount(cm)
}

func (ac *AccountController) updateConfigMap(old, cur interface{}) {
	oldConfigMap := old.(*corev1.ConfigMap)
	newConfigMap := cur.(*corev1.ConfigMap)

	if !api.AccountLabelSet.AsSelector().Matches(labels.Set(newConfigMap.Labels)) {
		klog.V(5).Infof("Skipping ConfigMap %s/%s UID=%s RV=%s", newConfigMap.Namespace, newConfigMap.Name, newConfigMap.UID, newConfigMap.ResourceVersion)
		return
	}

	klog.V(4).Infof("Updating ConfigMap from %s/%s UID=%s RV=%s to %s/%s UID=%s,RV=%s",
		oldConfigMap.Namespace, oldConfigMap.Name, oldConfigMap.UID, oldConfigMap.ResourceVersion,
		newConfigMap.Namespace, newConfigMap.Name, newConfigMap.UID, newConfigMap.ResourceVersion)

	ac.enqueueAccount(newConfigMap)
}

func (ac *AccountController) deleteConfigMap(obj interface{}) {
	cm, ok := obj.(*corev1.ConfigMap)
	if !ok {
		tombstone, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			utilruntime.HandleError(fmt.Errorf("object is not a ConfigMap neither tombstone: %T", obj))
			return
		}
		cm, ok = tombstone.Obj.(*corev1.ConfigMap)
		if !ok {
			utilruntime.HandleError(fmt.Errorf("tombstone contained object that is not a ConfigMap %T", obj))
			return
		}
	}

	if !api.AccountLabelSet.AsSelector().Matches(labels.Set(cm.Labels)) {
		klog.V(5).Infof("Skipping ConfigMap %s/%s UID=%s RV=%s", cm.Namespace, cm.Name, cm.UID, cm.ResourceVersion)
		return
	}

	klog.V(4).Infof("Deleting ConfigMap %s/%s UID=%s RV=%s", cm.Namespace, cm.Name, cm.UID, cm.ResourceVersion)
	ac.enqueueAccount(cm)
}

func (ac *AccountController) deleteSecret(obj interface{}) {
	secret, ok := obj.(*corev1.Secret)
	if !ok {
		tombstone, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			utilruntime.HandleError(fmt.Errorf("couldn't get object from tombstone %T", obj))
			return
		}
		secret, ok = tombstone.Obj.(*corev1.Secret)
		if !ok {
			utilruntime.HandleError(fmt.Errorf("tombstone contained object that is not a Secret %T", obj))
			return
		}
	}

	allConfigMaps, err := ac.kubeInformersForNamespaces.InformersForOrGlobal(secret.Namespace).Core().V1().ConfigMaps().Lister().ConfigMaps(secret.Namespace).List(api.AccountLabelSet.AsSelector())
	if err != nil {
		utilruntime.HandleError(err)
		return
	}

	for _, cm := range allConfigMaps {
		certIssuerData, ok := cm.Data[api.CertIssuerDataKey]
		if !ok {
			klog.Warningf("ConfigMap %s/%s is matching CertIssuer selectors %q but missing key %q", cm.Namespace, cm.Name, api.AccountLabelSet.String(), api.CertIssuerDataKey)
			continue
		}

		certIssuer := &api.CertIssuer{}
		err := yaml.Unmarshal([]byte(certIssuerData), certIssuer)
		if err != nil {
			klog.Warningf("ConfigMap %s/%s is matching CertIssuer selectors %q but contains invalid object: %v", cm.Namespace, cm.Name, api.AccountLabelSet.String(), err)
			continue
		}

		switch certIssuer.Type {
		case api.CertIssuerTypeAcme:
			if certIssuer.SecretName == secret.Name {
				ac.enqueueAccount(cm)
			}
		default:
			continue
		}
	}
}

func (ac *AccountController) sync(ctx context.Context, key string) error {
	klog.V(4).Infof("Started syncing Account %q", key)
	defer func() {
		klog.V(4).Infof("Finished syncing Account %q", key)
	}()

	namespace, _, err := cache.SplitMetaNamespaceKey(key)
	if err != nil {
		return err
	}

	objReadOnly, exists, err := ac.kubeInformersForNamespaces.InformersForOrGlobal(namespace).Core().V1().ConfigMaps().Informer().GetIndexer().GetByKey(key)
	if err != nil {
		return fmt.Errorf("fetching object with key %q from store failed: %w", key, err)
	}

	if !exists {
		klog.V(4).Infof("ConfigMap %q does not exist anymore\n", key)
		return nil
	}

	cmReadOnly := objReadOnly.(*corev1.ConfigMap)

	// Don't act on objects that are being deleted.
	if cmReadOnly.DeletionTimestamp != nil {
		return nil
	}

	certIssuerData, ok := cmReadOnly.Data[api.CertIssuerDataKey]
	if !ok {
		return fmt.Errorf("configmap %q is matching CertIssuer selectors %q but missing key %q", key, api.AccountLabelSet.String(), api.CertIssuerDataKey)
	}

	certIssuer := &api.CertIssuer{}
	err = yaml.Unmarshal([]byte(certIssuerData), certIssuer)
	if err != nil {
		return fmt.Errorf("configmap %q is matching CertIssuer selectors %q but contains invalid object: %w", key, api.AccountLabelSet.String(), err)
	}

	switch certIssuer.Type {
	case api.CertIssuerTypeAcme:
		break
	default:
		return nil
	}

	// TODO: Validate account fields

	acmeIssuer := certIssuer.AcmeCertIssuer
	if acmeIssuer == nil {
		return fmt.Errorf("ACME issuer is missing AcmeCertIssuer spec")
	}

	client := &acme.Client{
		DirectoryURL: acmeIssuer.DirectoryURL,
		UserAgent:    "github.com/gordon-code/openshift-acme",
	}

	var account *acme.Account

	if len(certIssuer.SecretName) == 0 {
		certIssuer.SecretName = cmReadOnly.Name
	}

	secret, err := ac.kubeInformersForNamespaces.InformersForOrGlobal(cmReadOnly.Namespace).Core().V1().Secrets().Lister().Secrets(cmReadOnly.Namespace).Get(certIssuer.SecretName)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return err
		}

		account, secret, err = ac.registerAccount(ctx, client, cmReadOnly, certIssuer, key)
		if err != nil {
			return err
		}
	}

	client.Key, err = helpers.PrivateKeyFromSecret(secret)
	if err != nil {
		return err
	}

	// TODO: sign statuses with client.Key.Sign so the can't be modified externally

	accountHash := hashAccount(acmeIssuer.Account)
	legacyHash := legacyHashAccount(acmeIssuer.Account)

	accountChanged := accountHash != acmeIssuer.Account.Status.Hash && legacyHash != acmeIssuer.Account.Status.Hash

	// A freshly registered account is already up to date.
	if account == nil && (accountChanged || len(acmeIssuer.Account.Status.URI) == 0) {
		account, err = ac.reconcileAccount(ctx, client, cmReadOnly, acmeIssuer, accountChanged)
		if err != nil {
			return err
		}
	}

	if account != nil {
		acmeIssuer.Account.Status.URI = account.URI
		// Some CAs don't return contacts, don't drop the configured ones in that case.
		if len(account.Contact) > 0 {
			acmeIssuer.Account.Contacts = account.Contact
		}
		acmeIssuer.Account.Status.OrdersURL = account.OrdersURL
		acmeIssuer.Account.Status.AccountStatus = account.Status
		acmeIssuer.Account.Status.Hash = hashAccount(acmeIssuer.Account)
	} else if acmeIssuer.Account.Status.Hash == legacyHash {
		// Migrate legacy fmt.Sprint([64]byte) hashes to hex without contacting the CA.
		acmeIssuer.Account.Status.Hash = accountHash
	}

	cm := cmReadOnly.DeepCopy()
	certIssuerBytes, err := yaml.Marshal(certIssuer)
	if err != nil {
		return fmt.Errorf("configmap %s is matching CertIssuer selectors %q but contains invalid object: %w", key, api.AccountLabelSet.String(), err)
	}

	cm.Data[api.CertIssuerDataKey] = string(certIssuerBytes)

	if apiequality.Semantic.DeepEqual(cmReadOnly, cm) {
		return nil
	}

	_, err = ac.kubeClient.CoreV1().ConfigMaps(cmReadOnly.Namespace).Update(ctx, cm, metav1.UpdateOptions{})
	if err != nil {
		return err
	}

	return nil
}

func (ac *AccountController) registerAccount(
	ctx context.Context,
	client *acme.Client,
	cmReadOnly *corev1.ConfigMap,
	certIssuer *api.CertIssuer,
	key string,
) (*acme.Account, *corev1.Secret, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, nil, err
	}
	client.Key = privateKey

	keyPem := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})

	registerCtx, registerCtxCancel := context.WithTimeout(ctx, ac.acmeTimeout)
	defer registerCtxCancel()
	account := &acme.Account{
		Contact: certIssuer.AcmeCertIssuer.Account.Contacts,
	}
	account, err = client.Register(registerCtx, account, acceptTerms)
	if err != nil {
		return nil, nil, err
	}

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: certIssuer.SecretName,
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			corev1.TLSPrivateKeyKey: keyPem,
		},
	}
	secret, err = ac.kubeClient.CoreV1().Secrets(cmReadOnly.Namespace).Create(ctx, secret, metav1.CreateOptions{})
	if err != nil {
		return nil, nil, err
	}
	ac.recorder.Eventf(cmReadOnly, corev1.EventTypeNormal, "AcmeAccountProvisioned", "Provisioned new ACME account for issuer %q because its secret %s/%s was missing.", key, secret.Namespace, secret.Name)
	return account, secret, nil
}

func (ac *AccountController) reconcileAccount(
	ctx context.Context,
	client *acme.Client,
	cmReadOnly *corev1.ConfigMap,
	acmeIssuer *api.AcmeCertIssuer,
	accountChanged bool,
) (*acme.Account, error) {
	getRegCtx, getRegCtxCancel := context.WithTimeout(ctx, ac.acmeTimeout)
	defer getRegCtxCancel()
	// url argument is not needed for RFC 8555 compliant CAs
	account, err := client.GetReg(getRegCtx, "")
	if err != nil {
		return nil, err
	}
	klog.V(2).Infof("Refreshed account object %s/%s with data from ACME", cmReadOnly.Namespace, cmReadOnly.Name)

	if !accountChanged {
		return account, nil
	}

	// Update the acme account to reflect user changes
	account.Contact = acmeIssuer.Account.Contacts
	// Contacts of an account that was never reconciled are adopted, not removed.
	if len(account.Contact) == 0 && len(acmeIssuer.Account.Status.Hash) > 0 {
		client.HTTPClient = httpClientRemovingContacts(account.URI, client.Key)
	}

	updateCtx, updateCtxCancel := context.WithTimeout(ctx, ac.acmeTimeout)
	defer updateCtxCancel()
	updatedAccount, err := client.UpdateReg(updateCtx, account)
	if err != nil {
		return nil, err
	}
	// CAs are only required to send the account URL when looking the account up.
	updatedAccount.URI = account.URI
	ac.recorder.Event(cmReadOnly, corev1.EventTypeNormal, "AcmeAccountUpdated", "ACME account was updated to reflect data in API.")
	klog.V(2).Infof("Updated ACME account %s/%s to: %#v", cmReadOnly.Namespace, cmReadOnly.Name, updatedAccount)
	return updatedAccount, nil
}

// hashAccount returns a hex encoded hash of the user configurable account fields.
func hashAccount(account api.AcmeAccount) string {
	sum := sha512.Sum512([]byte(fmt.Sprint(account.Contacts)))
	return hex.EncodeToString(sum[:])
}

// legacyHashAccount returns the fmt.Sprint([64]byte) hash format stored by earlier controller versions.
func legacyHashAccount(account api.AcmeAccount) string {
	sum := sha512.Sum512([]byte(fmt.Sprint(account.Contacts)))
	return fmt.Sprint(sum)
}
