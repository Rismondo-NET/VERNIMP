# Kubernetes TLS secret

Use this target to keep the certificate in a `kubernetes.io/tls` secret current. VERNIMP talks to the API server directly. It installs nothing in the cluster and needs no agent there. If cert-manager should request certificates itself, use the VERNIMP ACME server with cert-manager instead.

This target has been tested only against a local model of the Kubernetes API, written from the public documentation. No real cluster was used. Test a complete renewal in a test cluster first.

## Requirements

- Kubernetes 1.28 or later. VERNIMP asks the cluster which service account a token belongs to, and older versions do not offer that request.
- A network path from VERNIMP to the API server, usually on port 6443. The address must be allowed for the environment, and in tenant mode for the tenant.
- The CA certificate of the cluster. The certificate of the API server must cover the address you enter.

## Create the service account

[Open the connection form](../consumers/README.md#first-connection). Choose **Kubernetes** under **Kind of system** to see the same text ready to copy.

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: vernimp
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: vernimp
  namespace: vernimp
automountServiceAccountToken: false
---
apiVersion: v1
kind: Secret
metadata:
  name: vernimp-token
  namespace: vernimp
  annotations:
    kubernetes.io/service-account.name: vernimp
type: kubernetes.io/service-account-token
```

Read the two values for the connection:

```sh
# Cluster CA certificate
kubectl -n vernimp get secret vernimp-token -o jsonpath='{.data.ca\.crt}' | base64 -d
# API token
kubectl -n vernimp get secret vernimp-token -o jsonpath='{.data.token}' | base64 -d
```

This token does not expire. You can use a token with an expiry date instead (`kubectl create token`). VERNIMP does not renew it. Preview says when it expires before the new certificate does, and **How VERNIMP reaches it → More → Read when the token ends…** on the system shows the date. Create the next token for the same service account and use **Replace credential…**.

## Allow one secret

The account has no access until you allow a secret. The binding form shows this role with your names filled in.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: "vernimp-shop-tls"
  namespace: "shop"
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["shop-tls"]
    verbs: ["get", "update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: "vernimp-shop-tls"
  namespace: "shop"
subjects:
  - kind: ServiceAccount
    name: vernimp
    namespace: vernimp
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: "vernimp-shop-tls"
```

If VERNIMP should create a missing secret, add this rule:

```yaml
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["create"]
```

Kubernetes cannot limit `create` to one name. With this rule the account can create any secret in that namespace. It can still read and update only the named one.

Someone who steals the token can do more with this rule while the named secret is missing: create a secret with that name that Kubernetes fills with the token of another service account in the namespace, and read it. Remove the rule after the first delivery. Renewals do not need it. In a namespace whose service accounts have powerful rights, create the secret yourself and keep **Stop**.

The right to list secrets is not needed. Without it, VERNIMP cannot show the secrets of the cluster and you enter the name. Kubernetes has no right for names alone: an account that may list secrets can also read their contents. VERNIMP requests only the names, labels and annotations.

## Add the target

1. In the [connection form](../consumers/README.md#first-connection), choose **Kubernetes**. Enter the address and port of the API server, the CA certificate and the token. A pinned key is not offered, because clusters replace the certificate and key of their API server themselves.
2. Save the connection. Check its identity under **How VERNIMP reaches it**. VERNIMP records the namespace, name and UID of the service account as the identity. VERNIMP accepts one connection for each API server, so all secrets of a cluster use the same service account.
3. Select the secret on the list of places. If it is missing, enter its namespace and name under **The place is not listed**.
4. For a secret that you entered, choose under **If missing** what happens when the secret is not there: **Stop** or **Create the secret**. The row shows the role that allows the change.
5. In the same row, enter the address of the ingress, gateway or load balancer that serves this secret. Without one the delivery ends at **bound, not probed (no endpoint)** and is never shown as verified, because VERNIMP then knows only what the secret holds.
6. [Review and confirm the delivery](../consumers/README.md#add-a-certificate-in-one-go). Check the namespace and secret name before confirming.

## What VERNIMP changes

Only `tls.crt` (certificate and intermediates) and `tls.key` (PKCS#8). Other keys, labels and annotations are sent back as they were read. That includes `ca.crt`. Preview reminds you to check it when it is there. A secret VERNIMP creates gets the label `app.kubernetes.io/managed-by: vernimp`.

Preview and the plan of a delivery record which secret they found: its UID and a SHA-256 of `tls.crt` and `tls.key`. VERNIMP writes only if the secret is still exactly that one. A secret that was deleted and created again is another secret, even with the same name and content. If the plan found no secret, the delivery only creates one. It never takes over a secret that appears meanwhile. Changed labels and other keys do not stop a delivery.

Every update also carries the resource version that was read. If anything in the secret changed in between, Kubernetes refuses the update, and VERNIMP reads the secret again before it tries again.

A certificate counts as delivered only with its complete chain in the right order and its private key. If the secret holds the right certificate with a missing, extra or reordered chain certificate, **Preview** says so and **Deliver** repairs it. VERNIMP reads the secret during preview and delivery only. It does not watch it in between.

VERNIMP refuses a secret that

- has another type, is immutable or is being deleted
- has an owner reference
- carries the label `app.kubernetes.io/managed-by` with another value than `vernimp`
- carries a label or annotation of one of these tools:

| Tool | Sign |
| --- | --- |
| cert-manager | `cert-manager.io/certificate-name`, `cert-manager.io/issuer-name`, `controller.cert-manager.io/…` |
| Argo CD | `argocd.argoproj.io/…` |
| Flux | `kustomize.toolkit.fluxcd.io/…`, `helm.toolkit.fluxcd.io/…` |
| Helm | `meta.helm.sh/release-name` |
| External Secrets | `reconcile.external-secrets.io/…` |
| Sealed Secrets | `sealedsecrets.bitnami.com/managed` |
| Rancher Fleet, K3s | `objectset.rio.cattle.io/…` |
| Config Sync | `configmanagement.gke.io/…`, `configsync.gke.io/…` |
| Reflector | `reflector.v1.k8s.emberstack.com/reflects` |
| Kubernetes Replicator | `replicator.v1.mittwald.de/replicate-from`, `replicator.v1.mittwald.de/replicated-from-version` |

A tool that leaves no sign cannot be recognised. Argo CD before 3.0 marks its objects only with the label `app.kubernetes.io/instance`. Many other tools set that label too, so VERNIMP does not refuse such a secret. Preview warns about it. A later `kubectl apply` of a file that contains the certificate also puts the old one back. Remove the certificate from such files.

## Results and recovery

| Result | What VERNIMP does | What you do |
| --- | --- | --- |
| The answer is lost, or VERNIMP restarts | Reads the secret. It writes again only if the secret still holds the previous certificate. | Nothing |
| Labels or other keys changed at the same moment | Overwrites nothing, reads the secret again and tries again | Nothing |
| The certificate, chain or key changed after planning | Stops | Check who changed it, then preview and deliver again |
| The secret was deleted, or deleted and created again | Stops, and does not create or change it | Check who did it, then preview and deliver again |
| A secret appeared that did not exist at planning | Stops, and does not change it | Check who created it, then preview and deliver again |
| A right is missing | Stops and names the right, secret and namespace. Other secrets are still delivered. | Add the right to the role, then retry |
| The token expired or was withdrawn | Stops all deliveries of this connection | Replace the credential |
| An admission rule refuses the update | Stops and shows the reason Kubernetes gives | Change the rule or the certificate, then retry |

**Roll back…** writes the previous version again if VERNIMP issued or imported it and it has not expired. VERNIMP does not store a private key it finds in the secret. It writes only to the secret it delivered to, and only while that secret holds exactly what was delivered. Otherwise the rollback stops and says what changed. VERNIMP cannot restore the certificate that was there before the first delivery, and preview asks you to acknowledge that. Keep a backup of the secret if you need it. VERNIMP never deletes a secret, not even one it created. The first delivery to a secret that VERNIMP created therefore cannot be rolled back.

### The cluster has a new CA or service account

- **New CA:** no token is sent until you replace the CA certificate. Choose **How VERNIMP reaches it → More → CA certificate…**, then **Replace CA certificate…**. During a rotation the cluster can use both CAs. Paste both certificates then, and remove the old one afterwards. See [Replace the CA certificate of a connection](../consumers/README.md#replace-the-ca-certificate-of-a-connection). The test uses the saved token. If the cluster no longer accepts it, choose **Replace credential…** first.
- **New service account:** a service account that was deleted and created again has a new UID. The recorded identity of a connection cannot be changed, so VERNIMP stops every write. Check every place that uses this connection before [removing the system](../consumers/README.md#rename-remove-or-pause-a-consumer). Add it again with the new token and review each place. The certificates in VERNIMP and the secrets in the cluster stay.

## API requests

VERNIMP can send only these requests:

| Request | Purpose |
| --- | --- |
| `POST /apis/authentication.k8s.io/v1/selfsubjectreviews` | Which service account the token belongs to. Stores nothing. |
| `POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews` | Whether the account may update or create the secret. Stores nothing. |
| `GET /api/v1/namespaces/{namespace}/secrets/{name}` | Read the named secret |
| `PUT /api/v1/namespaces/{namespace}/secrets/{name}` | Update the named secret |
| `POST /api/v1/namespaces/{namespace}/secrets` | Create it, only if chosen |
| `GET /api/v1/secrets` | Names of TLS secrets for the binding form, only on request |

The token and private keys do not appear in logs, errors, the job or the audit log.
