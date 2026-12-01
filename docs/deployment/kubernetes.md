# Option 3 — Kubernetes with Helm

The chart installs the complete control plane and its persistent PostgreSQL,
Temporal, and artifact stores. It uses the same configuration generator as Compose.
It is a **single-node deployment candidate**, not a high-availability architecture.
Scanner execution remains on separately admitted runners.

## Prerequisites

- A Kubernetes cluster, Helm, and kubectl pointed at the intended cluster.
- A dedicated namespace and selected Linux node with sufficient resources.
- A StorageClass providing persistent ReadWriteOnce volumes on that node.
- An ingress controller in a dedicated namespace, HTTPS DNS, and a matching TLS Secret.
- A CNI that enforces NetworkPolicy. Merely accepting policy objects is not enforcement.
- Registry access for application and pinned dependency images.

All workloads are pinned by hostname label because mutable integration/configuration
files are shared through one node-local RWO volume. This prevents unsupported multi-node
mount behavior. The chart uses fixed service names: install only one release per namespace.
Do not present replicas=1 on one node as HA. Node loss requires a tested recovery procedure.

## Prepare configuration

Use a private local config.json with the same fields as the native method:

    {"domain":"security.your-company.tld","admin_username":"devard-admin","auth_mode":"local"}

Use your actual domain and chmod 600. The hostname must match values.domain and
the TLS certificate. Optional SSO fields follow the native deployment guide.
Create the namespace and bootstrap Secret (never commit config.json):

    kubectl create namespace devard
    kubectl -n devard create secret generic devard-bootstrap --from-file=config.json

Provision the ingress TLS Secret through your certificate controller, or:

    kubectl -n devard create secret tls devard-tls --cert=fullchain.pem --key=privkey.pem

List node labels and storage classes:

    kubectl get nodes -L kubernetes.io/hostname
    kubectl get storageclass

Copy deploy/helm/devard/values.yaml to a private deployment-values.yaml. Set:

- nodeName: the selected node's kubernetes.io/hostname label.
- domain: the same public domain as config.json.
- storage.className: your StorageClass; standard is only an example default.
- ingress.className, ingress.namespace, ingress.tlsSecret: your actual ingress configuration.
- images.control and images.web: published release tags or verified digest references.

For local image builds, use infra/production/Dockerfile and Dockerfile.web with the
base-image build arguments from infra/production/images.lock.json. Push to a registry
accessible to the cluster. Do not use developer credentials or copy a running database.

## Install

    helm lint deploy/helm/devard -f deployment-values.yaml
    helm upgrade --install devard deploy/helm/devard \
      --namespace devard -f deployment-values.yaml \
      --wait --wait-for-jobs --timeout 20m

The bootstrap Job creates persistent configuration and keys once. Subsequent revisions
reuse them. Interrupted bootstrap fails closed instead of silently generating new keys.
Separate Jobs prepare Temporal schemas, run Django migrations, and initialize the
bucket, namespace, and first administrator. Dependencies wait for readiness markers
and service connectivity. Job failure is an installation failure, not a successful scan.

Inspect:

    kubectl -n devard get pods,jobs,pvc,ingress
    kubectl -n devard logs job/bootstrap-1
    kubectl -n devard logs deployment/api

Initial credentials remain in the protected state PVC at /state/initial-access.txt.
Use this administrator-only temporary Pod, substituting your node and control image:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: initial-access
  namespace: devard
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  nodeSelector:
    kubernetes.io/hostname: YOUR_NODE
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: reader
      image: ghcr.io/devard-asoc/devard-control:0.2.0-rc.1
      command: ["sleep", "300"]
      securityContext:
        runAsUser: 0
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
      volumeMounts:
        - name: state
          mountPath: /state
          readOnly: true
  volumes:
    - name: state
      persistentVolumeClaim:
        claimName: devard-state
```

Save as initial-access.yaml, then:

    kubectl apply -f initial-access.yaml
    kubectl -n devard wait pod/initial-access --for=condition=Ready --timeout=90s
    kubectl -n devard exec initial-access -- cat /state/initial-access.txt
    kubectl -n devard delete pod initial-access

Read the password only in your private terminal and store it securely. Do not expose
credentials through a Service, ConfigMap, Helm values, or logs. The API does not mount
the state root and cannot read this bootstrap password file.

Open the HTTPS domain, change the password, configure projects and external runners,
and perform the shared acceptance checklist. Pod readiness is not functional acceptance.

## Security and storage

No workload mounts a host Docker socket or hostPath. Service-account tokens are disabled;
no workload receives a Kubernetes Role or cluster-admin permissions. Bootstrap alone runs
as root with limited filesystem ownership capabilities to initialize volume ownership.
Other services run with dedicated non-root IDs, dropped capabilities, no privilege
escalation, read-only root filesystems, and bounded temporary storage/resources.

NetworkPolicies restrict inbound service edges. Only the selected ingress-controller
namespace may reach the HTTP web listener; only web and required internal clients may
reach the API. Backend stores are not exposed outside the namespace.
This chart does not enforce outbound L7 DAST policy or install a scanner Job controller.
Configure egress/firewall controls for your infrastructure; DAST scope enforcement stays
with approved runner gateways. NetworkPolicy cannot enforce HTTP method/path semantics.

PVCs are retained on Helm uninstall. Preserve the state PVC, database, artifacts,
Temporal data, secrets, and CA together. A bootstrap Secret is input, not the authoritative
runtime once the state exists. Changing it does not rotate existing keys/passwords.

## Upgrade and rollback

Back up and quiesce jobs. Use the next verified images/chart and run the same Helm upgrade
command. Each Helm revision gets fresh migration/initialization Jobs; persistent state
is reused. Preserve the existing domain until an explicit configuration migration.
Old completed Jobs remain for audit; remove them intentionally after retaining logs.

Do not assume helm rollback reverses database migrations. Restore into an isolated
namespace with matching secrets and CA, validate, and only then switch traffic.
For removal, helm uninstall stops managed workloads but retained PVCs require separate
operator handling. Never delete them as a routine upgrade step.

## Verification limits and references

Rendering/linting validates chart syntax, not CNI enforcement, storage recovery, external
TLS, or every scanner. Consult the release verification record for actual runtime checks.
No claim of Kubernetes-native all-scanner execution is made.

- https://kubernetes.io/docs/concepts/workloads/controllers/job/
- https://kubernetes.io/docs/concepts/services-networking/network-policies/
- https://helm.sh/docs/topics/charts_hooks/
