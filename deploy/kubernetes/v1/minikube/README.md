# MCP Gateway Minikube Deployment (cert-manager + Prometheus Operator + Grafana)

For two HTTPS hosts, follow the [split ingress guide](../../../../docs/Minikube-OAuth.html) after step 4. The base overlay alone has no Ingress.

This overlay deploys `gateway`, `mcp-notes`, `mcp-projects`, `rest-profile`, and `rest-reports` (`--auth-mode=local`) to a local Minikube cluster without External Secrets Operator or AWS Secrets Manager:

- **cert-manager** issues and auto-renews mTLS certificates (`gateway-tls`, `mcp-notes-tls`, `mcp-projects-tls`, `rest-profile-tls`, `rest-reports-tls`, `prometheus-scrape-tls`) from a self-signed Root CA `ClusterIssuer` (`mcp-gateway-ca`).
- **Gateway settings** pin the four reviewed service digests and a shared internal audience. No route Secret is required. Use [the approval guide](../../../../docs/Routes-and-Permissions.html#approval) when changing the demo contracts.
- **Kubernetes Secrets** store `permissions.yaml`, `users.yaml`, and the JWT signing/verification keys directly in `business`.
- **kube-prometheus-stack** installs Prometheus Operator, Prometheus, and Grafana in `observability`. Prometheus discovers the Gateway `ServiceMonitor` (`team: gateway`) and scrapes the Gateway's mTLS `:9090/metrics` endpoint using `prometheus-scrape-tls`.
- **Grafana** automatically loads the `MCP Gateway Overview` dashboard from the `mcp-gateway-dashboard` ConfigMap.

## 1. Install cert-manager and issue certificates

```sh
helm repo add jetstack https://charts.jetstack.io
helm repo update
kubectl create namespace business --dry-run=client -o yaml | kubectl apply -f -
kubectl create namespace observability --dry-run=client -o yaml | kubectl apply -f -

helm upgrade --install cert-manager jetstack/cert-manager \
  --namespace cert-manager --create-namespace \
  --set crds.enabled=true --wait

kubectl apply -f deploy/kubernetes/v1/minikube/certificates.yaml
kubectl -n business wait --for=condition=Ready certificate/gateway-tls certificate/mcp-notes-tls certificate/mcp-projects-tls certificate/rest-profile-tls certificate/rest-reports-tls --timeout=2m
kubectl -n observability wait --for=condition=Ready certificate/prometheus-scrape-tls --timeout=2m
```

## 2. Install Prometheus Operator and Grafana

```sh
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo update

helm upgrade --install kube-prometheus-stack prometheus-community/kube-prometheus-stack \
  --namespace observability --create-namespace \
  -f deploy/kubernetes/v1/minikube/kube-prometheus-stack-values.yaml --wait
```

## 3. Build and load container images

```sh
for program in gateway mcp-notes mcp-projects rest-profile rest-reports; do
  podman build -f deploy/kubernetes/v1/Dockerfile --build-arg PROGRAM="$program" \
    -t "localhost/mcp-gateway/$program:v1" .
  podman save "localhost/mcp-gateway/$program:v1" -o "/tmp/$program.tar"
  minikube image load "/tmp/$program.tar"
  rm -f "/tmp/$program.tar"
done
```

## 4. Create Secrets directly and deploy

Generate local RSA signing keys and Argon2id demo accounts (`alex`, `sam`) into a temporary directory outside the repository, then create the Secrets in `business`:

```sh
TMP=$(mktemp -d)
go run ./cmd/demo-init -out "$TMP" -review review

kubectl -n business create secret generic gateway-permissions --from-file=permissions.yaml=deploy/kubernetes/v1/permissions.example.yaml --dry-run=client -o yaml | kubectl apply -f -
kubectl -n business create secret generic gateway-users --from-file=users.yaml="$TMP/gateway/users.yaml" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n business create secret generic gateway-internal-signing --from-file=internal.key="$TMP/gateway/internal.key" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n business create secret generic internal-jwt-public --from-file=internal.pem="$TMP/mcp-notes/internal.pem" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n business create secret generic gateway-local-signing --from-file=local.key="$TMP/gateway/local.key" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n business create secret generic gateway-local-public --from-file=local.pem="$TMP/gateway/local.pem" --dry-run=client -o yaml | kubectl apply -f -

kubectl apply -k deploy/kubernetes/v1/minikube
```

## 5. Access Grafana, Prometheus, and Gateway

```sh
# Grafana admin password
kubectl -n observability get secret kube-prometheus-stack-grafana -o jsonpath='{.data.admin-password}' | base64 -d; echo

# Port-forward Grafana (http://127.0.0.1:3000)
kubectl -n observability port-forward svc/kube-prometheus-stack-grafana 3000:80

# Port-forward Prometheus (http://127.0.0.1:9090)
kubectl -n observability port-forward svc/kube-prometheus-stack-prometheus 9090:9090

# Port-forward Gateway (https://127.0.0.1:8443)
kubectl -n business port-forward svc/gateway 8443:8443
```

## Requesting additional certificates

Any namespace can request certificates signed by the internal CA by referencing `ClusterIssuer/mcp-gateway-ca`:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: my-service-tls
  namespace: business
spec:
  secretName: my-service-tls
  dnsNames:
    - my-service.business.svc.cluster.local
    - my-service.internal.company.com
  usages:
    - server auth
    - client auth
  issuerRef:
    name: mcp-gateway-ca
    kind: ClusterIssuer
```
