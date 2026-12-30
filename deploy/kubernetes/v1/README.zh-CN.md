# MCP Gateway 部署手册

适用于团队自行维护的 Amazon EKS（托管 Kubernetes）集群。Gateway 与四个零 SDK 示例服务（`mcp-notes`、`mcp-projects`、`rest-profile`、`rest-reports`）将追踪发送到 OpenTelemetry Collector，再由 Tempo 写入 Amazon S3。Grafana 负责查询。

## 可选监控方案

无 Prometheus Operator 时用 `kubectl kustomize deploy/kubernetes/v1/entra-unmonitored`。若使用 External Secrets，另用 `kubectl kustomize deploy/kubernetes/v1/external-secrets` 只生成应用所需资源。Gateway 保留私有监听。省略未使用的监控授权。仅监控 Gateway 时使用原方案。接入全部四个示例服务时改用 `entra-monitored`（证书分开）或 `minikube-monitored`（组合证书），只选一套。按[发布与接入指南](../../../docs/Observability.html#reload-enrollment)验证。目标 ConfigMap 由发布端维护，不随应用清单更新。

## 01 选择部署模式

同一版本支持两种认证方式。每个实例必须显式选择一种，同一个入口后的所有副本使用相同模式。

| 部署目录 | 认证方式 | 使用场景 |
| --- | --- | --- |
| local | --auth-mode=local（需 `MCP_GATEWAY_LOCAL_AUTH=development`） | 仅限本地开发/试验，使用已有 Prometheus（Helm Chart 默认 `entra`，`eks` 平台拒绝 `local`） |
| entra | --auth-mode=entra | 生产默认：Microsoft Entra ID 登录（含断网公钥沿用与健康/摘流探针） |
| trial | 继承 local | 隔离试验，附带短期 Prometheus 和追踪配置 |

> 上线前必验 · OpenSpec 6.12
> 本轮已用受控签发方测试 Entra。真实测试租户登录留到上线前验收，记录要求见第 11 节。

### 网络与访问范围

应用和追踪服务都用 ClusterIP。只向客户端提供 Gateway 的 HTTPS 业务入口。内部业务调用和指标抓取使用双向传输层安全协议（mTLS）。追踪连接验证服务端证书。

| 来源 | 目标 | 端口与限制 |
| --- | --- | --- |
| business 内的授权客户端 | gateway | 8443，标签 mcp-gateway-client=true |
| Gateway | mcp-notes、mcp-projects、rest-profile、rest-reports | 8443，验证证书、调用方权限和内部 JWT `permissions`（各示例服务另在 Pod 内 `8081` 提供不暴露到 Service/NetworkPolicy 的纯 HTTP `/healthz`、`/readyz` 探针；对外 MCP 入口要求协议 `2025-06-18+` 并拒绝 JSON-RPC 批处理数组） |
| observability 内的 Prometheus | Gateway 就绪副本 | 9090，GET /metrics，要求 metrics.read |

### 检查目标集群

从仓库根目录打开 Bash，按顺序使用同一终端。准备 kubectl、Helm、AWS 命令行工具、支持 NetworkPolicy 的网络插件和 Prometheus Operator。先确认当前集群和 AWS 账号。

```bash
set -euo pipefail
CTX=$(kubectl config current-context)
printf 'Target cluster context: %s\n' "$CTX"
gateway_kubectl() { kubectl --context="$CTX" "$@"; }
gateway_kubectl get namespace business observability
gateway_kubectl get crd servicemonitors.monitoring.coreos.com
aws sts get-caller-identity --query Account --output text
```

目标不符时停止。先准备缺失的命名空间和控制器，限制准入标签的设置权限。trial 还需要 Prometheus 资源定义。若已有共享追踪平台，按第 5、6 节核对配置，避免覆盖其他团队的发布。

## 02 构建镜像与准备发布目录

每次发布应使用唯一版本。准备可写的私有镜像仓库和构建工具 Podman。命令中的 REGISTRY 和 TAG 由发布环境提供。构建平台须匹配集群节点架构。

### 构建五个程序

```bash
V1=deploy/kubernetes/v1
: "${REGISTRY:?Set the approved private registry path}"
: "${TAG:?Set a unique release tag}"
for program in gateway mcp-notes mcp-projects rest-profile rest-reports; do
  podman build -f "$V1/Dockerfile" --build-arg PROGRAM="$program" \
    -t "$REGISTRY/$program:$TAG" .
done
```

[Dockerfile](Dockerfile) 用 `golang:1.27.5-alpine` 编译，关闭 CGO。运行镜像基于 `scratch`，只含程序和根证书包，以 `65532:65532` 运行，根文件系统只读。镜像内没有 Shell、curl 或包管理器。

按团队流程推送并记录镜像摘要。五个程序的 Deployment、容器和 Service 名称分别与程序名一致。

### 建立独立的发布副本

```bash
MODE=local     # local, entra or trial
case "$MODE" in local|entra|trial) ;; *) exit 1 ;; esac
umask 077
REL=$(mktemp -d)
cp -R "$V1/." "$REL/"
printf 'Release directory: %s\n' "$REL"
```

以下文件路径均相对于 `$REL`。在这份副本中完成替换。通过审批的配置和镜像摘要应另存到团队的私有发布记录，供回滚使用。

| 文件 | 发布前修改 |
| --- | --- |
| base/gateway.yaml、base/demos.yaml | 将五处示例地址替换为私有仓库的镜像名和摘要 |
| local/ 或 entra/ 下的 gateway-settings.yaml | 证书名、签发者、目标受众和认证参数。trial 读 local |
| base/*-settings.yaml | 四个示例服务的证书名、内部签发者与各自的受众 |
| base/monitors.yaml、base/network.yaml | 核对监控命名空间、标签、端口与 TLS 服务名 |
| external-secrets/ 下的清单 | 核对密钥存储名称、来源路径和目标命名空间 |
| tracing/ 下的示例 | 核对追踪域名、证书、保留期、资源和 Grafana 标签 |

> 目录与地址
> Gateway settings 以 [四服务审批配置](../../../review/gateway-targets.yaml) 为模板。服务地址、证书和监控服务名要一致。替换团队约定的 com.example 元数据前缀时，Gateway 与服务要一起更新并重新构建。

在能访问服务并读取 Gateway 证书文件的环境中，从仓库根目录运行 `go run ./cmd/review-metadata --auth-mode=entra --config=FILE`。审查实际方法、工具组、权限、重试和身份模式后，逐个更新 `targets.<name>.approvedDigest`。禁止自动批准。缺失或不匹配会撤下对应服务。详见[发布与迁移](../../../docs/Routes-and-Permissions.html#approval)。

更新已挂载的 settings ConfigMap 可热加载审批。Kustomize 也可能生成新名称并滚动更新 Gateway。其他设置改动需要重启。默认清单无需路由 Secret。执行 `go run ./cmd/reload-intent --scope routes --file deploy/kubernetes/v1/entra/gateway-settings.yaml` 可生成路由审批的监控目标。请换成实际部署的配置文件。

四个服务显式共享 `business-internal-api`。需要隔离时，同时覆盖 Gateway 对应目标和接收端的受众。示例仅额外允许带 `app.kubernetes.io/name: report-job` 标签的 Pod 访问报表服务的 HTTPS 端口。该任务应单独持有 `report-job.business.svc.cluster.local` 客户端证书和私钥。清单不创建任务或签发任务密钥。未启用时可移除该授权和网络策略。

## 03 配置用户身份与权限

两种模式都使用 `permissions.yaml` 定义角色和服务间授权。以 `permissions.example.yaml` 为模板，保留各接收方的 `catalog.read`、业务权限和 Gateway 独立的 `metrics.read` 授权。按下列两条路径选择一条。

服务调用方、AD 组和直连应用都可写单个 `action`、引用 `roles: [NotesReader]`，也可同时填写，权限取并集。组和应用仍可简写为 `[NotesReader]`。角色只包含业务权限。请先升级所有读取器，再发布新写法。回滚程序前，先用新版本号恢复兼容策略。

### Local · 本地账号

以仓库中的 `review/users.example.yaml` 为模板，替换两个占位口令哈希。每个账号都要有唯一且稳定的 ID、启用状态和角色。账号文件只交给 Gateway。

当前实现固定使用 Argon2id。版本为 19，内存为 19,456 KiB，迭代 2 次，并行度为 1。使用独立的 16 字节随机盐和 32 字节结果，以无填充 Base64 编码。实现见 `internal/auth/accounts.go`。

登录入口为 `POST /auth/login`。本地访问令牌有效期为 15 分钟。每次请求都会重新读取当前账号状态与角色。禁用账号可以撤销已有会话的访问权限。

### Entra · 企业登录

在 `entra/gateway-settings.yaml` 填写租户 ID、Gateway 应用 ID 和委托作用域。允许 Gateway 通过 HTTPS 访问受信租户的 OpenID 配置和签名公钥。客户端向 Gateway 发送签发给该应用的 v2 用户访问令牌。

```yaml
entraGroupRoles:
  "11111111-1111-4111-8111-111111111111":
    'CORP\NotesReaders': {roles: [NotesReader]}
    'CORP\ProjectsReaders': [ProjectsReader]
    'CORP\ProfileReaders': {action: profile.read}
    'CORP\ReportsReaders': [ReportsReader]
entraClientRoles:
  "11111111-1111-4111-8111-111111111111":
    "33333333-3333-4333-8333-333333333333": {roles: [NotesReader, ProfileReader]}
    "44444444-4444-4444-8444-444444444444": {action: report.read, roles: [ProjectsReader]}
```

示例值必须替换。租户键与配置中的 `tenant` 一致。组键逐字匹配已验签令牌中的 `groups`。如果租户发出组对象 ID，就使用对应 ID。先合并员工各组直接授予的权限与角色权限。直连时再与应用的权限取交集。

企业 Agent 自行完成委托登录。将应用的客户端 ID（`azp`）配置在同一租户的 `entraClientRoles` 下。应用凭据由 Agent 保管。Gateway 接受签名令牌中字符串类型的 `azpacr` 值 `1`（密钥）或 `2`（证书）。先升级服务侧读取器，再暂停直连流量，更新 Gateway 和共享策略，逐副本核验版本和两种应用的实际权限。回滚到不限制应用的版本时，保持直连入口关闭。见[配置和迁移示例](../../../docs/Routes-and-Permissions.html)。

| 条件 | 预期行为 |
| --- | --- |
| 空组、缺组、组超限或没有匹配 | 不授予相应权限，首版不补查 Active Directory |
| `entraGroupRoles` 对应租户映射为 `{}` | 撤销这个租户的全部组映射 |
| `entraGroupRoles` 缺少配置租户的键 | 首次启动失败，热更新时保留上次有效版本 |
| `entraClientRoles` 缺失、没有此租户或未登记此应用 | 受保护的直连请求返回 403。有效 Broker 票据仍遵循原有组权限和资源绑定 |

> 认证隔离
> Entra 不挂载本地账号和本地签名密钥，登录路径返回 404。用真实测试用户验收时，使用已映射的 Entra 组并通过 `permissions` 声明验证访问范围与资源归属。

## 04 准备证书与 Secret

示例通过 External Secrets Operator 将 AWS Secrets Manager 中的文件同步到 Kubernetes Secret。默认使用 `aws-secrets-manager` 这个 ClusterSecretStore。每个源条目存一份完整文件，按最小权限授权读取。

### 对照挂载范围

除监控客户端外，表中对象都在 `business`。应用只读挂载完整目录，不使用 subPath。下表中的 NAME 分别为 gateway、mcp-notes、mcp-projects、rest-profile 和 rest-reports。

| Kubernetes Secret | 文件名 | 使用方 |
| --- | --- | --- |
| NAME-tls-cert、NAME-tls-key | tls.crt、tls.key | 各自的工作负载 |
| enterprise-ca | ca.crt | 五个工作负载 |
| gateway-permissions | permissions.yaml | 五个工作负载 |
| gateway-settings（ConfigMap） | settings.yaml | 仅 Gateway |
| gateway-internal-signing | internal.key | 仅 Gateway |
| internal-jwt-public | internal.pem | 四个示例服务 |
| gateway-users | users.yaml | 本地模式和 trial 的 Gateway |
| gateway-local-signing、gateway-local-public | local.key、local.pem | 本地模式和 trial 的 Gateway |
| collector-ca | ca.crt | 五个应用验证 Collector |

另在 `observability` 准备 `enterprise-ca`、`prometheus-scrape-cert` 和 `prometheus-scrape-key`，键名分别为 ca.crt、tls.crt 和 tls.key。ServiceMonitor 在自己的命名空间读取这些引用。追踪服务端证书见第 6 节。

### 证书和签名密钥

每个工作负载使用独立的证书与私钥。证书的使用者备用名称（SAN）同时包含公司域名和 Kubernetes 服务域名，并支持客户端与服务端认证。监控客户端证书要匹配授权中的调用方域名。

本地令牌和内部令牌分别使用独立的非对称签名密钥（支持 `ES256` 默认推荐、`EdDSA` 或至少 2048 位 `RS256`）。签名私钥使用未加密的 PKCS #8 PEM 文件，存入受保护的 Secret。Gateway 本地令牌重叠轮换使用 JWKS JSON（单密钥 PEM 仅放单把公钥）；`pkg/gwauth` 接收方同时支持 JWKS JSON 与多块 `PUBLIC KEY` PEM 热轮换（将多块 PEM 缩回单把公钥前，确保 `verify.kid` 为空或已更新为保留公钥的 `kid`），禁止复用 TLS 私钥。

> 确认数据来源
> 以第 2 节的目标设置及审批摘要 和第 3 节的 permissions.yaml 为准。发布前核对 external-secrets/ 中每个 remoteRef.key。不要将真实口令、令牌或私钥写入发布目录。

## 05 为 Tempo 准备 S3 和身份

在目标区域准备专用私有桶，启用阻止公开访问和静态加密。每个环境使用独立的桶。Tempo 直接使用 S3 接口，不需要把桶挂成卷。应用、Collector 和 Grafana 都不需要桶权限。

### 只给 Tempo 授权

在 AWS 身份与访问管理（IAM）中为 Tempo 准备一个角色。按[官方 S3 权限](https://grafana.com/docs/tempo/latest/configuration/hosted-storage/s3/)配置下列规则。将 BUCKET 换成实际桶名。使用自管密钥时，按[密钥策略](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)为该密钥授权 kms:GenerateDataKey 和 kms:Decrypt。

| 资源 | 允许的动作 |
| --- | --- |
| arn:aws:s3:::BUCKET | s3:ListBucket |
| arn:aws:s3:::BUCKET/* | s3:GetObject、s3:PutObject、s3:DeleteObject |
| arn:aws:s3:::BUCKET/* | s3:GetObjectTagging、s3:PutObjectTagging |

以下示例使用 [EKS Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-association.html)。确认目标节点已有可用的 Agent。角色信任 `pods.eks.amazonaws.com`，允许 `sts:AssumeRole` 和 `sts:TagSession`。用会话标签将信任限制到目标集群、命名空间和服务账号。不要把长期访问密钥写入 Helm 配置。

### 核对并关联工作负载

设置集群名、区域、桶名和角色标识。示例假设集群与桶在同一区域。确认集群地址与 kubectl 当前目标一致。已有正确关联时跳过创建，存在冲突时先核实归属。

```bash
: "${EKS_CLUSTER:?}" "${AWS_REGION:?}" "${TEMPO_BUCKET:?}" "${TEMPO_ROLE_ARN:?}"
export AWS_REGION
EKS_URL=$(aws eks describe-cluster --name "$EKS_CLUSTER" \
  --query cluster.endpoint --output text)
CTX_URL=$(gateway_kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
[[ "$EKS_URL" == "$CTX_URL" ]] || exit 1
aws eks list-pod-identity-associations --cluster-name "$EKS_CLUSTER" \
  --namespace observability --service-account tempo
```

```bash
# First installation only. Wait for the association before starting Tempo.
aws eks create-pod-identity-association --cluster-name "$EKS_CLUSTER" \
  --namespace observability --service-account tempo --role-arn "$TEMPO_ROLE_ARN"
```

> 存储边界
> 单体 Tempo 用一个 Pod。已上传的块可跨可用区读取。示例将预写日志（WAL）放在 emptyDir，Pod 被替换会丢失未上传的数据。若不能接受，先为 WAL 配置独立持久卷并移除同路径的临时挂载。不要让两个单体副本共写一个 WAL。

## 06 部署 Tempo 和 Collector

在 `observability` 先用受控的证书流程准备下表的 Secret。两个服务端证书的 SAN 分别匹配对应域名。使用完整证书链。`business/collector-ca` 要信任 Collector 的签发机构。Grafana 和 Collector 都要信任 Tempo 的签发机构。

| Secret | 键名 | 对应用途或证书域名 |
| --- | --- | --- |
| tempo-tls | tls.crt、tls.key | tempo.observability.svc.cluster.local |
| otel-collector-tls | tls.crt、tls.key | otel-collector.observability.svc.cluster.local |
| tempo-ca | ca.crt | Collector 验证 Tempo |

### 先限制访问，再安装

核对[入口策略](tracing/network.yaml)与实际标签。只允许 business 的五个应用访问 Collector 4318，Collector 访问 Tempo 4318，同命名空间的 Grafana 访问 Tempo 3200。检查其他策略是否额外放行。若限制出站，还要放行域名解析、上述连接、Tempo 到 S3 的 HTTPS 和 Pod Identity 的凭证请求。

```bash
T="$REL/tracing"
gateway_kubectl -n observability get secret tempo-tls otel-collector-tls tempo-ca
gateway_kubectl apply --server-side --dry-run=server -f "$T/network.yaml"
gateway_kubectl apply --server-side -f "$T/network.yaml"
trace_helm() { helm --kube-context "$CTX" -n observability "$@"; }
```

检查 [Tempo 配置](tracing/tempo-values.yaml)。示例保留 24 小时，发布前按团队要求调整。桶生命周期不得提前清除有效块。以下地址适用于 AWS 标准区域，其他区域按实际端点调整。

```bash
p=tempo.storage.trace.s3
trace_helm upgrade --install tempo tempo --version 3.2.2 \
  --repo https://grafana-community.github.io/helm-charts \
  -f "$T/tempo-values.yaml" --set-string "$p.bucket=$TEMPO_BUCKET" \
  --set-string "$p.region=$AWS_REGION" \
  --set-string "$p.endpoint=s3.$AWS_REGION.amazonaws.com" --wait --timeout 10m
```

[Collector 配置](tracing/collector-values.yaml)使用普通 Deployment。它只转发追踪，无需 OpenTelemetry Operator。两组件都不读取 Kubernetes API，无需额外的 Role 或 RoleBinding。试验用 Prometheus 的发现权限单独管理。

```bash
trace_helm upgrade --install otel-collector opentelemetry-collector \
  --version 0.185.0 --repo https://open-telemetry.github.io/opentelemetry-helm-charts \
  -f "$T/collector-values.yaml" --wait --timeout 5m
gateway_kubectl -n observability get statefulset/tempo deployment/otel-collector
```

预期各有一个就绪副本。示例 Chart 对应 Tempo 3.1.2 和 Collector 0.167.0。上线前按实际写入量核定内存和临时磁盘容量，确认节点能访问镜像仓库。

## 07 启用追踪并发布应用

local 和 entra 默认不导出追踪。发布副本复用 [trial 的战略合并追踪补丁](trial/tracing.yaml)，按各 Deployment 与真实容器名追加 OTLP 环境变量和 CA 挂载，不会覆盖已有的 `env` 项（例如 `local` 模式必需的 `MCP_GATEWAY_LOCAL_AUTH=development`）。若集群未部署 Prometheus Operator，可在发布副本中去掉 `monitors.yaml`（Gateway 指标为被动拉取，无抓取端不会报错）。trial 已带追踪补丁。

### 渲染与服务端预检

```bash
APP_DIR="$REL/$MODE"
if [[ "$MODE" != trial ]]; then
  APP_DIR="$REL/with-traces"
  mkdir -p "$APP_DIR"
  cp "$REL/trial/tracing.yaml" "$APP_DIR/"
  cat > "$APP_DIR/kustomization.yaml" <<YAML
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [../$MODE]
patches:
  - path: tracing.yaml
YAML
fi
kubectl kustomize "$APP_DIR" > "$REL/rendered.yaml"
if grep -q 'example.invalid/mcp/' "$REL/rendered.yaml"; then
  echo "Replace all example image references first" >&2
  exit 1
fi
gateway_kubectl apply --server-side --dry-run=server \
  --validate=strict -f "$REL/rendered.yaml"
```

### 同步所选模式的 Secret

[trial.yaml](external-secrets/trial.yaml) 只同步 `business/collector-ca`，三种模式都要使用。若已通过其他方式准备 Secret，按第 4 节核对后跳过同步。

```bash
sources=(common)
if [[ "$MODE" != entra ]]; then sources+=(local); fi
sources+=(trial)
for name in "${sources[@]}"; do
  file="$REL/external-secrets/$name.yaml"
  gateway_kubectl apply --server-side --dry-run=server -f "$file"
  gateway_kubectl apply --server-side -f "$file"
  gateway_kubectl wait --for=condition=Ready --timeout=6m -f "$file"
done
```

### 发布应用并检查副本

```bash
gateway_kubectl apply --server-side -f "$REL/rendered.yaml"
for app in mcp-notes mcp-projects rest-profile rest-reports gateway; do
  gateway_kubectl -n business rollout status "deployment/$app" --timeout=5m
done
gateway_kubectl -n business get pods -l app.kubernetes.io/part-of=mcp-gateway
gateway_kubectl -n observability get servicemonitors -l team=gateway
```

预期五个工作负载均就绪，监控侧有 Gateway 的 ServiceMonitor。还要看到四个目标的 `catalog_loaded` 事件并通过业务验收。仅凭端口就绪或监控正常无法确认工具列表完整。

## 08 验证业务入口

从 `business` 内带 `mcp-gateway-client=true` 标签的获准客户端运行本页命令。准备 Bash、curl、jq 和信任的根证书文件。示例对应仓库的演示数据。真实环境使用获准的测试记录。

### 取得当前模式的访问令牌

关闭命令回显。在客户端设置模式变量 MODE 和证书路径 CA_FILE。本地模式用 LOGIN_JSON 指向只含 username、password 的受保护文件。Entra 先用批准的客户端登录，再用 TOKEN_FILE 指向只含访问令牌的受保护文件。

```bash
set +x
set -euo pipefail
ROOT=https://gateway.business.svc.cluster.local:8443
if [[ "$MODE" == entra ]]; then
  TOKEN=$(<"$TOKEN_FILE")
else
  TOKEN=$(curl --noproxy '*' --cacert "$CA_FILE" -fsS \
    -H 'Content-Type: application/json' --data-binary "@$LOGIN_JSON" \
    "$ROOT/auth/login" | jq -er '.data.accessToken')
fi
test -n "$TOKEN"
gateway_request() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" |
    curl --noproxy '*' --cacert "$CA_FILE" -sS --header @- "$@"
}
```

### 检查一次成功、一次拒绝和工具列表

```bash
for path in ws-eng/reports/RPT-101 ws-ops/reports/RPT-202; do
  gateway_request -o /dev/null -D - "$ROOT/workspaces/$path" |
    awk 'tolower($1)=="x-trace-id:" || $1 ~ /^HTTP\//'
done
gateway_request -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  --data-binary '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  "$ROOT/mcp/workspace" | jq '.result | {names:[.tools[].name],nextCursor}'
unset TOKEN
```

示例用户 Alex 读取 `ws-eng/reports/RPT-101` 和 `ws-ops/reports/RPT-202` 分别得到 200 和 403。以上命令只读工具列表第一页。用模型上下文协议（MCP）客户端沿 nextCursor 读完所有页，分别核对 `/mcp/notes`、`/mcp/projects` 和 `/mcp/workspace`。

本地模式下 Alex 在 workspace 看到 `get_note`、`list_notes`、`get_project`、`get_project_metrics`、`list_projects`。Sam 只看到项目相关工具，直接调用 `get_note` 应收到未知工具错误，且 `mcp-notes` 没有新增业务请求。直连 Entra 时，使用上面第一个应用验证笔记和个人资料，用第二个应用验证项目和报表。即使员工拥有全部四个角色，应用也只能访问各自获准的部分。

## 09 确认指标和日志

Gateway 内嵌 Prometheus Exporter。Prometheus 主动抓取就绪副本。应用不需要配置 Prometheus 地址，也无需额外的 Exporter 容器。

### 发现与隔离

| 检查位置 | 正确配置或预期结果 |
| --- | --- |
| Prometheus 选择器 | 选择 observability 中带 team=gateway 的 ServiceMonitor |
| ServiceMonitor | 选择 business 的对应 Service，使用名为 metrics 的端口 |
| HTTPS 抓取 | 9090/metrics，serverName 与该服务完整域名一致 |
| 客户端身份 | 监控证书的域名匹配 Gateway 的 metrics.read 规则 |
| 网络策略 | 仅 observability 中带 app.kubernetes.io/name=prometheus 的 Pod 可访问 |
| 抓取周期 | local、entra 为 30 秒，trial 为 5 秒 |

### 在 Prometheus 中逐条执行

```promql
up{namespace="business",service="gateway"}

sum by (service,decision,outcome) (
  rate(gateway_requests_total{namespace="business"}[5m])
)

sum by (operation) (
  increase(gateway_retries_total{namespace="business",service="gateway"}[5m])
)
```

正常时每个就绪的 Gateway 副本恰好有一个 `up=1`。隔离环境中将 Gateway 扩到两个副本后应看到 2 个目标。时延使用 `gateway_request_duration_seconds` 直方图，重试只统计首次调用之后的额外发送。

### 日志与追踪

每行日志是一个 JSON 对象。用 `log_type=access` 查看请求，用 `log_type=event` 查看启动、目录和热更新。以响应头 `X-Trace-Id` 对应的 `trace_id` 串联 Gateway 与业务服务，区分授权决定 decision 和执行结果 outcome。

应用保留全部访问日志。日志由集群日志代理从标准输出采集，指标由 Prometheus 抓取。只有追踪使用 OpenTelemetry 协议（OTLP）经 HTTPS 发送给 Collector。三条路径分别验收。

## 10 验证追踪写入和历史查询

### 确认五个应用都已接入

返回发布终端。核对每个 Deployment 的追踪变量。五者都应指向 `https://otel-collector.observability.svc.cluster.local:4318`，信任文件为 `/etc/collector/ca.crt`。应用地址不追加 `/v1/traces`，由 Go 导出器自动补齐。

```bash
gateway_kubectl -n business get deployment gateway mcp-notes mcp-projects rest-profile rest-reports -o json |
  jq -r '.items[] | .metadata.name as $n |
    .spec.template.spec.containers[0].env[]? |
    select(.name=="OTEL_EXPORTER_OTLP_ENDPOINT" or
           .name=="OTEL_EXPORTER_OTLP_CERTIFICATE") | [$n,.name,.value] | @tsv'
```

### 在 Grafana 中查一笔请求

添加 Tempo 数据源，地址为 `https://tempo.observability.svc.cluster.local:3200`。配置 Tempo 的受信 CA，保持证书校验开启。保存并测试。仅授权需要查询追踪的人员访问。

| 检查项 | 验收依据 |
| --- | --- |
| 近期请求 | 在 Explore 选择 Tempo，按第 8 节成功请求的 X-Trace-Id 查询 |
| 跨服务关系 | 同一条 Trace 包含 Gateway 和下游服务的父子 Span，与两侧日志一致 |
| 数据写入 | 等待 Tempo 完成数据块并上传，用获准的只读身份核对桶中新块的时间与大小 |
| 历史读回 | 在隔离环境等目标块上传后，使用空 WAL 重建测试实例，再按原 ID 查到同一条 Trace |

刚写入的请求可能仍在内存中。只看近期查询或桶内已有对象都无法确认这笔请求已落盘。生产环境不要为验收删除 Pod 或清空 WAL。可查询超过近期缓存窗口的已知历史链路。

### 按故障位置排查

| 现象 | 先查什么 |
| --- | --- |
| 有访问日志，查不到 Trace | 应用环境变量、collector-ca、4318 入口策略和 Collector 就绪状态 |
| Collector 导出失败 | tempo-ca、Tempo 证书域名、4318 和发送队列，核对是否已丢弃数据 |
| Tempo 写桶失败 | Pod 身份关联、区域、端点、桶策略、加密密钥权限和出站网络 |
| 有数据块，Grafana 无结果 | 3200、数据源 CA、访问策略、时间范围和保留期 |

> 故障与恢复
> Collector 使用有界内存队列，重试超时、队列溢出或 Pod 重建都可能丢失待发追踪。单体 Tempo 重启期间读写会中断。回滚先恢复上一个兼容的 Helm 配置和应用补丁，保留桶与身份关联，复验新旧两条链路。

## 11 排障、回滚与上线验收

### 先看每个副本的事件

```bash
for p in $(gateway_kubectl -n business get pods -o name \
  -l app.kubernetes.io/name=gateway); do
  gateway_kubectl -n business logs "$p" --since=15m --tail=-1 |
    jq -c --arg pod "$p" 'select(.log_type=="event") |
    {pod:$pod,time,event,component,target,reason,policy_version,routes_version}'
done
```

| 现象 | 排查顺序 |
| --- | --- |
| 启动失败 | 查看 startup_failed 的 component，核对模式、挂载、签名密钥和证书 |
| 工具缺失 | 查看 catalog_unavailable，核对服务地址、证书、catalog.read 和元数据 |
| 工具可见但请求被拒 | 核对用户角色、分组、调用方授权和记录归属，按 trace_id 追踪 |
| 无监控目标 | 检查命名空间、选择器、Service 端口名和就绪端点 |
| 目标存在但 up=0 | 核对网络、服务证书名、监控证书及 Gateway 的 metrics.read |
| 更新未生效 | 比较各 Pod 的版本事件，检查 reload_rejected 与 Secret 同步状态 |

首次目录读取遇到网络错误、超时或 OpenAPI 的 502、503、504 时，Gateway 等待 1 秒再读一次。额外检查共用 3 秒时限。正常目录刷新周期为 1 分钟，恢复后记录 `catalog_loaded`。

### 轮换与回滚

证书轮换先分发同时信任新旧签发机构的 CA 包，再替换证书和私钥。应用的业务证书与私钥不匹配时沿用旧组合。用新连接确认切换成功后，再移除旧 CA。轮换令牌签名密钥时，先发布新旧验签公钥，再滚动更新 Gateway 的签名密钥与 kid。

追踪证书和 CA 变更后，按先信任、后换证的顺序滚动重启相关工作负载。重启前检查 Collector 队列和 Tempo 上传状态，完成后按第 10 节复验。

发布失败时，先将异常副本移出流量。恢复上一个兼容镜像和配置，用新版本号重新发布权限，保留已撤销的用户、组映射、调用方权限和密钥。逐副本核对版本，验证一次允许和一次拒绝后再恢复流量。首次部署失败时保持离线。

> 生产上线前验收
> 使用获准的真实 Entra 测试租户复测 E12 至 E16 的适用场景。核实真实登录、v2 访问令牌、委托作用域、密钥发现、组映射与撤权。只记录日期、版本和脱敏结果，不得将密码、签名密钥或令牌写入仓库。

验收依据见 [首版规格](../../../SPEC.md)、[验收记录](../../../docs/Verification.html)、[监控指南](../../../docs/Observability.html)、[OpenSpec 主规格](../../../openspec/specs/) 和 [已归档任务清单](../../../openspec/changes/archive/2026-12-29-mcp-gateway-v1/tasks.md)。
