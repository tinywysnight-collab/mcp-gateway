# Minikube 双入口与 Entra 登录

两个 Ingress 都转到 Gateway 的 HTTPS 服务。Gateway 内置 OAuth 代理，业务服务只接受 Gateway 签发的内部令牌。Minikube 默认启用本地账号，真实租户需显式切换。

| Ingress | 本机地址 | local 模式 | entra 模式 |
| --- | --- | --- | --- |
| `mcp-api` | `https://gateway.localhost:18443` | `/mcp/{group}`、`/orders`、`/tickets` | 相同业务入口，加上 `/.well-known/oauth-protected-resource` 和分组发现路径 |
| `mcp-auth` | `https://auth.localhost:18443` | 仅 `POST /auth/login` | `/.well-known/oauth-authorization-server` 和 `/oauth/authorize`、`/oauth/callback`、`/oauth/token` |

### 在已有 Minikube 上安装

先按 [Minikube 基础环境](../deploy/kubernetes/v1/minikube/README.md) 准备证书、监控、镜像、账号和业务服务。以下命令从仓库根目录运行，依赖 Bash、jq、Helm、kubectl 和 Podman。脚本会先检查各工作负载挂载的 Secret 是否存在。脚本固定使用 `minikube` 上下文。首次部署时为本地镜像使用未占用的标签。

```sh
export GATEWAY_TAG=split-local-1
work=$(mktemp -d)
podman build -f deploy/kubernetes/v1/Dockerfile --build-arg PROGRAM=gateway \
  -t "localhost/mcp-gateway/gateway:$GATEWAY_TAG" .
podman save "localhost/mcp-gateway/gateway:$GATEWAY_TAG" -o "$work/gateway.tar"
minikube -p minikube image load "$work/gateway.tar"
deploy/helm/check-ingress.sh
deploy/kubernetes/v1/minikube/apply-edge.sh
```

脚本只从 Helm 渲染配置、工作负载和入口，并通过 kubectl 更新已有的 Kustomize 环境。它不会把现有证书根、服务和监控资源转交 Helm 管理。不要在同一命名空间重复安装整套 Chart。之后修改模式或镜像时再次运行脚本，保持 `GATEWAY_TAG` 一致。

专用 Traefik 使用 `mcp-traefik` IngressClass。它只监听 `mcp-edge`，通过 ExternalName 访问 `gateway.business.svc.cluster.local:8443` 并校验证书。入口证书只有服务端用途。控制器读取入口命名空间的 Secret，业务密钥保留在 `business`。两个入口都不暴露 9090。替换根证书后需重启控制器以重载根信任。网络策略的实际执行依赖集群网络插件。

### 本机访问

导出根证书的公开部分给测试客户端。用当前用户可读的路径保存登录 JSON 和令牌，避免输出到终端。浏览器及客户端要信任本地测试根证书，两个域名应解析到 127.0.0.1。某些命令行客户端不会自动解析 `.localhost`，可检查系统 hosts 映射，或在 curl 中为两个主机分别使用 `--resolve gateway.localhost:18443:127.0.0.1` 和 `--resolve auth.localhost:18443:127.0.0.1`。端口转发进程停止后可分别运行以下命令。

```sh
kubectl --context minikube -n mcp-edge get secret mcp-api-tls \
  -o jsonpath='{.data.ca\.crt}' | base64 -d > "$work/ca.crt"
kubectl --context minikube -n mcp-edge port-forward --address 127.0.0.1 svc/mcp-traefik 18443:443
kubectl --context minikube -n observability port-forward --address 127.0.0.1 svc/kube-prometheus-stack-grafana 13000:80
kubectl --context minikube -n observability port-forward --address 127.0.0.1 svc/kube-prometheus-stack-prometheus 19090:9090
```

使用默认域名及端口时运行 `deploy/kubernetes/v1/minikube/check-edge.sh`，检查证书、跨域名路径隔离和 `all`、`orders`、`support` 三个分组的认证挑战。在 Entra 模式下还会核对每个分组的资源地址和认证域名。脚本不会发出真实登录请求。

本地账号模式使用 `demo-init` 生成的、与当前集群账号匹配的登录文件。把 `LOGIN_JSON` 指向文件，`CA_FILE` 指向上一步的根证书。不要把登录文件提交到仓库。

```sh
set -o pipefail
umask 077
work=$(mktemp -d)
curl --noproxy '*' --cacert "$CA_FILE" -fsS -H 'Content-Type: application/json' \
  --data-binary "@$LOGIN_JSON" https://auth.localhost:18443/auth/login |
  jq -er '.data.accessToken | select(length>0) | "Authorization: Bearer " + .' > "$work/header"
curl --noproxy '*' --cacert "$CA_FILE" -fsS -H "@$work/header" https://gateway.localhost:18443/orders
rm -f "$work/header"
```

访问 Grafana 的 [MCP Gateway Overview](http://127.0.0.1:13000/d/mcp-gateway-overview) 和 Prometheus 的 [抓取目标](http://127.0.0.1:19090/targets)。两个 Gateway 副本、Order 和 Support 共四个业务目标应为 UP。

### 切换到测试租户

1. 在 Entra 为 Web 应用配置回调 `https://auth.localhost:18443/oauth/callback`，按实际注册值填写租户和应用 ID。若组织限制本地域名，换用两个已获批、可解析的 HTTPS 域名，同时更新下面的两个 URL 及端口转发。代理使用同一个应用 ID 登录并核验访问令牌的受众。真实租户需核对委托权限、同意策略、版本 2 的访问令牌及组声明。多因素认证由租户策略决定。
2. 在 `business` 中准备 `gateway-entra-oauth-client-secret` 的 `client-secret` 文件键，内容为客户端密钥的值。另建 `gateway-entra-oauth-state-key` 的 `state-key` 文件键，使用 32 字节随机值。所有副本共享这两份只读 Secret。生产密钥不得复用于 Minikube。
3. 在 `gateway-permissions` 的 `permissions.yaml` 中配置该租户的 `entraGroupRoles`，键与令牌实际组值一致。可先增加新租户的映射，再切换模式。使用支持 `autoDemoRecords` 的 Order 和 Support 镜像。
4. 以受保护的本地文件保存如下 Helm 覆盖配置，并在仓库根目录运行 `deploy/kubernetes/v1/minikube/apply-edge.sh /安全路径/entra-values.yaml`。脚本默认用本地模式回滚，回滚时省略文件参数并确认原账号和密钥仍在。

```yaml
authMode: entra
entra:
  tenant: "<tenant-id>"
  application: "<application-id>"
  scope: gateway.access
  oauth:
    enabled: true
    publicURL: https://gateway.localhost:18443
    issuerURL: https://auth.localhost:18443
    preauthorizedClients:
      vscode-copilot:
        - "http://127.0.0.1/"
        - "https://vscode.dev/redirect"
      minikube-check:
        - "http://127.0.0.1/callback"
    allowedBrowserOrigins: ["https://vscode.dev"]
autoDemoRecords: true
```

Minikube 的 Entra 模式默认启用 `autoDemoRecords`。每次通过鉴权后，Order 和 Support 分别按服务名、已验证的租户 ID 和用户对象 ID 计算一条演示记录。新用户无需手动绑定。自动订单号为 18 位数字，工单号为 `T` 加 18 位数字。账号更名、跨副本请求或重启不会改变原始 ID。数据按需生成，无需数据库，也不会修改组权限。默认 Chart、EKS 示例和本地账号模式均不启用自动生成。

若需保留固定记录，可在私有配置的 `demoOwners` 下同时填写 `alex` 和 `sam` 两个不同用户的对象 ID，分别对应订单 42、77 和工单 T8、T9。服务级配置 `workloads.order.demoOwners` 和 `workloads.support.demoOwners` 优先。已有固定记录的用户不会额外生成第二条记录。关闭自动生成后，未绑定的用户查询列表会得到空数组。

[示例路由](../review/routes.yaml) 使用 `loginPrefixedID` 指定要加上登录名的字段。MCP 列表和详情都显示完整登录名、短横线和原始 ID。查详情时可以直接使用列表返回的号码，也可以传原始 ID。

| 列表和详情工具 | 字段 | MCP 显示示例 | 原始 ID |
| --- | --- | --- | --- |
| `list_orders`、`get_order` | `orderID` | `alice@example.test-42` | `42` |
| `list_tickets`、`get_ticket` | `ticketID` | `alice@example.test-T8` | `T8` |

Gateway 核对登录名前缀，再使用原始 ID 签发内部令牌和查询记录。工单号必须保留开头的 `T`。登录名缺失时只返回原始 ID。REST 接口仍使用原始 ID。Order 和 Support 分别检查归属。只有 Support 组权限的用户可通过 `/mcp/support` 或 `/mcp/all` 调用 `list_tickets`，再把结果中的 `ticketID` 传给 `get_ticket`。

`list_orders` 还开启了 `includeLogin: true`。若有已验证的登录名，第二个文本块会返回 `{"loggedInAs":"alice@example.test"}`，即使订单数组为空也能查看。登录名对调用工具的客户端可见。要关闭展示，移除相应列表和详情路由的 `loginPrefixedID` 以及列表上配置的 `includeLogin`。

示例用已存在的密钥文件和新生成的测试密钥创建 Secret。只在首次创建时运行，轮换前确认受影响的登录会话。

```sh
umask 077
work=$(mktemp -d)
openssl rand -hex 32 > "$work/state-key"
kubectl --context minikube -n business create secret generic gateway-entra-oauth-client-secret \
  --from-file=client-secret="$CLIENT_SECRET_FILE"
kubectl --context minikube -n business create secret generic gateway-entra-oauth-state-key \
  --from-file=state-key="$work/state-key"
rm -f "$work/state-key"
```

### 客户端验收范围

Minikube 和 EKS 示例通过 `entra.oauth.preauthorizedClients` 预先登记内部客户端。浏览器访问 `GET /oauth/authorize` 时，Gateway 核对客户端、回调地址、具体工具组、作用域、客户端状态和 PKCE S256（授权码交换证明），再以 HTTP 302 直接跳到微软。Gateway 不显示授权表单。微软按租户策略和现有会话决定是否要求选账号、登录或同意。发现文档不发布动态注册端点，`POST /oauth/register` 返回 404，`POST /oauth/authorize` 返回 405。

在 [VS Code Copilot 的工作区配置](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) `.mcp.json` 中使用以下格式。客户端 ID 是 Gateway 登记的公开标识。Entra 客户端密钥只挂载到 Gateway。

```json
{
  "mcpServers": {
    "minikube-all": {
      "type": "http",
      "url": "https://gateway.localhost:18443/mcp/all",
      "oauthClientId": "vscode-copilot",
      "tools": ["*"]
    }
  }
}
```

通用工作区只配置 `/mcp/all`，一次授权即可在同一连接中使用获准的订单和工单工具。该组的工具逐项列在 [review/routes.yaml](../review/routes.yaml) 的 `toolGroups.all` 中。新增工具需显式加入。Gateway 在列举和调用工具时都会检查用户权限。

专用工作区仍可选择 `/mcp/orders` 或 `/mcp/support`。同时配置多个地址会分别发起 OAuth 流程。每张代理令牌只适用于申请时的分组地址，`all` 的令牌也不能用在其他地址。换票时省略资源参数会沿用已批准的组。直接面向 Gateway 的 Entra 令牌仍须通过验签、组映射和逐操作鉴权。

预登记时 HTTPS 回调必须完整匹配。本机回调只允许 `127.0.0.1` 或 `[::1]`。配置写固定路径并省略端口，客户端发起登录时提供临时端口。公开 ID 无法证明某个可执行文件的身份，请只在受管理的设备上预先批准可信客户端和回调。新增客户端须单独登记。仅支持动态注册的客户端无法直接使用这一配置。

原有动态注册部署未设置 `preauthorizedClients` 时，继续使用 `/oauth/register`、`allowedRedirectURIs` 和逐客户端确认。显式空映射无效。浏览器跨站访问还需通过 `allowedBrowserOrigins`，不共享 Cookie。授权状态由浏览器专用 Cookie 绑定。

授权状态有效期 5 分钟。回调只封装未兑换的上游授权码，客户端须在 60 秒内凭正确的校验值换票。一次性兑换依赖 Entra。刷新凭证与客户端及资源绑定，单张票据最长 24 小时。客户端取消时带原始 state 和 access_denied 返回已验证的回调地址。服务端用 HTTP 502 和事件 `oauth_exchange_failed` 区分上游异常与无效凭证。

轮换 `state-key` 时可在同一文件里按行放两把密钥。双密钥均用十六进制或 base64 编码，首行用于签发，两行均可验证。先在旧密钥下追加新密钥。等所有副本热加载成功，再把新密钥移到首行，旧密钥放在第二行。确认全部切换后按组织的轮换策略移除旧密钥。移除后仍用旧密钥的客户端须重新注册、登录。若旧密钥已泄露，请直接替换并废止原票据。

独立验证可运行 `go test -count=1 ./internal/auth ./internal/gateway -run 'OAuth|PermissionMetadata'`。外部认证操作清单位于 [OAuth OpenAPI](../review/oauth.openapi.yaml)。测试签发方不能验证真实租户的授权策略和每种客户端的实现。验收时逐个确认浏览器跳转、真实登录、续期、撤权和工具调用，不记录令牌、回调参数或用户信息。

协议依据见 [MCP 授权](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)、[代理的同意与回调保护](https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices) 及 [Microsoft 授权码流程](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow)。
