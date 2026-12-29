# MCP Gateway 内部参考实现

仓库提供三个可独立运行的 Go 程序。Gateway 负责登录、鉴权、目录发现和转发，Orders 与 Support 分别提供订单和工单的 REST、MCP 接口。模块名、域名、命名空间、角色和 Secret 路径均为示例。

先看 [首版规格](SPEC.md) 和 [Roadmap](ROADMAP.md)。Phase 1 包含重试和单行 JSON 结构化日志。限流在 Phase 2。

## 快速验证

在仓库根目录使用 Go 1.25 或更高版本。以下测试会生成临时证书和两份随机口令，在本地启动三个进程，分别验证本地登录和使用测试签发方的 Entra 模式。测试无需访问真实租户、Prometheus 或 Kubernetes。

```sh
go test -count=1 -v ./demos/integration
go test -race -count=1 ./...
```

- [文档总索引（中英双语 HTML）](docs/index.html)
- [手动启动与登录](docs/Local-Demo.html)包含两个 MCP 地址、分页调用、订单归属验证和三个独立的指标抓取示例。
- [Minikube 双入口与 Entra 登录](docs/Minikube-OAuth.html)包含两张入口证书、独立控制器、真实租户配置、A2UI 接入和本地回滚。
- [Kubernetes 中文部署手册](deploy/kubernetes/v1/README.zh-CN.md)包含两种认证模式、ServiceMonitor、Collector、Tempo 写入 S3 和恢复验证。另有[中文版 PDF](output/pdf/mcp-gateway-v1-deployment-zh-CN.pdf) 和[英文版](deploy/kubernetes/v1/README.md)。
- [验收记录](docs/Verification.html)区分本地测试、隔离集群测试和真实 Entra 租户验收。
- [后端服务接入规范](docs/Service-Onboarding.html)提供语言无关的 mTLS、元数据与 Kubernetes 接入需求。

## 首版认证方式

同一个 Gateway 版本支持两种启动方式，每个实例只选一种。必须显式传入模式，重复、缺失或未知参数都会阻止启动。配置默认读取当前目录的 `gateway.yaml`，可用 `--config=路径` 指定。

| 启动参数 | 用户如何登录 | Gateway 如何确定角色 |
| --- | --- | --- |
| `--auth-mode=local` | 通过 HTTPS 调用 `POST /auth/login`，获取本地令牌。无需 Entra。 | 每次请求按稳定账号 ID 查询 `users.yaml` 中的当前状态与角色。 |
| `--auth-mode=entra` | 通过 Microsoft Entra ID 登录，向 Gateway 提交签发给本 API 的用户访问令牌。 | 验签后，用租户和令牌中的 Active Directory（AD）组值匹配 `permissions.yaml` 的 `entraGroupRoles`。不读取本地账号。 |

两种模式都按本地角色检查权限，再校验路由和工具分组。认证失败不会切换方式。业务服务只接收 Gateway 单独签发、限定操作和资源的内部令牌。

例如，已验证的 `CORP\OrderReaders` 组可映射到 `OrderReader` 角色，再取得 `order.read` 权限。组值必须与令牌一致。首版假设令牌包含组信息。缺失或超限时先拒绝依赖这些组的访问，后续再接 AD 补查。明确的空列表不触发查询。详见 [认证与映射示例](SPEC.md#1-select-one-authentication-mode)。

## 配置和开发规则

- `AGENTS.md` 规定每个业务方法如何声明权限、怎样单独验证。
- `review/` 提供首版本地演示配置，Entra 映射扩展示例见 `SPEC.md`。`deploy/gateway/routes.yaml` 是已有模块的订单流程示例，指定可发现的服务地址和允许公开的路由。Order 同时提供 REST 和 MCP。Inventory 和 Logistics 只提供给内部调用。
- `deploy/gateway/permissions.yaml` 定义角色权限和服务间授权。Gateway 根据所选模式解析本地角色。接收服务按直连客户端证书上的 DNS SAN 和当前操作检查规则。

`docs/Architecture.html` 包含中英文架构说明与 Mermaid 图。追踪、指标、事件日志和访问审计配置见 `docs/Observability.html`。公共 SDK 计划见 `ROADMAP.md`。

REST 业务响应见 `docs/API-Responses.html`。MCP 保持官方响应格式。日志以单行 JSON 输出到 stdout。集群部署通过 OpenTelemetry Collector 将追踪发送到 Tempo，Tempo 把数据块写入 Amazon S3。Grafana 通过 Tempo 查询，见[追踪部署示例](deploy/kubernetes/v1/README.md#trace-storage-and-collection)。

## Prometheus 监控

Gateway 和各业务服务在进程内使用 `prometheus/client_golang` 和 `promhttp`，通过独立内网端口提供 `GET /metrics`。Prometheus 主动拉取各副本的请求量、耗时、拒绝、错误和 Gateway 重试次数。应用无需配置 Prometheus 地址，也无需部署独立 Exporter。

- 集群使用 Prometheus Operator。每个工作负载使用一个 ServiceMonitor，按 Service 标签和名为 `metrics` 的端口发现各副本。示例使用 9090 端口。
- 监控端口仅允许 Prometheus 访问。使用双向 TLS（mTLS）认证，逐次检查 `metrics.read`。业务入口不暴露指标。示例配置与验收见[监控指南](docs/Observability.html#kubernetes-discovery)。
- 只有追踪数据经 OTLP 发送到 OpenTelemetry Collector。未设置追踪端点时仍生成 trace ID、访问日志和本地指标。首版三个 ServiceMonitor 见 [monitors.yaml](deploy/kubernetes/v1/base/monitors.yaml)。

## 自动发现

Gateway 启动时及默认每分钟，使用自己的客户端证书读取已配置的 OpenAPI 3 文档和 MCP 工具清单。示例支持已展开的 JSON 或 YAML 文档及 Streamable HTTP MCP。只看由 routes.yaml 指定的服务和地址。每个 Gateway 副本维护一份内存目录。元数据缺失或拉取失败时，该服务本轮不进入目录，记录告警。请求按独立的路由、授权和资源校验逻辑执行。

以下是两个接口的元数据片段，字段名是团队约定。REST 在每个方法下写 `x-permission`，MCP 在工具对象里写 `_meta`。

```yaml
paths:
  /orders/{orderID}:
    get:
      operationId: get_order
      x-permission: order.read
      x-retry: {allowed: true, maxRetries: 3}
```

```json
{
  "name": "get_order",
  "inputSchema": {"type": "object"},
  "_meta": {
    "com.example/permission": "order.read",
    "com.example/retry": {"allowed": false, "maxRetries": 0}
  }
}
```

两个入口都要求 `order.read`。角色 `OrderReader` 只能使用 Gateway 已发布且允许该角色访问的路由。给新工具声明同一个权限，也不会自动增加入口。授予 Gateway 的 `catalog.read` 仅允许读取 API 文档和工具列表。服务在 MCP 层区分列举工具与执行工具，不能按整个 `/mcp` 路径一次放行。

## MCP 工具分组

在 `routes.yaml` 的 `toolGroups` 中配置组和工具名。示例把 `get_order` 放进 orders 和 support 两组，`list_orders` 只放进 orders。客户端分别连接 `/mcp/orders` 或 `/mcp/support`。适配器根据请求路径取组名，通过 `g.ListTools(group, roles)` 筛选工具定义，再按 MCP 格式返回。每次 `tools/call` 都要用 `g.Tool` 再查分组和角色，分组本身不授予权限。示例提供筛选与授权逻辑，实际对外 MCP 端点由宿主应用接入。

## 重试

REST GET 默认最多重试 3 次，首次调用不计入。注册时可用 `RESTWithRetry` 减少次数或关闭重试。其他 HTTP 方法与 MCP 工具不重试。OpenAPI 和工具列表要公开完整策略。API 接收方本地测试会对比文档和真实注册值。调用示例见 `docs/Observability.html`。

## 模块接入

需要 Go 1.25 或更新版本。运行 `go test -race ./...`。接入现有项目时替换 go.mod 和内部导入路径中的 `example.com/mcp-gateway`。下面是宿主进程的初始化片段，各 New 调用失败时应停止启动。

```go
// Gateway
monitor, err := telemetry.New(ctx, "gateway", nil)
if err != nil { return err }
slog.SetDefault(monitor.Events())
p, err := policy.New("/etc/permissions/permissions.yaml", "gateway")
if err != nil { return err }
g, err := routes.New("/etc/routes/routes.yaml", p)
if err != nil { return err }
go p.Watch(ctx, nil)
go g.Watch(ctx, nil)
var directory catalog.Catalog
go directory.Run(ctx, g, gatewayTLS, time.Minute)
```

使用 `directory.ForService("order")` 查看目录。传给 `g.HTTP(request, roles, &access)` 或 `g.Tool(group, name, roles, &access)` 的角色来自当前本地账号或已验证的 Entra 组映射。不得直接信任客户端提供的角色或将令牌的 `roles` 当成本地角色。匹配失败即拒绝。转发时使用返回的目标地址和 `gatewayTLS.Transport(route.Target)`。Gateway 向业务服务发送受当前用户权限和订单范围限制的短期内部令牌。

```go
// Order
monitor, err := telemetry.New(ctx, "order", nil)
if err != nil { return err }
slog.SetDefault(monitor.Events())
id, err := mtls.New(mtls.Files{
    Certificate: "/etc/mtls/tls.crt", PrivateKey: "/etc/mtls/tls.key",
    TrustBundle: "/etc/mtls/ca.crt",
}, "order.internal.company.com", "order.business.svc.cluster.local")
if err != nil { return err }
rules, err := policy.New("/etc/permissions/permissions.yaml", "order")
if err != nil { return err }
keys, err := jwtkeys.New(ctx, jwtkeys.Config{
    File: "/etc/jwt/public.pem", PEMKeyID: "gateway-v1",
    Issuer: "https://gateway.internal.company.com",
    Audience: "order-fulfillment-api", Algorithm: "RS256",
})
if err != nil { return err }
go id.Watch(ctx, 30*time.Second, nil)
go rules.Watch(ctx, nil)
go keys.Watch(ctx, nil)
server.TLSConfig = id.ServerTLS(rules.Admit)
```

- 使用 `rules.Check(r.TLS, action)` 检查每次请求，包括复用连接的请求。返回规则版本和是否放行。动作名由服务端注册。将请求的已验证身份传给 `catalog.NewBindings` 的鉴权函数。元数据测试须用生产注册入口。
- 使用 `keys.Verify(rawJWT)` 校验签名、签发者、受众和过期时间。验签后检查用户、授权动作和资源范围。示例中 Order、Inventory、Logistics 属于同一受众，传递同一枚令牌。本地用户用 `local` 和账号 ID，Entra 用户用租户 ID 和用户对象 ID。用户名仅作展示。库存快照有专用任务证书和独立接口。
- JWT 公钥首发从文件加载。切换为 HTTPS 时删除 File，设置 HTTPSURL，例如 `https://gateway.internal.company.com/keys`。两种来源都接受单个 PEM 公钥或 JWKS。单个 PEM 的 PEMKeyID 要与令牌 kid 匹配。HTTPS 默认每 5 分钟刷新。连续 30 分钟未成功加载公钥时拒绝验签。
- 每个服务和独立任务各有自己的证书和私钥。示例证书要求企业 DNS 和 Kubernetes DNS 两个 SAN，以及 clientAuth 和 serverAuth。mTLS 示例使用 HTTP/1.1。证书更新作用于新连接。Gateway 使用独立的本地签名密钥和内部签名密钥。业务服务只需要内部验签公钥。签名私钥更换需要滚动重启。

## 在 EKS 中挂载

首版三进程部署使用 [v1 配置](deploy/kubernetes/v1/README.md)，按认证模式选择 [ExternalSecret 清单](deploy/kubernetes/v1/README.md#mount-list)。下表描述已有 Order、Inventory、Logistics 工作负载的挂载补丁。

`deploy/kubernetes/external-secrets.yaml` 假设已配置名为 `aws-secrets-manager` 的 ClusterSecretStore，AWS Secrets Manager 的每一项保存一个文件的完整文本。根据实际环境调整名称、命名空间、路径和组 ID。`*.patch.yaml` 是合并到已有 Deployment 的 strategic merge patch，容器名要与现有容器一致。

| 文件 | 来源 | 挂载范围 |
| --- | --- | --- |
| /etc/mtls/tls.crt、tls.key、ca.crt | 各服务自己的证书、私钥和共用 CA，三个 Secret | 各自的 Pod |
| /etc/routes/routes.yaml | mcp/gateway/routes | 仅 Gateway |
| /etc/permissions/permissions.yaml | mcp/gateway/permissions | Gateway 和各接收服务 |
| /etc/jwt/public.pem | mcp/gateway/jwt-public | 需要验签的业务服务 |

配置只读挂载整个目录，监听目录变化并每 30 秒复查。示例中路由和权限的 ExternalSecret 每分钟同步一次。不同 Pod 可能先后启用新版本。撤权时查看每个副本加载的版本。删除一条规则或设置 `inventory: []` 会撤权，删除挂载文件会触发加载错误并保留旧规则。业务请求不调用 Kubernetes API。External Secrets Operator 和 kubelet 负责后台同步。

## 相关规范

- [MCP tools/list](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) 和 [MCP 元数据命名](https://modelcontextprotocol.io/specification/2026-07-28/basic)
- [OpenAPI 操作和扩展字段](https://spec.openapis.org/oas/latest.html)
- [Secret 挂载](https://kubernetes.io/docs/concepts/configuration/secret/) 和 [ExternalSecret 同步](https://external-secrets.io/latest/api/externalsecret/)
