# MCP Gateway 内部参考实现

仓库提供五个可独立运行的 Go 程序。Gateway 负责登录、鉴权、目录发现和转发；四个零 SDK 单协议示例服务（`demos/mcp-notes`、`demos/mcp-projects`、`demos/rest-profile`、`demos/rest-reports`）分别演示纯 MCP HTTP 与纯 REST API 的独立接入（零引用 Gateway 内部代码，使用官方 OpenTelemetry 生成子 Span）。模块名、域名、命名空间、角色和 Secret 路径均为示例。

先看 [首版规格](SPEC.md) 和 [Roadmap](ROADMAP.md)。Phase 1 包含重试、单行 JSON 结构化日志与官方 OpenTelemetry 链路追踪。限流在 Phase 2。

## 快速验证

在仓库根目录使用 Go 1.26 或更高版本（推荐 `toolchain go1.27.5`）。以下测试会生成临时证书和两份随机口令，在本地启动五个进程，分别验证本地登录和使用测试签发方的 Entra 模式。测试无需访问真实租户、Prometheus 或 Kubernetes。

```sh
go test -race -count=1 -v ./e2e
go test -race -count=1 ./...
```

## 仓库目录结构

| 目录 | 职责说明 |
| --- | --- |
| `cmd/` | 生产与工具入口：`cmd/gateway`（Gateway 主程序）、`cmd/demo-init`（本地证书/密钥/示例配置初始化）、`cmd/review-metadata`（只读审批预览）、`cmd/loadtest`（REST/MCP 压测工具）。 |
| `internal/` | Gateway 自身私有实现（路由、目录发现、认证/OAuth、转发、策略、热更新、遥测与 mTLS），不对外暴露给业务仓库。 |
| `pkg/gwauth/` | 面向 Go 业务服务的零内部依赖轻量中间件/装饰器：`gwauth.go`（纯 REST 仅需拷这 1 个文件）与 `mcp.go`（挂在官方 `go-sdk/mcp` 上）。 |
| `demos/` | 4 个纯业务代码开发模板（不含任何 JWT 解析、OTel Trace 或 `permissions.yaml` 样板代码）：纯 MCP（`mcp-notes`、`mcp-projects`）与纯 REST（`rest-profile`、`rest-reports`）。 |
| `e2e/` | 多进程端到端集成测试：真正编译并拉起 Gateway + 4 个服务进程，校验 local/Entra 双模式、mTLS、热更新、子 Span 关联、E11 故障摘除与 MCP Apps。 |
| `review/` | 默认示例配置模板（`gateway-targets.yaml`、`permissions.yaml`、`users.example.yaml` 与登录/OAuth OpenAPI 契约）。 |
| `deploy/` | 容器镜像构建（`Dockerfile`）、统一 Helm Chart（`deploy/helm/mcp-gateway/`）与 Kustomize/Minikube/EKS 清单。 |
| `docs/` | 中英文双语 HTML 项目文档（入口见 [docs/index.html](docs/index.html)）。 |
| `openspec/` | OpenSpec 正式规格与变更记录（纯英文 Markdown）。 |

- [文档总索引（中英双语 HTML）](docs/index.html)
- [手动启动与登录](docs/Local-Demo.html)包含三个 MCP 分组地址、分页调用、两个 REST API、子 Span 日志关联和 Gateway 指标抓取示例。
- [路由与权限配置](docs/Routes-and-Permissions.html)包含员工和应用权限试算、摘要审批、共享受众和后台任务的配置步骤。
- [Minikube 双入口与 Entra 登录](docs/Minikube-OAuth.html)包含两张入口证书、独立控制器、真实租户配置、A2UI 接入和本地回滚。
- [Kubernetes 中文部署手册](deploy/kubernetes/v1/README.zh-CN.md)包含两种认证模式、ServiceMonitor、Collector、Tempo 写入 S3 和恢复验证；另有[英文部署手册](deploy/kubernetes/v1/README.md)。
- [验收记录](docs/Verification.html)区分本地测试、隔离集群测试和真实 Entra 租户验收。
- [后端服务接入规范](docs/Service-Onboarding.html)提供语言无关的无 SDK 线协议规范（含 Go / Java 验签与 OpenTelemetry 子 Span 示例）、mTLS、元数据与 Kubernetes 接入需求。

## 首版认证方式

同一个 Gateway 版本支持两种启动方式，每个实例只选一种。必须显式传入模式，重复、缺失或未知参数都会阻止启动。配置默认读取当前目录的 `gateway.yaml`，可用 `--config=路径` 指定。

| 启动参数 | 用户如何登录 | Gateway 如何确定角色 |
| --- | --- | --- |
| `--auth-mode=local` | 仅限开发/演示（需同时设置环境变量 `MCP_GATEWAY_LOCAL_AUTH=development`，Helm 生产 `eks` 平台拒绝渲染）。通过 HTTPS 调用 `POST /auth/login` 获取本地令牌。 | 每次请求按稳定账号 ID 查询 `users.yaml` 中的当前状态与角色。 |
| `--auth-mode=entra` | 使用 Entra 委托用户令牌直连，或经内置 Broker 访问指定 MCP 工具组。 | `entraGroupRoles` 映射员工 AD 组。直连还要求 `azpacr` 为 `"1"` 或 `"2"`，按 `entraClientRoles` 限制应用权限，未登记默认拒绝。 |

[共享权限文件](deploy/kubernetes/v1/permissions.example.yaml)中的服务调用方、AD 组、企业 Agent 都能使用单个 `action`、一组 `roles` 或两者的并集。直连时，员工权限与应用权限取交集。接收服务另查调用方证书和本服务的授权。见[配置示例](docs/Routes-and-Permissions.html#bindings)。

两种模式都会校验路由和工具分组。认证失败不会切换方式。业务服务只接收 Gateway 单独签发、最长 60 秒有效的内部 JWT（携带已验证的 `tid`、`sub`、可选 `preferred_username` 与用户权限数组 `permissions`），不含入口令牌、角色名或 AD 组名。

例如，已验证的 `CORP\OrderReaders` 组可映射到 `OrderReader` 角色，再取得 `order.read` 权限。组值必须与令牌一致。首版假设令牌包含组信息。缺失或超限时先拒绝依赖这些组的访问，后续再接 AD 补查。明确的空列表不触发查询。详见 [认证与映射示例](SPEC.md#1-select-one-authentication-mode)。

## 配置和开发规则

- `AGENTS.md` 规定每个业务方法如何声明权限、怎样单独验证。
- `review/` 提供首版五进程本地演示配置，Entra 映射扩展示例见 `SPEC.md`。`deploy/gateway/routes.yaml` 与 `deploy/gateway/permissions.yaml` 是独立保留的多跳订单流程评审夹具（供 `SPEC.md` 与 `internal/routes` 单测校验），实际五进程集群部署请统一使用 `deploy/helm/mcp-gateway/` 或 `deploy/kubernetes/v1/`。

`docs/Architecture.html` 包含中英文架构说明与 Mermaid 图。追踪、指标、事件日志和访问审计配置见 `docs/Observability.html`。本仓库不对外提供或强绑任何语言 SDK：多语言零依赖接入契约（含 Go / Java Spring Security 验签示例）见 `docs/Service-Onboarding.html`，4 个零依赖单协议开发模板见 `demos/mcp-notes`、`demos/mcp-projects`、`demos/rest-profile`、`demos/rest-reports`。

REST 业务响应见 `docs/API-Responses.html`。MCP 保持官方响应格式。日志以单行 JSON 输出到 stdout。集群部署通过 OpenTelemetry Collector 将追踪发送到 Tempo，Tempo 把数据块写入 Amazon S3。Grafana 通过 Tempo 查询，见[追踪部署示例](deploy/kubernetes/v1/README.md#trace-storage-and-collection)。

## Prometheus 监控

Gateway 在进程内使用 `prometheus/client_golang` 和 `promhttp`，通过独立内网端口提供 `GET /metrics`。Prometheus 主动拉取各副本的请求量、耗时、拒绝、错误和 Gateway 重试次数。应用无需配置 Prometheus 地址，也无需部署独立 Exporter。接入的业务服务可按各自语言栈自行暴露指标，不强绑 Gateway 包。

- 集群可选接入 Prometheus Operator：Gateway 使用单个 ServiceMonitor，按 Service 标签和名为 `metrics` 的端口（9090）发现各就绪副本。若集群未部署 Prometheus Operator，Gateway 也不会报错（Helm 传入 `--set monitoring.serviceMonitors.enabled=false --set monitoring.grafanaDashboard.enabled=false` 即可）。
- 监控端口仅允许 Prometheus 访问。使用双向 TLS（mTLS）认证，逐次检查 `metrics.read`。业务入口不暴露指标。示例配置与验收见[监控指南](docs/Observability.html#kubernetes-discovery)。
- 只有追踪数据经 OTLP 发送到 OpenTelemetry Collector。未设置追踪端点时仍生成真实 `trace_id` / 子 `span_id`、访问日志和本地指标。首版 ServiceMonitor 见 [monitors.yaml](deploy/kubernetes/v1/base/monitors.yaml)。

## 自动发现

Gateway 根据 settings 中的 `targets`，启动时及默认每分钟通过双向 TLS 获取 OpenAPI 和 MCP 工具清单。各服务在注册方法时声明希望发布的入口。Gateway 核对服务名和已批准的契约摘要，在内存中生成路由与工具组。无需维护 `routes.yaml`。原来显式指定 `routes` 的部署仍可运行，两种写法不能混用。

- [四服务示例](review/gateway-targets.yaml)用 `protocols` 选择协议，默认地址为 `<服务名>.business.svc.cluster.local:8443`。只在需要时填写地址、服务端证书名和路径。
- 从仓库根目录运行 `go run ./cmd/review-metadata --config=gateway.yaml --auth-mode=entra --service=rest-reports`。核对方法、权限、工具组、调用模式和参数后，将获批的 `approvedDigest` 写入对应目标。删掉摘要即撤回该服务。有效的审批变化可热加载。配置格式错误保留上次审批，已发现的元数据不匹配会停用对应服务。
- 示例的 `internal.audience` 为 `business-internal-api`。同域多跳转发原始用户 JWT，各跳验证直接调用方、受众、用户权限和数据归属。单服务用 `targets.<name>.audience` 覆盖，接收方同步配置相同值。V1 不做跨域换票。
- 服务端调用方默认使用用户模式。后台任务另配独立证书和 `mode: workload`，只能直连显式支持此模式的接口。示例中的 `GET /reports` 对用户返回本人数据，对任务仅返回工程工作区统计量。[本地演示](docs/Local-Demo.html#job)包含可执行命令。

以下是两个接口的元数据片段，字段名是团队约定。REST 在每个方法下写 `x-permission`，MCP 在工具对象里写 `_meta`。

```yaml
paths:
  /orders/{orderID}:
    get:
      operationId: get_order
      x-permission: order.read
      x-gateway-expose: true
      x-resource-param: orderID
      x-auth-modes: [user]
      x-retry: {allowed: true, maxRetries: 3}
```

```json
{
  "name": "get_order",
  "inputSchema": {"type": "object", "properties": {"orderID": {"type": "string"}}, "required": ["orderID"]},
  "_meta": {
    "com.example/permission": "order.read",
    "com.example/toolGroups": ["orders"],
    "com.example/authModes": ["user"],
    "com.example/resourceParam": "orderID",
    "com.example/retry": {"allowed": false, "maxRetries": 0}
  }
}
```

两个入口都要求 `order.read`。角色 `OrderReader` 只能使用 Gateway 已发布且允许该角色访问的路由。给新工具声明同一个权限，也不会自动增加入口。授予 Gateway 的 `catalog.read` 仅允许读取 API 文档和工具列表。服务在 MCP 层区分列举工具与执行工具，不能按整个 `/mcp` 路径一次放行。

## MCP 工具分组

在工具 `_meta["com.example/toolGroups"]` 中声明所属组。示例配置 `notes`（`get_note`、`list_notes`）、`projects`（`get_project`、`get_project_metrics`、`list_projects`）与聚合分组 `workspace`（合并两个 MCP 服务的五个工具）。客户端分别连接 `/mcp/notes`、`/mcp/projects` 或 `/mcp/workspace`。Gateway 根据请求路径取组名并按当前用户权限筛选工具，每次 `tools/call` 均重新校验分组和角色，分组本身不授予权限。

## 重试与上游韧性

所有操作（包括 REST GET 与 MCP 工具）默认不重试（`allowed: false, maxRetries: 0`），防止误伤非幂等后端。仅严格幂等的无 Body REST GET 可在 OpenAPI `x-retry` 中显式开启重试（`allowed: true`，`maxRetries` 1–3），且只在请求字节发出前的连接失败或 HTTP 502/503 时按全抖动退避、单目标重试预算与 `Retry-After` 重试；绝不重试读超时、HTTP 504、发出后断连或任何 4xx（含 429）。Gateway 同时提供按目标熔断器、全局与单目标并发过载保护、`/healthz` 与 `/readyz` 探针及 SIGTERM 优雅摘流。详见 `docs/Architecture.html` 与 `docs/Observability.html`。

## 业务服务接入（线协议优先 + Go 两文件薄中间件）

Gateway 自身全部内部包位于 `internal/`，不强绑任何重型框架 SDK。多语言业务服务（Go / Java / Python / Node.js）统一按 [后端服务接入规范](docs/Service-Onboarding.html) 实现线协议（mTLS、`permissions.yaml` 规则、标准 JOSE 内部 JWT `permissions` 验签、OpenTelemetry 子 Span 追踪、OpenAPI / MCP 元数据与本地 `TestPermissionMetadata`）。

针对 Go 服务，仓库提供**零 Gateway 内部依赖的两文件轻量中间件/装饰器** [`pkg/gwauth/`](pkg/gwauth/)（既可直接拷贝 1–2 个文件到业务仓库，也可直接作为薄 SDK 引入，不接管 `main()` 或 Web 框架）：

- **纯 REST 服务**：仅需 `pkg/gwauth/gwauth.go`（1 个文件，零 MCP 依赖），提供 `guard.Require(...)` 通用 `http.Handler` 装饰器、`NewRESTRegistry` 单源 OpenAPI 注册、JWT/权限文件热更新与 OTel 子 Span。示例见 `demos/rest-profile`、`demos/rest-reports`。
- **纯 MCP 服务**：拷贝 `pkg/gwauth/gwauth.go` + `pkg/gwauth/mcp.go`（2 个文件），直接挂在官方 `github.com/modelcontextprotocol/go-sdk/mcp` 上，通过 `reg.Middleware()` + `reg.AddTool(...)` / `reg.AddResource(...)` 自动完成鉴权、元数据声明与 OTel 子 Span。示例见 `demos/mcp-notes`、`demos/mcp-projects`。

## 在 EKS 中挂载

首版部署推荐使用统一 [Helm Chart](deploy/helm/mcp-gateway/)（支持 AWS ALB Ingress `trustedProxyHops: 1` + `gatewayIngressCIDRs` 及无 Prometheus 模式）或 [Kubernetes v1 清单](deploy/kubernetes/v1/README.md)，按认证模式选择 [ExternalSecret 清单](deploy/kubernetes/v1/README.md#mount-list)。下表描述接入工作负载的标准只读目录挂载（注：`deploy/kubernetes/` 顶层的 `external-secrets.yaml` 与 `*.patch.yaml` 仅作为向已有第三方单容器 Deployment 合并挂载的最小示例片段，并非完整部署清单）：

| 文件 | 来源 | 挂载范围 |
| --- | --- | --- |
| /etc/mtls/tls.crt、tls.key、ca.crt | 各服务自己的证书、私钥和共用 CA，三个 Secret | 各自的 Pod |
| /etc/settings/settings.yaml | gateway-settings ConfigMap，包含审批摘要 | 仅 Gateway |
| /etc/permissions/permissions.yaml | mcp/gateway/permissions | Gateway 和各接收服务 |
| /etc/jwt/public.pem | mcp/gateway/jwt-public | 需要验签的业务服务 |

配置只读挂载整个目录，监听目录变化并每 30 秒复查。示例中权限的 ExternalSecret 每分钟同步一次。不同 Pod 可能先后启用新版本。撤权时查看每个副本加载的版本。删除一条规则或设置 `inventory: []` 会撤权，删除挂载文件会触发加载错误并保留旧规则。业务请求不调用 Kubernetes API。External Secrets Operator 和 kubelet 负责后台同步。

## 相关规范

- [MCP tools/list](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) 和 [MCP 元数据命名](https://modelcontextprotocol.io/specification/2026-07-28/basic)
- [OpenAPI 操作和扩展字段](https://spec.openapis.org/oas/latest.html)
- [Secret 挂载](https://kubernetes.io/docs/concepts/configuration/secret/) 和 [ExternalSecret 同步](https://external-secrets.io/latest/api/externalsecret/)
