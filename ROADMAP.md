# MCP Gateway Roadmap

## Phase 1 · 同一集群内的首版

**当前状态**　Gateway 与 4 个零 SDK 单协议示例服务（`mcp-notes`、`mcp-projects`、`rest-profile`、`rest-reports`）已实现，支持本地五进程联调与隔离集群验证。Entra 已用本地测试签发方验证，真实测试租户验收仍待完成。详见[验收记录](docs/Verification.html)。功能和验收条件见 [SPEC.md](SPEC.md)。

| 范围 | 首版约定 | 上线验收 |
| --- | --- | --- |
| 路由与授权 | Gateway 管理 routes.yaml 和 permissions.yaml。路由只挂 Gateway，权限只读分发，各服务本地判断，内部直连。 | 新增、删除路由和撤权无需重启。复用连接的下一次请求按本 Pod 已加载的新规则执行。 |
| 认证模式 | 同一版本支持 `--auth-mode=local` 和 `--auth-mode=entra`。每个实例启动时必须选一种。 | 缺少、重复或未知参数时拒绝启动。拒绝其他模式的令牌，认证失败不切换模式。 |
| 本地登录 | Gateway 校验本地账号，签发短期客户端令牌，每次从当前账号读取角色。 | 无需 Entra 配置或连接。禁用账号并加载新配置后，旧令牌的下一次请求被拒绝。 |
| Microsoft Entra ID | 用户通过 Entra 登录（支持直传 v2 访问令牌或启用内置无状态 OAuth 2.1 Broker 供 MCP 客户端授权）。Gateway 验证面向本 API 的访问令牌，用其中的 Active Directory（AD）组信息按 `permissions.yaml` 映射到本地角色。 | 不加载本地账号，不开放本地登录。没有有效组映射时无权限。Broker 票据严格绑定工具组资源与客户端。撤销映射后，已加载新策略的副本拒绝旧令牌的相应调用。 |
| 独立参考 Demo 与零 SDK 协议接入 | 不对外提供或强绑 SDK，业务服务按线协议（mTLS + 内部 JWT `permissions` 数组 + OpenTelemetry 子 Span + OpenAPI/MCP 权限声明）用各语言标准库接入；仓库提供 4 个零内部依赖的单协议示范服务（`mcp-notes`、`mcp-projects`、`rest-profile`、`rest-reports`）。 | 两个用户分别访问各组，工具可见性、多参数 REST 路由、登录用户名透传、子 Span 追踪与资源授权符合 Spec。 |
| MCP 工具分组示例 | 在 routes.yaml 配置 `toolGroups`（`notes`、`projects`、`workspace`），各组使用独立的 `/mcp/{group}` 入口。一个工具可以加入多个组。 | 工具列表只显示组内已授权工具，直接传入其他组工具名时拒绝。 |
| 身份 | 单服务单证书，mTLS 验证直接调用方，两种模式均由 Gateway 签发独立的短期内部用户令牌（JWT），不转发入口令牌。定时任务用独立证书。 | 能区分原始用户、调用服务和任务身份。用户越权和错误受众都被拒绝。业务请求不调用 TokenReview。 |
| 文件热更新 | AWS Secrets Manager 经 External Secrets Operator 同步。证书、私钥、CA 分三份。JWT 公钥首发读文件，也支持 HTTPS。 | 分批换证、更新验签公钥和配置时，只有通过校验的版本才能生效。 |
| 自动发现 | 运行时读取 OpenAPI 和 MCP tools/list。每个操作公开权限和重试元数据。 | 真实注册表和对外清单双向一致。缺失或不匹配时独立测试失败。无 CI 注册和自动授权。 |
| 重试 | 所有方法（含 GET）和 MCP 工具默认关闭重试（`allowed: false, maxRetries: 0`）；仅严格幂等的无 Body GET 显式声明开启 1–3 次重试。 | 首次加重试最多共 4 次。读超时、504、发出后断连、错误请求、授权失败和 429 都只发一次。 |
| 响应 | REST 成功用 data 和 meta，错误用 Problem Details。MCP 沿用官方协议。 | 响应、访问日志和追踪使用同一个 trace ID，204 无正文。 |
| 指标 | Gateway 内嵌 Prometheus Exporter，Prometheus 通过 ServiceMonitor 发现副本并使用 mTLS 拉取内部 `/metrics`；接入的业务服务按各自语言栈自行暴露指标。 | 每个就绪 Gateway 副本有一个健康目标。核对请求量、耗时、拒绝、失败和实际重试次数。非监控身份无法读取。 |
| 追踪与审计 | OpenTelemetry 发送链路追踪。访问与事件日志统一为单行 JSON。 | 可按用户查到访问的应用、方法、资源、授权和执行结果，再按 trace_id 还原每一跳。 |

### 首版生产上线前

- [x] 按启动参数接入本地登录、Entra v2 令牌校验与可选无状态 OAuth 2.1 Broker，完成 AD 组映射、内部令牌签发（`ES256`/`EdDSA`/`RS256`、`permissions` 数组 + `preferred_username`）、路由、授权、流式透传和重试，并去除对外 SDK 耦合。
- [x] 启动 4 个零 SDK 示例服务（`mcp-notes`、`mcp-projects`、`rest-profile`、`rest-reports`）与 Gateway 的五进程栈，本地模式验证 E01–E11 与子 Span 关联，同一版本再验证模式隔离、Entra 的 E12–E16、指标 E17 及隔离集群/Minikube 双入口与 E18（含统一 Helm Chart 渲染与路径隔离检查）。
- [ ] 在目标生产租户与接入业务仓库中替换示例域名、受众和权限前缀，完成目标 Microsoft Entra 租户实名登录与多因素/组策略验收记录。
- [ ] 在目标生产 EKS 集群验证 AWS Secrets Manager 同步挂载、热更新和多副本撤权传播，接入生产 Collector / Tempo / S3 与日志采集端核对成功与拒绝记录。
- [x] 完成 OpenSpec 变更 `harden-gateway-production`：按上游熔断、过载保护、显式幂等 GET 重试（默认全关闭、仅重试未发送前的连接失败与 502/503、绝不重试超时/504/发出后断连、抖动、预算与 `Retry-After`）、分目标超时、压缩透传与连接池、单个操作隔离、Entra 公钥沿用上次有效值、通用 K8s 健康/就绪端点与优雅摘流，以及禁止本地模式上生产。

## Phase 2 · 限流

- [ ] 加入 Rate Limiting。确认限流对象、配额、时间窗口和多副本计数方式。
- [ ] 通过 REST 429 和 MCP 原生错误语义告知调用方，记录限流指标和审计结果。

首版不实现限流器，不配置配额。首版识别上游返回的 429，不自动重试。

## Phase 3 · MCP 协议完整度与生态接入

**当前限制**　首版 Gateway 对客户端只提供无状态、JSON 响应的 MCP 入口：支持 `tools` 与 `resources`，不支持 SSE 流式、服务端主动发给客户端的消息和 prompts。REST 接口只能按 REST 转发，不能转成 MCP 工具。上游必须是支持 mTLS 和内部 JWT 的内部服务，不能接入第三方 MCP 服务。以下各项均需单独提交 OpenSpec 变更并评审。

- [ ] **有状态 Streamable HTTP（SSE）**：支持进度通知、取消、日志通知和长耗时工具。多副本时需要会话亲和或共享会话存储，前置反向代理的空闲超时也要相应调大。
- [ ] **服务端主动发给客户端的请求**：透传 elicitation（含 URL elicitation）、sampling 和 roots，并按发起该次调用的用户与工具组做隔离和审计。
- [ ] **prompts、资源模板和 completion**：按工具组过滤并逐项鉴权，支持 `notifications/tools/list_changed` 等列表变更通知。
- [ ] **REST/OpenAPI 转 MCP 工具**：根据 OpenAPI 操作生成工具定义，参数和请求体转成 input schema，沿用同一个 `x-permission` 和重试元数据。只转换 routes.yaml 明确列出的操作，调用时仍走现有 REST 鉴权与转发链路。
- [ ] **接入第三方或远程 MCP 服务**（如 GitHub、Atlassian）：需要托管上游 OAuth 凭据或做令牌交换（按用户加密保存上游令牌）、限制出站目标、固定工具定义并在变更时审批（防工具投毒）。这会引入持久化状态，突破首版“不引入数据库”的约定，需要单独评审。
- [ ] **有状态上游 MCP 会话池**：只在无法要求上游改为无状态时考虑。需要同时解决上游多副本的会话亲和问题，否则会话会落到别的 Pod 上失效。
- [ ] **按 Pod 摘除异常实例**：读取 EndpointSlice，按 Pod 统计失败并摘除，作为按服务熔断的补充。

## 后续工作

首版假定 Entra 访问令牌包含 AD 组信息，直接用已验证的 `groups` 做映射。后续补上令牌缺失组信息或组数超限时的 AD 查询，按已验证用户查组并复用相同映射。补查上线前不授予无法核实的权限。明确的空列表或已有组均未匹配时不补查。

网关不维护也不要求任何专用业务 SDK，所有多语言服务（Go / Java / Python / Node.js）直接按 `docs/Service-Onboarding.html` 的线协议与标准 JOSE 库接入。首版由团队自行管理，暂不引入数据库或权限管理 UI。
