# MCP Gateway Roadmap

## Phase 1 · 同一集群内的首版

**当前状态**　Gateway、Orders 和 Support 已实现，支持本地联调与隔离集群验证。Entra 已用本地测试签发方验证，真实测试租户验收仍待完成。详见[验收记录](docs/Verification.html)。功能和验收条件见 [SPEC.md](SPEC.md)。

| 范围 | 首版约定 | 上线验收 |
| --- | --- | --- |
| 路由与授权 | Gateway 管理 routes.yaml 和 permissions.yaml。路由只挂 Gateway，权限只读分发，各服务本地判断，内部直连。 | 新增、删除路由和撤权无需重启。复用连接的下一次请求按本 Pod 已加载的新规则执行。 |
| 认证模式 | 同一版本支持 `--auth-mode=local` 和 `--auth-mode=entra`。每个实例启动时必须选一种。 | 缺少、重复或未知参数时拒绝启动。拒绝其他模式的令牌，认证失败不切换模式。 |
| 本地登录 | Gateway 校验本地账号，签发短期客户端令牌，每次从当前账号读取角色。 | 无需 Entra 配置或连接。禁用账号并加载新配置后，旧令牌的下一次请求被拒绝。 |
| Microsoft Entra ID | 用户通过 Entra 登录（支持直传 v2 访问令牌或启用内置无状态 OAuth 2.1 Broker 供 MCP 客户端授权）。Gateway 验证面向本 API 的访问令牌，用其中的 Active Directory（AD）组信息按 `permissions.yaml` 映射到本地角色。 | 不加载本地账号，不开放本地登录。没有有效组映射时无权限。Broker 票据严格绑定工具组资源与客户端。撤销映射后，已加载新策略的副本拒绝旧令牌的相应调用。 |
| 两个独立 Demo 与公共 `sdk/` | 业务服务共用鉴权、目录绑定、mTLS 与观测能力提取至 `sdk/` 子模块；Orders 和 Support 各有独立进程、目录、证书和监控端口（支持 Entra 演示下的 `autoDemoRecords`）。 | 两个用户分别访问各组，工具可见性、可选登录名前缀展示与资源授权符合 Spec。 |
| MCP 工具分组示例 | 在 routes.yaml 配置 `toolGroups`（`all`、`orders`、`support`），各组使用独立的 `/mcp/{group}` 入口。一个工具可以加入多个组。 | 工具列表只显示组内已授权工具，直接传入其他组工具名时拒绝。 |
| 身份 | 单服务单证书，mTLS 验证直接调用方，两种模式均由 Gateway 签发独立的短期内部用户令牌（JWT），不转发入口令牌。定时任务用独立证书。 | 能区分原始用户、调用服务和任务身份。用户越权和错误受众都被拒绝。业务请求不调用 TokenReview。 |
| 文件热更新 | AWS Secrets Manager 经 External Secrets Operator 同步。证书、私钥、CA 分三份。JWT 公钥首发读文件，也支持 HTTPS。 | 分批换证、更新验签公钥和配置时，只有通过校验的版本才能生效。 |
| 自动发现 | 运行时读取 OpenAPI 和 MCP tools/list。每个操作公开权限和重试元数据。 | 真实注册表和对外清单双向一致。缺失或不匹配时独立测试失败。无 CI 注册和自动授权。 |
| 重试 | GET 默认最多重试 3 次，允许按操作关闭。其他方法和 MCP 工具不重试。 | 首次加重试最多共 4 次。错误请求、授权失败和 429 都只发一次。 |
| 响应 | REST 成功用 data 和 meta，错误用 Problem Details。MCP 沿用官方协议。 | 响应、访问日志和追踪使用同一个 trace ID，204 无正文。 |
| 指标 | Gateway 和各服务内嵌 Prometheus Exporter。Prometheus 通过 ServiceMonitor 发现副本，使用 mTLS 拉取内部 `/metrics`。 | 每个就绪副本有一个健康目标。核对请求量、耗时、拒绝、失败和实际重试次数。非监控身份无法读取。 |
| 追踪与审计 | OpenTelemetry 发送链路追踪。访问与事件日志统一为单行 JSON。 | 可按用户查到访问的应用、方法、资源、授权和执行结果，再按 trace_id 还原每一跳。 |

### 首版生产上线前

- [x] 按启动参数接入本地登录、Entra v2 令牌校验与可选无状态 OAuth 2.1 Broker，完成 AD 组映射、内部令牌签发、路由、授权、转发和重试，并将服务侧公共包提取至 `sdk/` 子模块。
- [x] 启动 Orders、Support 两个独立 MCP Server。本地模式验证 E01–E11，同一版本再验证模式隔离、Entra 的 E12–E16、指标 E17 及隔离集群/Minikube 双入口与 E18（含统一 Helm Chart 渲染与路径隔离检查）。
- [ ] 在目标生产租户与接入业务仓库中替换示例域名、受众和权限前缀，完成目标 Microsoft Entra 租户实名登录与多因素/组策略验收记录。
- [ ] 在目标生产 EKS 集群验证 AWS Secrets Manager 同步挂载、热更新和多副本撤权传播，接入生产 Collector / Tempo / S3 与日志采集端核对成功与拒绝记录。

## Phase 2 · 限流

- [ ] 加入 Rate Limiting。确认限流对象、配额、时间窗口和多副本计数方式。
- [ ] 通过 REST 429 和 MCP 原生错误语义告知调用方，记录限流指标和审计结果。

首版不实现限流器，不配置配额。首版识别上游返回的 429，不自动重试。

## 后续工作

首版假定 Entra 访问令牌包含 AD 组信息，直接用已验证的 `groups` 做映射。后续补上令牌缺失组信息或组数超限时的 AD 查询，按已验证用户查组并复用相同映射。补查上线前不授予无法核实的权限。明确的空列表或已有组均未匹配时不补查。

公共子模块 `sdk/` 已在仓库内独立拆分；后续多仓库接入时补充跨版本兼容性测试与制品库发布流水线。首版由团队自行管理，暂不引入数据库或权限管理 UI。
