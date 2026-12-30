# MCP Gateway 代码审查 · 2026-12-29

审查基线为 `36b2c94`。范围覆盖网关和 SDK 两个 Go 模块、Orders 与 Support 示例、登录和授权契约、部署脚本、Helm 与 Kustomize 配置。下表的基线链接指向修复前的代码。重点检查身份和资源权限、热更新、MCP 调用开销及可复现的功能错误。

原有测试在基线上通过。补充测试使用合成身份、回环服务和模拟集群客户端，未观察到示例业务越权或凭据泄露。P1 表示优先修复的权限边界、签发错误或高开销路径，P2 表示功能、热更新或审计问题，P3 表示范围较小的契约和可选部署问题。优先级是本次审查的处理顺序，不能用于推断生产影响。

Antigravity Gemini Carbon (High) 逐项复核了 13 个候选问题。双方确认的 11 项由 Carbon High 在[同一个 OpenSpec 变更](../openspec/changes/harden-gateway-and-optimize-mcp/proposal.md)中修复。[任务清单](../openspec/changes/harden-gateway-and-optimize-mcp/tasks.md)按编号关联下表。

## 安全、权限与审计

| 优先级 | 基线位置 | 复现与影响 | 修复验收 |
| --- | --- | --- | --- |
| P1 · R2 | [sdk/catalog/operations.go:60-85](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/sdk/catalog/operations.go#L60-L85) | 业务 REST 或 MCP 注册可误用 `catalog.read`。只按绑定权限判断的接入方可能将目录读取权限用于业务。示例业务未这样配置。 | 注册、发现和独立校验拒绝误配，保留 GET 文档读取和 MCP 目录交互。 |
| P1 · R4 | [internal/gateway/rest.go:25-65](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/internal/gateway/rest.go#L25-L65) | 在配置了登录名前缀的详情路由，`alex-42` 和 `sam-42` 都各触发了一次下游发送。真实下游仍会执行权限和归属检查。 | 在签发前对订单、工单校验规范 ID。非法 ID 返回 400，下游零调用，日志不含输入。合法未知 ID 保留 404。 |
| P1 · R1 | [internal/auth/tokens.go:103-129](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/internal/auth/tokens.go#L103-L129) | 撤下当前签发公钥后，正确密码登录仍返回 200，所得令牌在同一副本立即得到 401。 | 先验密，仅当验签集合仍在有效期内并且包含当前签发公钥时才签发。不可用时返回 503 且无令牌，错误密码仍为 401，撤销继续生效。 |
| P2 · R3 | [internal/gateway/mcp.go:127-140](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/internal/gateway/mcp.go#L127-L140) | 受保护的纯 MCP 工具将 `alex-42` 规范化成 `42` 后，由于缺少 REST 路径，令牌和审计均缺少记录 ID，接收方无法核验。 | 提供 ID 时令牌、参数、审计三处一致，无 ID 的列表查询仍为空范围。 |
| P2 · R9 | [sdk/telemetry/telemetry.go:139-164](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/sdk/telemetry/telemetry.go#L139-L164) 和 [internal/gateway/gateway.go:220-261](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/internal/gateway/gateway.go#L220-L261) | 服务名只用于指标，访问日志没有 `target_service`。已知组的认证失败也丢失了 `tool_group`。 | 保留目标地址、补充服务名，早期拒绝只记录配置中的组。未知路径不进入日志或指标。 |

## 性能

| 优先级 | 基线位置 | 复现与影响 | 修复验收 |
| --- | --- | --- | --- |
| P1 · R12 | [internal/gateway/mcp.go:40-117](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/internal/gateway/mcp.go#L40-L117) 和 [internal/routes/routes.go:337-377](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/internal/routes/routes.go#L337-L377) | 每页一条，每次都遍历并重新注册可见工具。256 个工具完整遍历的累计分配约 782 MB。单页分配剖析中约 88% 落在 `Server.AddTool` 调用链。 | 有界分页，消除重复扫描和多余拷贝。验证整组顺序和元数据、显式单条分页、撤权与直接调用拒绝。 |
| P2 · R13 | [internal/catalog/catalog.go:106-166](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/internal/catalog/catalog.go#L106-L166) | 四个各延迟 80 ms 的服务加一个快速服务串行刷新，耗时约 350 ms，且每次都会清空共享客户端的空闲连接。 | 限制并发，保留启动重查和原子发布，普通刷新复用连接，切换 TLS 身份时淘汰旧连接。 |

## 配置与部署

| 优先级 | 基线位置 | 复现与影响 | 修复验收 |
| --- | --- | --- | --- |
| P2 · R5 | [internal/routes/routes.go:143-216](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/internal/routes/routes.go#L143-L216) | 非法端口或删除已绑定协议的发现路径仍能替换正常配置，业务路由随之不可用。 | 启动拒绝无效配置，热更保留旧表，合法单协议服务可用。 |
| P2 · R6 | [sdk/policy/policy.go:94-103](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/sdk/policy/policy.go#L94-L103) | 通配符、纯空白和带尾随空格的权限名可被发布，原授权丢失。没有观察到通配符扩大授权。 | 无效配置保持原版本，显式空列表仍可撤权，Entra 组名保留空格。 |
| P3 · R7 | [sdk/catalog/operations.go:45-54](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/sdk/catalog/operations.go#L45-L54) | `MaxRetries` 拼错仍被当作 `maxRetries`，GET 继续允许三次重试且无告警。 | 缺少精确键时，独立校验和 MCP 发现失败。运行时 REST 告警且只发一次。 |
| P3 · R10 | [deploy/kubernetes/v1/minikube/apply-edge.sh:11-27](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/deploy/kubernetes/v1/minikube/apply-edge.sh#L11-L27) | 可选 A2UI 只渲染了工作负载，缺少证书、服务和适用的网络策略，首次启用时 Secret 预检失败。 | 等待证书再检查 Secret，应用必需资源并检查滚动状态，默认关闭时无额外部署。 |

## 未纳入变更

- **R8 · 登录字段大小写**。[internal/gateway/gateway.go:267-278](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/internal/gateway/gateway.go#L267-L278) 接受 `Username` 或 `Password` 等拼法，与 OpenAPI 的精确字段名有偏差。仍需正确凭据。复核决定保留现有兼容行为。修复后的独立探针仍得到 200，按严格契约应为 400。
- **R11 · EKS 可选 A2UI 的证书供应**。[deploy/helm/mcp-gateway/templates/deployments.yaml:246-249](https://github.com/tinywysnight-collab/mcp-gateway/blob/36b2c9418c8d387cf191343080278007e5e88ccd/deploy/helm/mcp-gateway/templates/deployments.yaml#L246-L249) 在拆分证书模式下引用两个 Secret，External Secrets 模板没有为该可选服务生成对应对象。默认关闭。缺少 EKS 外部密钥映射约定，启用前仍需另行供应。

## OpenSpec 验收

| 维度 | 核对结果 |
| --- | --- |
| 完整性 | 12/12 个任务完成。6 份规格包含 8 项新增要求、1 项修改要求，没有删除或重命名。 |
| 正确性 | 9/9 项要求均找到实现，核对了全部 22 个场景。登录请求格式场景有 1 项已知偏差，见 R8。 |
| 一致性 | 实现符合设计中的逐次授权、局部失败处理、有限并发及部署范围。严格校验通过全部 10 项，包含本变更与 9 份主规格。 |

没有阻塞本次修复的问题。R8 保留为一项契约警告，建议在下一次登录契约升级时明确客户端字段大小写规则。R11 属于本次范围外的部署前置条件。变更保持打开，尚未归档。

## 性能复测

本机为 Apple M5 Pro，Go 1.27.4，macOS arm64。时间为每次操作的中位数。分配量为 Go 基准统计的每次操作累计分配字节数，按 1 MB = 1,000,000 B 换算。峰值内存和生产时延均未测量。

| 场景 | 修复前 | 修复后 | 累计分配量或并发变化 |
| --- | ---: | ---: | ---: |
| 已登录，完整列出 256 个工具 | 556.31 ms | 11.32 ms | 1,055.84 → 21.94 MB |
| 已登录，1,024 个工具中调用一个 | 9.38 ms | 1.10 ms | 16.55 → 0.26 MB |
| 已登录，1,024 个工具组内的 ping | 8.24 ms | 0.097 ms | 16.29 → 0.036 MB |
| 匿名，完整列出 256 个工具 | 206.21 ms | 3.54 ms | 782.10 → 12.12 MB |
| 5 个目标的目录刷新，4 个各延迟 80 ms | 351.48 ms | 85.28 ms | 峰值并发 1 → 4 |

- 已登录组使用[随变更提供的 Go 基准](../internal/gateway/mcp_performance_test.go)，包含本地 HTTPS、每次请求的令牌校验和完整 SDK 协议处理。工具调用还会通过双向 TLS 访问模拟下游并校验内部令牌。创建环境、登录和首次发现均在计时之外。基线上用 Go overlay 复用相同基准函数，测试环境只适配缺失的分页配置字段和日志变量。每个基准运行三轮。
- 匿名组在本机直接运行 Gateway HTTP 处理函数，使用小型合成工具定义，每项三轮。目录刷新使用同一 TLS 测试服务器上的五个独立路径，运行五轮。两组与登录基准的负载不同。
- 默认每页 64 项，完整获取 256 个工具从 256 次请求降至 4 次。可在 Gateway 配置用 `mcpPageSize` 指定 1 至 256，零或省略取默认值。生成的演示环境显式设置为 1。客户端须跟随游标直到结束。
- 较大的单页会多做序列化工作。匿名组有 64 个工具时，第一页返回的工具从 1 个增加到 64 个，耗时从 0.26 ms 增至 0.35 ms。完整遍历从 17.65 ms 降至 0.36 ms。带浏览器来源头、未知长度或大于 64 KiB 的请求保留完整的 SDK 处理流程，单次调用的加速幅度不应直接外推。

## 验证与边界

| 范围 | 结果 | 主要回归测试 |
| --- | --- | --- |
| 登录、作用域和审计 | 公钥重叠、移除、过期、恢复及错误密码均符合约定。使用真实服务进程的本地测试中，网关未转发非规范 ID，合法未知 ID 仍为 404。 | [登录与早期拒绝](../internal/gateway/gateway_test.go)、[资源格式](../internal/gateway/login_id_test.go)、[跨进程调用](../demos/integration/walkthrough_test.go) |
| 权限与重试 | SDK、Orders、Support 和 Gateway 的独立元数据测试均通过。仅可读目录的身份能获取清单，不能执行业务。拼错重试键时 GET 只发 1 次并记录告警，合法扩展字段仍有效。 | [元数据](../sdk/catalog/metadata_test.go)、[服务鉴权](../sdk/service/service_test.go) |
| 配置更新 | 非法角色、权限、端口和缺失的协议路径均无法替换有效配置。空列表撤权和合法单协议路由正常。 | [授权策略](../sdk/policy/groups_test.go)、[路由](../internal/routes/routes_test.go) |
| MCP 兼容性 | 本地身份和测试签发器模拟的 Entra 身份均覆盖 `2025-11-25` 和 `2026-07-28`。检查了翻页撤权、未知工具、扩展字段、读取中断及跨站拒绝。 | [分页与请求处理](../internal/gateway/mcp_performance_test.go)、[分页配置](../internal/config/config_test.go) |
| 并发与证书 | 刷新并发上限为 4，启动阶段只重查暂时失败的目标。取消时保留旧目录，共享连接不被清空。轮换客户端证书后新请求使用新身份。 | [并发刷新](../internal/catalog/concurrency_test.go)、[启动重查](../internal/catalog/discovery_test.go)、[证书轮换](../sdk/mtls/manager_test.go) |
| 离线部署 | Helm 默认值、Minikube 和 EKS 配置通过检查。用模拟客户端对照默认和启用 A2UI 的资源，额外验证了自定义证书名、缺少依赖和等待失败。四套 Kustomize 配置渲染通过。 | [Helm 与 Minikube 检查](../deploy/helm/check-ingress.sh) |

补充的临时测试与仓库内回归测试分开运行。并发测试让有权限和无权限两种身份混合发起列表请求和工具调用，覆盖常规 JSON、同源浏览器、分块传输、大请求及带字符集的请求。五轮共 300 个请求，只有预期的 75 个业务调用到达下游。其他临时测试核对了 70 个工具的嵌套 schema、输出 schema 和 UI 元数据，以及目录刷新中断、重试告警和操作次数。测试使用临时文件和合成数据。

根模块和 SDK 模块在工作区均通过完整竞态测试、静态检查和模块校验。审查基线内的 22 个测试包在合并副本中还通过了两轮乱序竞态测试。下列命令可在仓库根目录重跑主要检查。

```sh
(cd sdk && go test -count=1 ./catalog -run 'TestPermissionMetadata|TestReject|TestCatalogReadCannotRunTool')
go test -count=1 ./demos/orders ./demos/support ./internal/gateway -run 'TestPermissionMetadata'
go test -race -count=1 ./...
(cd sdk && go test -race -count=1 ./...)
go vet ./... && go mod verify
(cd sdk && go vet ./... && go mod verify)
go test -run '^$' -bench '^BenchmarkMCP' -benchtime=650ms -count=3 -benchmem ./internal/gateway
bash deploy/helm/check-ingress.sh
for profile in local entra trial minikube
do
  kubectl kustomize "deploy/kubernetes/v1/$profile" > /dev/null
done
openspec validate --all --strict
```

未连接真实 Entra 租户、EKS、Minikube 或生产环境。线上身份映射、证书供应、网络策略实际生效、Prometheus 抓取与扩缩容后的目标发现仍需在目标环境验收。
