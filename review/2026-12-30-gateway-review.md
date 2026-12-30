# MCP Gateway 第二次完整审查（2026-12-30）

审查对象是当前工作区，基线为 `36b2c94`，另有大量未提交改动：`sdk/` 已并入 `internal/`，新增了 `pkg/gwauth`、4 个 `demos/`、`internal/resilience`，以及健康检查、优雅下线和重试改造（进行中的 change：`harden-gateway-production`）。重点看安全、性能和明显的 Bug，不看代码风格和低概率场景。

## 基线

| 检查 | 结果 |
| --- | --- |
| `go vet ./...` | 通过 |
| `go test -race -count=1 ./...` | 全部通过 |
| `govulncheck ./...` | **代码可达的漏洞 17 个**，见 N7 |

审查分 6 个方向并行，逐个阅读源码：REST 入口、MCP 与目录、认证、`pkg/gwauth` 与示例服务、配置/宿主/部署、熔断与重试。能写测试复现的问题都用临时测试验证过（测试已删除），标为「实测」；其余标为「代码追踪」，表示已沿调用链核对过。

## 结论

| 级别 | 数量 | 编号 |
| --- | --- | --- |
| P1 | 2 | N1、N2 |
| P2 | 6 | N3–N8 |
| P3 | 9 | N9–N17 |

没有发现可以绕过授权的问题。逐次调用鉴权、`catalog.read` 隔离、资源 ID 校验和内部 JWT 签发都成立。主要风险在审计完整性、证书热更新、重试策略被标准库绕过，以及几处未认证就能触发的资源消耗。

## P1

### N1 · MCP JSON-RPC 批量请求：多个工具调用共用一条访问日志，并有数据竞争（实测）

- **位置**：[telemetry/http.go](../internal/telemetry/http.go#L97-L127) 每个 HTTP 请求只创建一个 `Access`；[gateway/mcp.go:335-344](../internal/gateway/mcp.go#L335-L344) 把同一个指针交给请求体里的每条 JSON-RPC 消息；[telemetry/mcp.go:63-65](../internal/telemetry/mcp.go#L63-L65) 没有拒绝批量请求。请求不带 `MCP-Protocol-Version` 时，SDK v1.9.1 按 2025-03-26 处理并接受批量，且每条调用并发执行。
- **复现**：已登录用户向 `/mcp/orders` 发一个数组，含 6 个 `get_order` 和 1 个无权的 `get_ticket`。结果：HTTP 200，**上游实际执行 6 次，访问日志只有 1 行**，内容是 `get_ticket / deny / denied / resource_id=o6`。`-race` 报告 `routes.View.Tool` 与 `telemetry` 中间件同时写 `Access`。
- **影响**：违反「每次 MCP 工具调用都要生成访问日志」。成功的业务调用会被记成拒绝，试探无权工具的请求也能被其他调用覆盖。字符串字段并发写入可能撕裂日志。一个全局并发槽可以带出多个上游调用。匿名分组也能触发。授权本身仍然逐条检查。
- **建议**：在 `g.mcp` 交给 SDK 之前检查请求体首个非空白字节，遇到 `[` 返回 400；或者把 `SupportedProtocolVersions` 限制为 2025-06-18 及以上，同时显式拒绝数组。如果要支持批量，就让每条消息有自己的 `Access` 和日志行。

### N2 · `pkg/gwauth` 服务端 mTLS 证书只在启动时加载一次（代码追踪）

- **位置**：[pkg/gwauth/gwauth.go:716-735](../pkg/gwauth/gwauth.go#L716-L735) `LoadMTLS` 返回固定的 `Certificates`/`ClientCAs`，没有 `GetConfigForClient`，也没有监听文件变化；`ServeWithDrain` 只包装一次；4 个示例服务都只在启动时调用。`Guard.Watch` 只重载权限和 JWT 公钥。Gateway 自己的 [internal/mtls/transport.go](../internal/mtls/transport.go#L27-L52) 支持热更新，业务端不支持。
- **影响**：cert-manager 续签（`duration 2160h`、`renewBefore 360h`）或轮换 CA 后，进程继续使用旧证书。Pod 不重启的话，约 15 天后旧证书过期，Gateway 到该服务的目录发现和所有调用都会失败。这违反 AGENTS.md「证书支持热更新」。业务团队会照着这个包接入，问题会扩散。
- **建议**：参考 `internal/mtls/manager.go` 在 `gwauth` 内实现可重载的证书（不能引用 `internal/`）：监听挂载目录并定时轮询，校验密钥对、证书链和有效期后用 `atomic.Pointer` 替换，通过 `GetConfigForClient` 提供；校验失败时保留上次有效的证书。

## P2

### N3 · Go 标准库在复用连接上自动重发 GET，绕过 `x-retry: allowed:false`（实测）

- **位置**：[gateway/rest.go:178](../internal/gateway/rest.go#L178) 用 `r.Body`（GET 时是 `http.NoBody`）构造转发请求，并转发 `Idempotency-Key`（[rest.go:134](../internal/gateway/rest.go#L134)）。在复用的 keep-alive 连接上，标准库 `Transport` 会对「可重放」请求（无 Body 的 GET/HEAD，或带 `Idempotency-Key` 的无 Body 请求）在请求已写出后自动重发。[retry/retry.go](../internal/retry/retry.go#L98-L106) 看不到这次重发。
- **复现**：策略为 `Policy{}`（禁止重试）。第一次请求让连接进入复用池；第二次请求时，上游读完请求后直接断开连接。结果：**上游处理函数被调用 3 次（应为 2 次）**，`retries=0`，调用方得到 200。
- **影响**：违反「绝不重试发出后的连接重置」。未声明幂等的 GET 会被执行两次，显式开启重试的 GET 会比 `maxRetries` 多发一次，`retry_count` 和重试指标都不计这次重发。现有的 `TestPostSendResetNeverRetries` 用的是新连接，所以测不到。
- **建议**：让转发请求不可重放，例如 Body 为空时传入 `io.NopCloser(eofReader)`，同时把 `GetBody` 设为 nil、`ContentLength` 设为 0；或者在 trace 里统计每次 `client.Do` 的 `WroteRequest` 次数，大于 1 时计入 `retry_count`。这样也会关掉标准库「什么都没写出」时的安全重试，需要把 `IdleConnTimeout` 设得比上游 keep-alive 短。补一个复用连接的回归测试。

### N4 · 用任意 HTTP 方法请求 `/healthz`，会产生不受限的指标标签（实测）

- **位置**：[gateway/gateway.go:355](../internal/gateway/gateway.go#L355) `a.Operation = r.Method + " " + r.URL.Path`；该分支在认证和全局限流之前执行。[telemetry.go:236-248](../internal/telemetry/telemetry.go#L236-L248) 把 `Operation` 用作请求计数、时延直方图和重试指标的标签，也用作 span 名称和日志字段。
- **复现**：未认证发送 `XYZ000 /healthz`、`XYZ001 /healthz`……，每个方法都出现在访问日志里，也作为标签出现在 `/metrics` 中。
- **影响**：无需凭据就能让 Prometheus 时序数和内存无限增长（每个值约 14 条时序），方法名最长约 1 MB。违反「指标标签不得含原始请求数据」。
- **建议**：非 GET 请求统一记为固定值，例如 `health`，原因写 `method_not_allowed`。

### N5 · Entra 验签热路径与网络刷新共用同一把锁（代码追踪）

- **位置**：每次验证令牌都会经过 `lookup` → `reportAge`，后者获取 `e.mu`（[auth/entra.go:66-76](../internal/auth/entra.go#L66-L76)）。`Reload` 在持有 `e.mu` 的情况下发出两次 HTTPS 请求（[entra.go:117-127](../internal/auth/entra.go#L117-L127)，每次超时 5 秒）。`kid` 未命中时，持锁刷新（[entra.go:186-198](../internal/auth/entra.go#L186-L198)）。
- **影响**：每 5 分钟的定时刷新期间，所有 Entra 认证请求都要排队等锁。Entra 或出口网络变慢时，每次会卡住最多约 10 秒，等待的请求会占满全局并发槽，之后的新请求返回 503。未认证客户端只需构造一个带未知 `kid`、但 `iss`/`tid`/`aud` 正确的令牌，就能每分钟触发一次持锁的网络刷新。缓存公钥本来还能用 24 小时，现在 Entra 一出问题，Gateway 也跟着不可用。
- **建议**：`reportAge` 不要加锁（`metrics` 改用 `atomic.Pointer`）；网络读取放到锁外执行，或用 `singleflight`，完成后再原子替换。

### N6 · `gwauth` 重载权限文件时校验比 Gateway 宽松（代码追踪）

- **位置**：[pkg/gwauth/gwauth.go:323-341](../pkg/gwauth/gwauth.go#L323-L341) 没有开启 `KnownFields(true)`，也不检查 `caller`/`action` 是否为空。Gateway 的 [policy.go](../internal/policy/policy.go#L88-L105) 两项都检查。
- **影响**：共享的 `permissions.yaml` 里只要有一处拼写错误（如把 `action` 写成 `acton`），Gateway 会拒绝新文件并保留旧配置，业务服务却会接受，并发布一条 `action` 为空的规则。结果是该服务拒绝 Gateway 的全部调用，Gateway 看起来却一切正常。这违反「只发布已校验的新配置」。
- **建议**：采用与 `policy.Reload` 相同的校验，包括 `KnownFields`，拒绝空值、空白和通配符；校验失败时返回错误并保留上次有效的快照。

### N7 · 依赖与构建镜像存在已知漏洞（实测）

- `govulncheck` 报告 17 个代码可达的漏洞：Go 1.27.4 标准库（`net/http`、`encoding/json`、`mime/multipart`，1.27.5 已修复）；`golang.org/x/net` v0.57.0（v0.64.0 已修复）；OpenTelemetry v1.38.0（v1.45.0 已修复）；`google.golang.org/grpc` v1.75.0（v1.83.1 已修复）。
- [Dockerfile](../deploy/kubernetes/v1/Dockerfile#L1) 使用 `golang:1.25-alpine`。Go 1.25 已停止维护，生产镜像拿不到上述标准库修复。
- **建议**：升级上述模块，镜像改为受支持的 Go 版本（1.27.x），把 `govulncheck` 加入本地验证命令。

### N8 · `gwauth` 有几条拒绝路径没有访问日志（代码追踪）

- **位置**：[mcp.go:72-88](../pkg/gwauth/mcp.go#L72-L88) 拒绝目录类方法；[mcp.go:157-170](../pkg/gwauth/mcp.go#L157-L170) 缺少请求头，或资源参数非法、缺失；[gwauth.go:545-552](../pkg/gwauth/gwauth.go#L545-L552) 中 `CatalogOnly` 的拒绝和成功读取都没有日志；`Handler()` 中未验证的对端和未匹配路由返回 404 时也不写日志。
- **影响**：AGENTS.md 要求每次 REST 请求和 MCP 调用都写访问日志，包括被拒绝的。上面这些路径上的试探和拒绝都不会留下记录。
- **建议**：增加统一的 `logDenied(reason, status)` 辅助函数，每个提前返回的分支都调用。

## P3

| 编号 | 问题 | 证据 | 建议 |
| --- | --- | --- | --- |
| N9 | 角色里配了保留权限（`catalog.read`/`metrics.read`/`auth.login`）后，这个用户的所有调用都返回 401「User token unavailable」。**实测**：权限重载成功，随后 `GET /orders/42` 返回 401。 | [policy.go:98-105](../internal/policy/policy.go#L98-L105) 不拒绝保留名；[tokens.go:133](../internal/auth/tokens.go#L133) 只要有一项不合法就拒绝整组；[rest.go:159](../internal/gateway/rest.go#L159) 把错误映射成 401 | 在 `policy.Reload` 中拒绝保留名，签发失败改返回 500 或 503 |
| N10 | 重试前没有读完 502/503 的响应体就直接关闭，导致连接被丢弃。**实测**：一次 503 加一次重试，建立了 2 条 TCP 连接，也就是多了一次 mTLS 握手。 | [retry.go:148](../internal/retry/retry.go#L148) | 关闭前读掉最多 4 KiB 剩余内容 |
| N11 | 退避期间熔断器打开时，`retry_count` 会多算 1，并白白消耗一个重试预算。 | [retry.go:86-96](../internal/retry/retry.go#L86-L96)：上一轮已经执行 `AllowRetry` 并等待，这一轮 `Allow` 失败时返回的 `count` 包含了实际没发出的那次 | 先检查熔断器，再扣预算；被拒时返回上一次的响应 |
| N12 | PEM 公钥文件只读取第一个块，内部签名密钥轮换时无法让新旧公钥同时生效。 | [gwauth.go:881](../pkg/gwauth/gwauth.go#L881) | 读取所有 `PUBLIC KEY` 块，或在文档中要求轮换时使用 JWKS |
| N13 | OAuth 的 state 和 consent Cookie 名称固定。同一浏览器同时进行两个登录流程时，后一个会覆盖前一个，第一个流程固定失败。 | [oauth.go:151-152](../internal/gateway/oauth.go#L151-L152) | 按流程区分 Cookie 名称，例如 `__Host-mcp-state-<hash(state) 前缀>` |
| N14 | A2UI 的 `topologySpreadConstraints` 选择器写成了 `gateway` 标签，A2UI 副本没有被打散。 | [deployments.yaml:237-249](../deploy/helm/mcp-gateway/templates/deployments.yaml#L237-L249) | 改为 `app.kubernetes.io/name: a2ui` |
| N15 | `gwauth` 的 `http.Server` 没有设置 `ErrorLog`。`tcpSocket` 探针每次都会让 stderr 多出一行纯文本 TLS 握手错误；`/readyz` 需要客户端证书，kubelet 访问不到，下线时的 503 也就不起作用。 | [gwauth.go:774](../pkg/gwauth/gwauth.go#L774)；示例服务的探针模板 | 丢弃日志或桥接到 slog；探针改为 `httpGet` 并使用单独端口 |
| N16 | 优雅关闭超时会被记录为 `startup_failed`，进程以退出码 1 退出，滚动发布时会误报。 | [host.go:128-133](../internal/host/host.go#L128-L133)、[host.go:144-146](../internal/host/host.go#L144-L146) | 单独记录 `shutdown_timeout`，不当作启动失败 |
| N17 | MCP handler 缓存未命中时没有 `singleflight`。目录或路由一变，在途请求会各自重建同一个 Server（工具数 × 并发数）。 | [mcp.go:147-328](../internal/gateway/mcp.go#L147-L328) | 用 `singleflight.Group` 按缓存键合并重建 |

## 复核后不纳入

- **`jwtkeys` 文件源 30 分钟过期**：上一轮已明确设计为「验签缓存过期返回 503、不签发令牌」，且只影响开发用的本地模式。
- **kustomize/EKS `trustedProxyHops: 1`**：是否正确取决于前面有没有 ALB 等反向代理，属于环境配置。该值只用于日志，不参与授权。
- **集群级 CA 加 SAN 身份**：属于纵深防御，前提是攻击者已能在集群内创建 cert-manager `Certificate`。
- 还有几项影响较小或依赖未确认的外部默认值，本轮不处理：路由地址变更后旧的上游 MCP 会话不会关闭；有状态上游的会话会挂在调用方上下文上；Traefik 与 Gateway 空闲超时都是 90 秒；`gwauth` 方法不匹配时返回 404 而不是 405；注册时没有拦截非法元数据；坏配置文件每 250 毫秒重复报错一次。

## 已核对且成立

- REST：认证顺序；点段、`//` 和 `%2F` 都在 `resource()` 里被拒绝；上游地址只取自配置；出站请求头走白名单；响应头剥离逐跳头和安全敏感头；3xx 和不安全的 `Location` 转成 502；204/304 不带响应体；`X-Trace-Id` 与访问日志一致。
- MCP：`tools/list` 按工具分组和角色过滤；每次 `tools/call` 都按当前请求的视图重新鉴权；缓存键包含路由代数、目录代数和授权指纹，没有跨用户泄露；`resources/read` 逐次检查权限；上游共享会话只在 `tools/call`/`resources/read` 上附带当次令牌。
- 认证：Entra 只接受 RS256，校验 `iss`/`tid`/`aud`/`ver`/时间；OAuth 强制 PKCE S256，`redirect_uri` 精确匹配，sealed state 用 AES-GCM 并带类型前缀；本地模式必须设置 `MCP_GATEWAY_LOCAL_AUTH=development`；内部 JWT 有效期 1 分钟，限定单一 audience，排除保留权限。
- 熔断/重试：只重试显式开启的无 Body GET；502/503 和发送前失败才重试；504、429、读超时不重试；全抖动退避；遵循 `Retry-After` 且受截止时间约束；半开状态不会卡死；信号量释放幂等，没有泄漏。
- 部署：不使用 `subPath`；非 root、只读根文件系统；NetworkPolicy 只放行必要来源；优雅下线的总时长在 `terminationGracePeriodSeconds` 之内；EKS 加本地模式在渲染时直接失败。
- `pkg/gwauth` 和 `demos/` 都没有引用 `internal/`。
