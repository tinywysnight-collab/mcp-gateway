# MCP Gateway 开发指南

本指南适用于 Gateway 和所有接入的业务服务。团队在同一 Kubernetes 集群内自行维护首版。

## 文档与规格语言规范

- `docs/` 下的所有项目文档必须提供**中英文双语 HTML**（单文件默认英文，内置「English / 中文」一键切换，复用 `docs/assets/doc.css` 与 `docs/assets/doc.js`，并在 `docs/index.html` 登记导航入口）。不再在 `docs/` 下新增或维护 `.md` 文档。
- 英文文档和图示用常用词、短句，首次出现的缩写配简单解释。
- **规格文件保持纯英文**：`SPEC.md` 及 `openspec/` 下的所有 specs 与 changes 一律保持纯英文 Markdown（保留英文 OpenSpec 结构标题与 `SHALL`/`MUST` 关键字），不改为中文或 HTML。

## 每个对外方法都必须声明访问权限

新增、修改、重命名或删除 REST 操作和 MCP 工具时，同步修改处理函数的鉴权、公开的元数据和独立测试。每个方法都要让 Gateway 能够读取所需权限。权限名用稳定、非空的字符串，例如 `order.read`。

| 类型 | 唯一定位方式 | 必填字段 | 示例 |
| --- | --- | --- | --- |
| REST | 服务、HTTP 方法、路径模板 | OpenAPI 操作级 `x-permission` | `GET /orders/{orderID}` → `order.read` |
| MCP | 服务、工具名 | 每个 `tools/list` 工具对象的 `_meta["com.example/permission"]` | `get_order` → `order.read` |

- 这两个字段是团队约定。MCP 使用公司持有的反向域名前缀。示例用 `com.example`，接入时统一替换。
- 每个方法单独声明。同一路径的 GET、POST 分开检查。禁止只写在 description、路径级字段或 MCP 调用结果中。禁止用空字符串、通配符或没有含义的默认权限。
- 注册处理函数时绑定权限，实际鉴权和元数据优先复用同一个值。所有业务方法走统一注册入口，避免绕过检查。测试须能枚举完整路由表和工具表。
- 调用时按已验证身份和所需权限逐次检查。请求头、参数和客户端传来的权限名不能作为授权依据。用户请求还要验证 JWT 和资源归属。无权访问时不得调用业务处理函数。
- 元数据只描述操作要求。服务不得自行给角色或调用方授权，不能自动开放路由。读取清单的权限 `catalog.read` 只允许读取文档及列举工具所需的协议交互，不能用于 `tools/call`。按具体工具重新鉴权。

## 重试元数据

- 每个 REST 操作都在 OpenAPI 操作级公开 `x-retry`，每个 MCP 工具在 `_meta["com.example/retry"]` 公开策略。必须同时给出布尔值 `allowed` 和整数 `maxRetries`。默认值在注册时生成，对外文档必须写出实际值。
- GET 默认允许重试 3 次，首次调用不计入，可按操作关闭或调低次数。其他 HTTP 方法和 MCP 工具为 false 和 0。鉴权失败、参数错误和 429 不重试。重试沿用原请求的截止时间和 trace ID。
- 由 Gateway 负责入口转发的重试，避免多层放大。限流属于 Phase 2。首版不实现限流器。

## 独立的权限元数据测试

每个服务都必须有独立的 `TestPermissionMetadata` 或等价测试，必须能在本地运行，无需 CI、EKS 或真实凭证。测试与业务功能测试分开。新增或变更方法后，运行测试并报告结果。

1. 用生产代码的注册函数启动本地测试服务。以真实路由表、工具注册表及其鉴权绑定作为预期结果。不要手抄一份预期名单，也不要从待测的 OpenAPI 或 `tools/list` 反推预期。
2. 读实际对外的 OpenAPI 文档，遍历所有 REST 操作。用有完整目录读取权限的测试身份请求 MCP `tools/list`，遍历全部分页。业务调用无需执行。
3. 双向比较已注册与已公开的操作。漏方法、多方法、缺字段、空值、重复操作、名称不一致或权限或重试策略与处理函数绑定不一致，测试必须失败并指明方法。
4. 保留反向用例。至少覆盖缺失权限、文档漏掉方法、权限不一致、仅有目录读取权限的身份尝试访问业务操作被拒。
5. 本参考包的样例见 `sdk/catalog/metadata_test.go`。接入业务仓库时，必须使用业务服务本身的注册函数，不能把样例服务的测试结果当作业务覆盖。

```sh
(cd sdk && go test -count=1 ./catalog -run 'TestPermissionMetadata|TestReject|TestCatalogReadCannotRunTool')
go test -race ./...
```

## 配置和运行方式

- 由 Gateway 项目集中维护 `routes.yaml` 和 `permissions.yaml`。路由只挂到 Gateway。权限以只读方式挂到 Gateway 和业务服务，业务服务只执行自己的规则。没有匹配规则时拒绝访问。
- MCP 分组按 `routes.yaml` 的 `toolGroups` 和当前用户角色共同过滤。工具列表与每次实际调用都必须检查分组和授权，日志记录 `tool_group`。
- Gateway 在运行时通过 mTLS 读取已配置服务的 OpenAPI 和 MCP 工具列表。只更新内存目录。读取失败或元数据不合规时报告问题，不能生成授权。无需 CI 注册、数据库或独立权限上报接口。
- 证书、JWT 验签公钥、路由、权限各自支持热更新。挂载目录，不用 subPath。只发布已校验的新配置。更新失败记录错误并保留上次有效配置，启动无有效配置就停止。
- 各服务共用的包放在 `sdk/` 子模块中，Gateway 专用的包保留在 `internal/` 中。日志不得包含私钥、令牌、Secret 原文或用户的敏感数据。

## 实现范围

低概率场景不提前考虑，等生产环境实际出现问题后再做 bug fix。

## 可观测性与审计

- 统一使用结构化日志。stdout 每行一个 JSON 对象。固定字段为 `time`（UTC）、`level`、`service`、`log_type`、`event` 和 `msg`。属性用 snake_case。按 event 检索，msg 只供阅读。不得重复键名或拼接多行文本。耗时、状态码和重试次数用 JSON 数字。
- `service` 是写日志的服务，`target` 是被访问的目标。访问日志记录 `retry_count`，只计算首次调用之后实际发出的重试次数。

- 每次 REST 请求和每次 MCP 工具调用都要生成访问日志，包括认证失败、拒绝和下游失败。Gateway 创建 trace，内部服务在验证 mTLS 后延续同一 trace。记录直接调用方和已验证的原始用户。用户主键使用租户 ID 与用户对象 ID，用户名仅展示。
- 写清哪个应用、哪个用户、何时、通过哪个方法或工具、访问哪个服务的哪项资源。记录授权动作、规则版本、允许或拒绝、执行结果、状态码、耗时和 trace_id。授权结果与业务结果分开记录。MCP 还要核对 JSON-RPC 错误和工具结果。
- 访问日志完整保留，不跟随 trace 采样。事件日志记录启动、配置更新、证书和公钥轮换及失败。两者用 log_type 区分。指标统计请求数、时延、拒绝和失败。指标标签不得含具体用户、资源 ID 或原始 URL。
- 只记录经批准的非敏感资源标识。禁止写入令牌、请求体、工具参数和原始请求头。按 `docs/Observability.html` 接入并单独验证跨服务追踪、拒绝日志和敏感信息排除。

## API 响应

- REST 业务 JSON 按 `docs/API-Responses.html` 返回。成功使用 data 和 meta.traceId。错误使用真实 HTTP 4xx 或 5xx 和 application/problem+json，包含稳定的 code 和 traceId。204 无响应体。X-Trace-Id 与访问日志 trace_id 相同。禁止重复包装。
- MCP 遵循协商版本的官方协议。禁止使用 REST 外层格式。OpenAPI 文档保持原始结构，便于 Gateway 自动读取。
- 新接口需要覆盖成功、鉴权失败和业务错误的响应测试。
