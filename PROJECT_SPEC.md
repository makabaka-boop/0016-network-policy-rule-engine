# 网络访问策略规则引擎 — 项目文档

## 1. 业务目标与真实使用者

本系统为纯 API 后端服务，面向网络安全与运维工程师，提供网络访问控制规则的统一录入、匹配、审计能力。真实使用场景：

- 运维工程师在变更防火墙/ACL 前，将候选规则录入系统，检测其与存量规则是否冲突或被遮蔽。
- 安全工程师对已捕获的网络流样本（源/目的 IP、端口、协议）调用评估接口，获得“放行/拒绝”决策及命中规则依据。
- 审计人员查询决策历史与规则变更记录，满足变更可追溯要求。

服务不提供前端页面，所有能力通过 HTTP JSON API 暴露，默认监听 `8080` 端口。

## 2. 核心业务闭环

```
录入/导入规则 → 校验 CIDR、端口区间、协议、优先级唯一性
    → 冲突检测（重叠网段+端口+协议但动作不同）
    → 遮蔽检测（高优先级规则使低优先级规则完全不可达）
    → 规则落库并记录变更留痕
    → 网络流评估：按优先级升序 + 最长前缀匹配选择命中规则
    → 返回放行/拒绝决策、命中规则 ID、匹配依据
    → 决策落库留痕
```

闭环保证规则变更前可预判风险，变更后所有决策均可追溯到具体规则版本。

## 3. 实体字段和关系

### 3.1 Rule（访问控制规则）

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| id | UUID | PK | 规则唯一标识 |
| source_cidr | CIDR 字符串 | 合法 IPv4/IPv6 CIDR | 源网段 |
| dest_cidr | CIDR 字符串 | 合法 IPv4/IPv6 CIDR | 目的网段 |
| protocol | 枚举 | TCP/UDP/ICMP/ANY | 协议 |
| port_start | int | 0-65535，且 <= port_end | 起始端口；ICMP/ANY 时为 0 |
| port_end | int | 0-65535 | 结束端口；ICMP/ANY 时为 65535 |
| action | 枚举 | ALLOW/DENY | 动作 |
| priority | int | 全局唯一，1-65535 | 优先级，数值越小越优先 |
| status | 枚举 | ACTIVE/DISABLED | 规则状态 |
| created_at | timestamptz | 默认 now() | 创建时间 |
| updated_at | timestamptz | 自动更新 | 更新时间 |

### 3.2 RuleVersion（规则变更留痕）

| 字段 | 类型 | 说明 |
|---|---|---|
| id | UUID PK | 版本记录 ID |
| rule_id | UUID FK→Rule.id | 关联规则 |
| change_type | 枚举 CREATE/UPDATE/DELETE | 变更类型 |
| before_json | JSONB | 变更前规则快照 |
| after_json | JSONB | 变更后规则快照 |
| operator | string | 操作人标识 |
| created_at | timestamptz | 变更时间 |

### 3.3 FlowEvaluation（决策历史）

| 字段 | 类型 | 说明 |
|---|---|---|
| id | UUID PK | 决策记录 ID |
| source_ip | string | 源 IP |
| dest_ip | string | 目的 IP |
| protocol | 枚举 | 协议 |
| source_port | int | 源端口 |
| dest_port | int | 目的端口 |
| decision | 枚举 ALLOW/DENY | 决策结果 |
| matched_rule_id | UUID FK→Rule.id 可空 | 命中规则 |
| match_reason | string | 匹配说明（最长前缀/优先级等） |
| evaluated_at | timestamptz | 评估时间 |

### 3.4 ConflictReport（冲突检测结果）

| 字段 | 类型 | 说明 |
|---|---|---|
| id | UUID PK | 报告 ID |
| rule_a_id | UUID FK→Rule.id | 冲突规则 A |
| rule_b_id | UUID FK→Rule.id | 冲突规则 B |
| conflict_type | 枚举 CONFLICT/SHADOW | 冲突或遮蔽 |
| detail | string | 冲突描述 |
| created_at | timestamptz | 检测时间 |

关系：Rule 1—N RuleVersion；Rule 1—N FlowEvaluation（命中规则）；ConflictReport 多对多引用 Rule。

## 4. 状态流转与约束

- Rule.status：`ACTIVE` ↔ `DISABLED`。DISABLED 规则不参与评估与冲突检测，但保留历史。
- Rule 优先级唯一：同一时刻不允许两个 ACTIVE 规则拥有相同 priority。创建或更新时校验。
- 端口区间：`port_start <= port_end`；protocol 为 ICMP/ANY 时区间必须为 `0-65535`。
- CIDR 必须合法；IP 版本一致性：源/目的 CIDR 必须同为 IPv4 或同为 IPv6。
- 评估匹配顺序：先筛 status=ACTIVE；再按 priority 升序；同优先级不存在；网络前缀命中即候选，选择最长前缀；若最长前缀相同但动作不同，标记为冲突并在决策中返回 `conflict_detected=true`，决策取优先级更高者。
- 冲突检测触发时机：创建/更新规则后自动执行；也可通过 API 手动触发全量检测。

## 5. API 输入输出和错误语义

### 5.1 新增规则
- **POST /v1/rules**
- 输入：`{"source_cidr":"10.0.0.0/24","dest_cidr":"192.168.1.0/25","protocol":"TCP","port_start":80,"port_end":443,"action":"ALLOW","priority":100}`
- 输出 201：`{"id":"uuid","status":"ACTIVE",...}`
- 错误：400 非法 CIDR/端口/协议/优先级；409 优先级冲突；409 规则冲突或遮蔽（可返回冲突报告 ID）。

### 5.2 查询规则
- **GET /v1/rules?source_cidr=&dest_cidr=&protocol=&action=&priority=&page=&size=**
- 输出 200：分页列表，包含总数。
- **GET /v1/rules/{id}**
- 输出 200：规则详情；404 不存在。

### 5.3 冲突检测
- **POST /v1/conflicts/check**
- 输入：可空；或指定 `{"rule_ids":["uuid1","uuid2"]}` 检测指定规则间冲突。
- 输出 200：`{"conflicts":[{"rule_a_id":"...","rule_b_id":"...","type":"CONFLICT","detail":"..."}],"shadows":[...]}`
- 错误：400 请求参数非法。

### 5.4 评估网络流
- **POST /v1/evaluate**
- 输入：`{"source_ip":"10.0.0.10","dest_ip":"192.168.1.20","protocol":"TCP","source_port":12345,"dest_port":443}`
- 输出 200：`{"decision":"ALLOW","matched_rule_id":"uuid","match_reason":"longest_prefix_match source=10.0.0.0/24 dest=192.168.1.0/25 priority=100","conflict_detected":false}`
- 错误：400 非法 IP/协议/端口；422 无匹配规则（可返回默认拒绝策略）。

### 5.5 决策历史
- **GET /v1/evaluations?source_ip=&dest_ip=&decision=&limit=&offset=**
- 输出 200：分页决策记录。

### 5.6 健康检查
- **GET /healthz**
- 输出 200：`{"status":"ok","database":"connected"}`；数据库异常时 503。

通用错误格式：`{"error":{"code":"INVALID_CIDR","message":"...","request_id":"uuid"}}`。

## 6. 持久化与变更留存

- 数据库：PostgreSQL 14+。连接参数由环境变量 `DATABASE_URL` 指定。
- 迁移：使用 SQL 迁移文件（`migrations/`），启动时自动执行。
- 规则变更：每次 CREATE/UPDATE/DELETE 开启事务，在 `RuleVersion` 写入前后快照。
- 评估决策：每次 `/v1/evaluate` 调用写入 `FlowEvaluation`。
- 冲突报告：每次检测结果持久化到 `ConflictReport`，保留历史。

## 7. 模块边界

- `cmd/server/`：启动入口，加载配置、连接数据库、注册路由。
- `internal/api/`：HTTP 处理器，请求解析、参数校验、响应格式化。
- `internal/service/`：业务服务层，规则管理、评估引擎、冲突检测算法、审计查询。
- `internal/engine/`：纯函数匹配引擎，包含 CIDR 前缀匹配、端口区间匹配、优先级排序。
- `internal/repository/`：数据访问层，所有 SQL 操作。
- `internal/model/`：实体定义与 DTO。
- `internal/config/`：环境变量与配置结构。
- `internal/middleware/`：请求 ID、日志、Recovery、CORS（如需）。

禁止跨层直接访问：API 不碰 SQL，Repository 不碰 HTTP，Engine 不依赖数据库。

## 8. 关键测试

- 单元测试（`internal/engine`）：
  - CIDR 最长前缀匹配正确性（`10.0.0.0/8` 与 `10.0.0.0/24` 同命中时取 /24）。
  - 端口区间匹配边界（含闭区间起始、结束、区间重叠）。
  - 优先级判定：优先级数值小者先命中。
  - 协议过滤：ANY 协议匹配 TCP/UDP/ICMP。
- 冲突检测测试：
  - 两条规则源/目的网段重叠、协议相同、动作不同 → 返回 CONFLICT。
  - 高优先级规则完全覆盖低优先级规则 → 返回 SHADOW。
- API 集成测试：
  - 非法 CIDR 返回 400。
  - 优先级重复返回 409。
  - 评估无匹配规则返回 422。
  - `/healthz` 返回 200。

## 9. 启动冒烟

`scripts/smoke_test.sh` 流程：

1. 启动服务（`go run ./cmd/server` 或编译产物）。
2. 等待 `/healthz` 返回 200。
3. 断言健康检查响应含 `"status":"ok"`。
4. 创建一条测试规则。
5. 调用 `/v1/evaluate` 断言返回 200 且 decision 正确。
6. 使用 `trap` 清理进程与临时数据库数据。

## 10. 验收场景

- 场景 A：录入两条重叠但动作不同的规则 → 创建第二条返回冲突提示；查询冲突检测接口能看到 CONFLICT 记录。
- 场景 B：`10.0.0.0/8` 优先级 100，`10.0.0.0/24` 优先级 200，评估 `10.0.0.5` 流量 → 命中 /24 规则。
- 场景 C：规则变更（DISABLED→ACTIVE）→ RuleVersion 新增记录展示前后快照。
- 场景 D：决策历史查询可搜索特定源 IP 的评估记录。
- 场景 E：`/healthz` 在数据库断开时返回 503。

## 11. 演进计划

### 初始核心版本（目标规模）

**代码量**：约 1600～2200 行非测试 Go 有效代码，18～24 个生产 .go 文件。

覆盖模块：

- 配置加载、启动入口、健康检查。
- Rule 基础 CRUD（新增、查询，不含复杂更新递归冲突）。
- 规则校验：CIDR、端口、协议、优先级唯一性。
- 基础冲突检测：重叠判断（源/目的/协议/端口区间），不包含完整遮蔽计算。
- 评估引擎：最长前缀匹配 + 优先级排序 + 默认拒绝。
- 决策历史与规则版本留痕的完整落库。
- 基础错误语义与 HTTP 包装。

此时系统完整可运行，能覆盖核心闭环的最小可用版本，但不实现高级遮蔽分析、规则更新端点和分页查询等非关键能力。

### 第一次业务扩写（目标规模）

**代码量**：约 2600～3800 行非测试 Go 有效代码，28～40 个生产 .go 文件。

新增真实业务能力（不凑行数，均被 API 真实调用）：

- 规则更新/删除端点（带规则版本快照与级联审计）。
- 完整遮蔽检测：计算某规则是否被多条更优先级规则联合覆盖。
- 手动触发全量冲突检测 API，后台任务异步执行检测并落库。
- 规则模拟导入（批量校验 + 草案冲突预览）。
- 网络流批量评估（一次请求提交多条流描述）。
- 决策历史统计接口（按时间/协议/动作聚合）。
- 规则版本回滚：基于 RuleVersion 快照恢复旧规则。
- 可观测性增强：请求 ID 中间件、结构化日志、指标（Prometheus /metrics）。

每个功能独立成模块文件，不复制实现，不出现死代码。全部 API、服务、后台任务均在主要路径被执行。

**实现状态（已完成）**：

| 能力 | 状态 | 说明 |
|---|---|---|
| 规则更新/删除端点 | ✅ | `PUT/DELETE /v1/rules/{id}`，写入 RuleVersion 前后快照 |
| 联合遮蔽检测 | ✅ | `engine.UnionShadow` 按维度做区间并集覆盖 |
| 手动全量冲突检测 API | ✅ | `POST /v1/conflicts/run` 复用后台 runner |
| 后台异步冲突检测 | ✅ | `service.ConflictTaskRunner` 定时执行并落库 |
| 规则模拟导入 | ✅ | `POST /v1/rules/import` 批量校验 + 草案冲突预览 |
| 网络流批量评估 | ✅ | `POST /v1/evaluate/batch` 单事务持久化 |
| 决策历史统计 | ✅ | `GET /v1/evaluations/stats` 按协议/动作/小时聚合 |
| 规则版本回滚 | ✅ | `POST /v1/rules/{id}/rollback` 从快照恢复 |
| 可观测性 | ✅ | 请求 ID、结构化 JSON 日志、`/metrics` Prometheus 端点 |

**总体规模约束**：两个阶段均不包含前端、测试、vendor、空行和纯注释；所有行数统计仅针对非测试生产 .go 文件有效代码。

代码质量与规模约束：不得用重复代码、死代码、空实现、无调用模块或无意义包装凑行数；每个生产文件、类型和函数都必须服务于文档中的真实业务路径，并由 API、业务服务、后台任务或启动流程实际使用。

本阶段已全部实现并完成冒烟覆盖，进入交付规模。
