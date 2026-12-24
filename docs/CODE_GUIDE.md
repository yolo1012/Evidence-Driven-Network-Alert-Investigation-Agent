# 项目代码导读

> 对应版本：`0.7.0`
> 适用环境：Conda `NetMonitor`
> 阅读目标：理解当前后端的分层、数据流、关键实现、扩展方式与已知边界。

## 1. 先用一句话理解这个项目

这是一个**网络告警调查后端**，不是“收到一条告警后调用一次模型”的简单分类器。

系统把流量检测产生的多条 Event 聚合为 Incident，把调查任务写入持久化队列，
Worker 再启动一个可以主动调用只读工具的 Agent。Agent 收集证据后给出结构化结论，
系统还会经过独立 Verifier 和确定性 Policy Gate，最后保存研判结果、证据引用、
执行 Trace 和人工反馈。

最重要的五个领域对象：

| 对象 | 含义 | 从哪里来 |
|---|---|---|
| Event | 某条规则检测到的单个网络事件 | Flood、Replay、Sensitive 检测器 |
| Incident | 时间和目的端相关的一组 Event | `IncidentService` 聚合 |
| Job | 待执行的异步调查任务 | `JobQueue.enqueue` |
| Investigation | 一次完整 Agent 调查及最终结论 | `InvestigationWorkflow` |
| Evidence | 带稳定引用和哈希的调查证据 | 基线数据和只读工具注册 |

此外还有两个辅助对象：

- `Trace`：一次调查中的模型调用、工具调用和复核记录。
- `Feedback`：人工对调查结果的确认、误报标记或补充意见。

## 2. 总体架构

```mermaid
flowchart TD
    A["PCAP / Windows 实时抓包"] --> B["parsing：协议与 PCAP 解析"]
    B --> C["DetectionEngine"]
    C --> D["Event"]
    D --> E["IncidentService：关联聚合"]
    E --> F["SQLite：Events / Incidents"]
    E --> G["JobQueue：写入 investigate_incident 任务"]

    H["CLI worker / FastAPI 外部 Worker"] --> I["JobWorker"]
    G --> I
    I --> J["InvestigationWorkflow"]

    J --> K["Investigation Agent"]
    K --> L["ToolRegistry：只读工具"]
    L --> M["Event / Incident / Asset / History"]
    L --> N["KnowledgeService：Runbook / 案件"]
    L --> O["EvidenceService"]

    K --> P["InvestigationVerdict 校验"]
    P --> Q["Verifier 独立复核"]
    Q -->|repair| R["最多一次修复"]
    R --> Q
    Q --> S["PolicyGate 确定性策略"]
    S --> T["SQLite：Investigation / Trace"]

    T --> U["FastAPI / CLI 查询"]
    V["人工反馈"] --> W["Feedback"]
    W --> N
```

项目的关键设计是**把事实、调查决策、结论复核和策略执行拆开**：

- 事实来自数据库、资产文件和流量事件，不依赖模型记忆。
- Agent 决定调查步骤，但只能调用受控的只读工具。
- Verifier 检查结论是否被证据支持。
- Policy Gate 不信任模型自行声明的审批状态，而是按代码规则重新判断。
- Worker 是异步执行者，API 和 CLI 是任务生产者或查询者。

## 3. 代码目录怎么读

```text
traffic_monitor/
├─ api/              FastAPI 路由和依赖注入
├─ agent/            LLM 客户端、Tool Calling、Verifier、Policy、Workflow
├─ capture/          PCAP 文件源与 Windows Scapy/Npcap 实时源
├─ detection/        流表、泛洪、重放、敏感信息检测
├─ domain/           Pydantic 领域契约
├─ evaluation/       Smoke Eval
├─ jobs/             持久化队列与 Worker
├─ parsing/          PCAP/PCAPNG、Ethernet、IP、TCP/UDP/ICMP 解析
├─ services/         Ingestion、Incident、Evidence、Knowledge、Trace
├─ storage/          SQLAlchemy ORM、Database、Serializer
├─ cli.py            命令行入口
├─ config.py         JSON 配置与 .env 覆盖
├─ container.py      统一组合根 Application
└─ models.py         检测层数据类 Packet / Event

config/              基础配置、资产、Runbook、敏感词字典
migrations/          Alembic 迁移
evals/               Smoke Case 配置
tests/               单元、API、队列、Workflow 和评测测试
frontend/            由 FastAPI 同源托管的原生演示页
```

建议按下面顺序阅读代码：

```text
config.py
  -> container.py
  -> cli.py / api/app.py
  -> services/ingestion.py
  -> services/incidents.py
  -> jobs/queue.py + jobs/worker.py
  -> agent/workflow.py
  -> agent/tools.py
  -> agent/verifier.py + agent/policy.py
  -> storage/orm.py
  -> frontend/static/app.js
```

这条路线对应一条真实请求的主链路，比从检测器细节开始更容易建立整体认知。

## 4. 配置如何加载

相关文件：

- `traffic_monitor/config.py`
- `config/config.json`
- `.env`
- `.env.example`

系统把配置分成两类。

### 4.1 与供应商无关的运行参数

放在 `config/config.json`：

- 数据库和告警文件路径。
- 检测阈值与冷却时间。
- Incident 聚合窗口。
- Job 租约、轮询和最大重试次数。
- Agent 最大步数、工具结果长度、Verifier 开关。
- FastAPI 监听地址和上传大小。
- 数据库可通过 `DATABASE_URL` 切换 PostgreSQL，未设置时使用 SQLite 文件。

### 4.2 模型供应商参数

放在 `.env`：

```dotenv
LLM_API_KEY=...
LLM_API_BASE=https://api.deepseek.com
LLM_MODEL=deepseek-flash
LLM_MAX_TOKENS=4096
LLM_DISABLE_REASONING=true
```

`load_config()` 会：

1. 读取 JSON。
2. 使用 `python-dotenv` 加载项目根目录 `.env`。
3. 用环境变量覆盖 `LLM_API_BASE`、`LLM_MODEL`、`LLM_MAX_TOKENS` 等字段。
4. 将配置中的相对路径解析成绝对路径。

已经存在的系统/终端环境变量优先于 `.env`，不会被覆盖。

`LLM_DISABLE_REASONING=true` 会生成：

```json
{
  "extra_body": {
    "thinking": {
      "type": "disabled"
    }
  }
}
```

`LlmClient` 会把 `extra_body` 合并到模型请求体，用于关闭 DeepSeek 兼容模型的推理。

## 5. Application：统一组合根

核心文件是 `traffic_monitor/container.py`。

`Application` 不是业务 Service，而是组装所有组件的入口：

```python
class Application:
    config
    database
    incidents
    evidence
    jobs
    trace
    knowledge
    ingestion
    client
    workflow
```

初始化顺序：

```text
Config
  -> Database
  -> IncidentService
  -> EvidenceService
  -> JobQueue
  -> TraceWriter
  -> KnowledgeService
  -> IngestionService
  -> LlmClient
  -> InvestigationWorkflow
```

如果 `config.llm.enabled=false`，不会创建 `LlmClient` 和
`InvestigationWorkflow`，所以 `--no-llm` 模式可以在没有模型配置时工作。

CLI、FastAPI 和 Worker 共用这个组合根，避免出现三套不同的依赖和数据库连接方式。

## 6. 数据模型与数据库

相关文件：

- `traffic_monitor/storage/orm.py`
- `traffic_monitor/storage/database.py`
- `traffic_monitor/storage/serializers.py`
- `migrations/`

### 6.1 数据表关系

```mermaid
erDiagram
    EVENTS ||--o{ INCIDENT_EVENTS : belongs_to
    INCIDENTS ||--o{ INCIDENT_EVENTS : contains
    INCIDENTS ||--o{ INVESTIGATIONS : investigated_by
    INCIDENTS ||--o{ EVIDENCE_ITEMS : owns
    INVESTIGATIONS ||--o{ EVIDENCE_ITEMS : cites
    INVESTIGATIONS ||--o{ TRACES : records
    INVESTIGATIONS ||--o{ FEEDBACK : reviewed_by
    JOBS }o--|| INCIDENTS : payload_reference
```

### 6.2 主要表

`events`

- 保存规则检测事件。
- 包含五元组、协议、包数、字节数、pps、bps、时间、严重度。
- `extra` 是 JSON，保存各检测器的特征字段。

`incidents`

- 保存聚合后的调查对象。
- 主关联字段是 `correlation_key`。
- 保存 `attack_types`、`src_ips`、`dst_ips`、总包数、时间范围和严重度。

`incident_events`

- Incident 与 Event 的多对多关联表。
- `position` 用于保留事件时间线顺序。

`jobs`

- 持久化任务表。
- 保存任务类型、payload、幂等键、租约归属、过期时间、单调 `lease_version`、
  重试次数、结果和错误。

`evidence_items`

- 证据注册表。
- 主键是模型最终引用的 `ref`。
- 保存来源、内容摘要、SHA-256、可信级别和所属 Investigation。

`investigations`

- 保存最终结论、证据引用、Verifier 决策、Policy 检查结果、Token 和耗时。

`traces`

- 保存模型调用和工具调用的执行轨迹。

`feedback`

- 保存人工反馈。
- 只有 `label=confirmed` 且 Investigation 已完成的案件会进入相似案件检索。

### 6.3 SQLAlchemy 会话

`Database` 是数据库生命周期封装：

```python
with database.session() as session:
    session.add(row)
    session.flush()
```

进入时创建 Session，正常退出自动 commit，异常自动 rollback，最后 close。

SQLite 启用了：

- `WAL`
- `foreign_keys=ON`
- `synchronous=NORMAL`

默认数据库是 `data/traffic_agent.db`，与旧版 `data/traffic.db` 隔离。

### 6.4 Alembic

正式迁移入口：

```powershell
python -m traffic_monitor migrate
```

`migrations/env.py` 会读取当前项目配置的数据库路径，并设置：

- `target_metadata = Base.metadata`
- 在线迁移
- `compare_type=True`
- `render_as_batch=True`

`Application.__init__` 为了本地快速运行还会执行 `create_all()`，但结构演进应以 Alembic
迁移版本为准。

## 7. PCAP 如何变成 Event

相关文件：

- `capture/`
- `parsing/`
- `detection/`
- `services/ingestion.py`

入口是 `IngestionService.ingest_pcap()`：

```text
读取 PCAP
  -> read_packets() 得到 Packet
  -> DetectionEngine.process(packet)
  -> 得到 0 到多个 Event
  -> ingest_events()
```

`DetectionEngine` 当前组合三类检测器：

1. `FloodDetector`
   - 按目的 IP、目的端口、协议和攻击子类型维护滑动窗口。
   - 支持 SYN Flood、UDP Flood、ICMP Flood。
2. `SensitiveDetector`
   - 从字典加载 `literal`、`keyword`、`regex` 规则。
   - 告警保存规则名、命中数量和 payload SHA-256，不保存命中原文。
3. `ReplayDetector`
   - TCP 序号异常回退。
   - TCP 时间戳回退和速率异常。
   - TCP/UDP 重复载荷。
   - TCP 跨连接指纹匹配。

检测完成后，`IngestionService.ingest_events()` 对每个 Event 调用
`IncidentService.correlate_event()`。

## 8. Event 如何聚合成 Incident

核心文件是 `traffic_monitor/services/incidents.py`。

当前聚合条件：

1. 攻击大类相同，例如都属于 `Flood`。
2. 目的 IP 相同。
3. 时间窗口相交或间隔不超过 `incident.window_seconds`。
4. 最多向前检查该类别最近的 100 个 Incident，避免无界扫描。

找到候选 Incident 后：

- 写入或更新 Event。
- 在 `incident_events` 建立关联。
- 重新计算 Incident 的：
  - 攻击子类型
  - 源 IP 和目的 IP 集合
  - 协议集合
  - 总包数、总字节数
  - 最低严重度
  - 首末时间

如果没有匹配项，就用
`category + dst_ip + event_id` 构建 correlation key，再生成稳定 Incident ID。

在演示 PCAP 中：

```text
11 个 Event -> 8 个 Incident
```

其中两个 Flood Event 因为目的 IP 和时间接近被合成一个 Incident；敏感信息事件也会按同一
目的端聚合。

## 9. 持久化 Job 队列是怎么实现的

相关文件：

- `traffic_monitor/jobs/queue.py`
- `traffic_monitor/jobs/worker.py`

### 9.1 状态机

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> running: claim
    running --> succeeded: complete
    running --> retrying: fail / lease expired
    retrying --> running: claim after available_at
    running --> dead_letter: attempts >= max_attempts
```

### 9.2 幂等

自动调查的幂等键是：

```text
investigate:{incident_id}
```

同一 Incident 重复入库时，`enqueue()` 返回已有 Job，不会重复创建调查任务。

API 手工调查使用：

```text
manual-investigate:{incident_id}:{当前分钟}
```

它允许人工重新调查，同时避免一分钟内连续点击创建多个重复任务。

### 9.3 租约与恢复

`claim(worker_id)` 会：

1. 找回已经过期但仍处于 `running` 的任务，改成 `retrying`。
2. PostgreSQL 使用 `SELECT ... FOR UPDATE SKIP LOCKED LIMIT 1` 锁定一条待处理任务；
   SQLite 使用单条 `UPDATE ... RETURNING`。
3. 增加 attempts 和 `lease_version`，写入 lease_owner、lease_expires_at 和 heartbeat_at。
4. 正常完成、失败和心跳都会校验 lease_owner + lease_version + 租约是否仍未过期。

Worker 执行 Handler 时会启动后台心跳线程，周期性延长租约。
`worker --concurrency N` 使用线程池并发领取多个 Job，每个执行线程拥有独立 worker_id。
`lease_version` 充当 Fencing Token：旧 Worker 在租约过期后恢复，其写入会被拒绝，
Investigation 会标记为 `abandoned`。

任务失败时：

```text
attempts < max_attempts -> retrying + 退避时间
attempts >= max_attempts -> dead_letter
```

当前退避是：

```python
min(300.0, 2.0 ** attempts)
```

### 9.4 Handler 注册

`Application.build_worker()` 注册：

```python
{
    "investigate_incident": handler
}
```

Handler 从 Job payload 取出 `incident_id`，调用
`Application.investigate_incident()`，主要返回 `investigation_id`。

## 10. Investigation Agent 的完整执行流程

核心文件：

- `traffic_monitor/agent/workflow.py`
- `traffic_monitor/agent/tools.py`
- `traffic_monitor/agent/client.py`
- `traffic_monitor/agent/prompts.py`

### 10.1 时序

```mermaid
sequenceDiagram
    participant W as Worker
    participant F as InvestigationWorkflow
    participant M as LLM API
    participant T as ToolRegistry
    participant E as EvidenceService
    participant V as Verifier
    participant P as PolicyGate

    W->>F: investigate(incident_id)
    F->>E: 注册 Incident / Event 基线证据
    F->>M: system + incident summary + tools
    loop 最多 max_turns 次模型调用、max_tool_calls 次工具调用
        M-->>F: tool_calls 或最终 JSON
        alt tool_calls
            F->>T: 校验并执行只读工具
            T->>E: 注册 ref / SHA-256
            T-->>F: 工具结果 + refs
            F->>M: role=tool 观察结果
        else final JSON
            F->>F: Pydantic 校验 + evidence ref 校验
        end
    end
    F->>V: 提交 Incident、Verdict 和所引证据
    V->>M: 独立复核
    M-->>V: pass / repair / needs_review
    opt repair
        F->>M: 根据 issues 修正一次
        F->>V: 再复核
    end
    F->>P: 应用确定性策略
    F->>F: 写入 Investigation
```

### 10.2 初始上下文

系统不会一开始就把所有数据库内容塞给模型。初始 User Prompt 包含 Incident 摘要
和最多 20 条 Event 的关键统计与 ref：

- Incident ID
- title
- primary category
- Event 数量
- 包数
- 严重度
- 目的 IP 和协议
- 每条 Event 的 ref、源/目的端点、包数、pps 和严重度

历史、资产、详细流特征、证据图、Runbook 和案件信息仍由模型调用工具获取。

### 10.3 工具预算与重复调用

当前拆分为两个参数：

- `max_turns`：最大模型轮数，默认 5。
- `max_tool_calls`：最大工具调用次数，默认 4。

工作流用：

```text
tool_calls_used
seen_tool_calls
```

控制预算：

- 超出工具预算的结果会返回错误，下一轮不再提供 tools。
- 工具名和规范 JSON 参数构成 fingerprint。
- 相同 fingerprint 再次出现时直接返回 `duplicate tool call suppressed`。

单个工具结果最多保留 `max_tool_result_chars`，避免一个查询占满上下文。

### 10.4 工具如何注册证据

`ToolRegistry.execute()` 负责：

1. 从 `TOOL_SCHEMAS` 查找 Pydantic 参数模型。
2. 校验模型给出的参数。
3. 调用对应 `_tool_xxx()`。
4. 将工具调用写入 Trace。
5. 工具内部通过 EvidenceService 注册 ref。

示例：

```text
incident:INC-...
event:EVT-...
history:EVT-...
asset:10.0.0.10
flow:EVT-...
kb:runbook:ab12cd34
case:INV-...
graph:INC-...
```

EvidenceService 把内容序列化成文本并计算 SHA-256。它不执行命令，也不修改 Event 或
Incident。

### 10.5 八个只读工具

| 工具 | 用途 | 证据类型 |
|---|---|---|
| `get_incident` | 获取当前 Incident 概要 | `incident:` |
| `list_incident_events` | 获取 Incident 全部 Event | `event:` |
| `search_related_events` | 按 IP 和时间范围找历史 Event | `history:` |
| `get_asset` | 查询资产角色、负责人和重要度 | `asset:` |
| `get_flow_features` | 查询某个 Event 的流统计和检测特征 | `flow:` |
| `get_incident_graph` | 获取有界 Incident Evidence Graph | `graph:` |
| `search_runbooks` | 检索研判手册章节 | `kb:runbook:` |
| `search_similar_cases` | 检索人工确认案件 | `case:` |

`get_incident` 和 `list_incident_events` 被限制在当前 Incident 范围，模型不能借这两个
工具读取其他 Incident。

### 10.6 最终输出校验

最终回答必须通过三层检查：

1. JSON 与 Claim 结构：

```python
InvestigationVerdict.model_validate(candidate)
```

每条 `findings` 现在是：

```json
{"text": "具体结论", "evidence_refs": ["event:EVT-..."]}
```

`InvestigationVerdict` 使用 Pydantic，字段和枚举值都在
`traffic_monitor/domain/schemas.py` 中定义。

2. Evidence ref 校验：

```text
每个 evidence_ref 必须已经注册，或存在于 evidence_items
```

3. 确定性事实校验：

`DeterministicFactChecker` 在调用 LLM Verifier 前检查：

- Claim 至少有一个有效证据。
- Claim 中 IP、端口、包数、pps、bps、字节数等直接事实能在所引证据中找到。
- 历史统计声明必须引用 `history:` 或 `case:`。
- 引用 `known=false` 资产时不能编造名称、负责人或业务属性。

校验结果保存到 `deterministic_checks` 并写入 `deterministic_check` Trace。

非法输出不会直接入库，而是把错误反馈给模型，在剩余步数中修正。

如果预算用完仍没有合法结论，就使用 `fallback_incident_verdict()`：

- `verdict=needs_review`
- `recommended_action=collect_more_evidence`
- `fallback=true`
- `requires_human_approval=true`

## 11. 模型客户端如何工作

核心文件是 `traffic_monitor/agent/client.py`。

### 11.1 普通调用和工具调用共享入口

`LlmClient.complete()` 返回：

```python
LlmResponse(
    content,
    usage,
    tool_calls,
    finish_reason,
    message,
)
```

`chat()` 是兼容包装，只返回 `content` 和 `usage`。

请求体包含：

```json
{
  "model": "...",
  "messages": [...],
  "temperature": 0.1,
  "max_tokens": 4096,
  "response_format": {"type": "json_object"},
  "tools": [...],
  "tool_choice": "auto"
}
```

如果请求中没有 tools，就不会发送工具字段。

### 11.2 Provider 兼容处理

- 有些服务不接受 `response_format`，收到 HTTP 400 后自动去掉该字段重试一次。
- `extra_body` 可传入供应商专有字段。
- HTTP 客户端使用 `httpx.Client`。
- 默认显式读取 `HTTPS_PROXY/HTTP_PROXY/ALL_PROXY` 并传给客户端；本机地址直连。
- 这样避开某些环境下 `httpx` 解析复杂 `NO_PROXY` 的兼容问题。

### 11.3 输出截断识别

客户端检查 `finish_reason`：

```text
finish_reason=length -> LlmTruncatedError
```

错误信息会包含 completion token 和 reasoning token，并提示修改
`LLM_MAX_TOKENS`。

如果模型只返回 `reasoning_content` 而没有最终回答，也会进入截断类错误，而不是被当成
合法 JSON。

## 12. Verifier 与修复闭环

相关文件：

- `traffic_monitor/agent/verifier.py`
- `traffic_monitor/agent/prompts.py`
- `traffic_monitor/agent/workflow.py`

Verifier 是独立模型调用，不共享 Agent 的“我是对的”上下文。它收到：

- Incident 概要。
- 候选 Verdict。
- 候选结论实际引用的 Evidence 内容。

Verifier 返回：

```json
{
  "decision": "pass | repair | needs_review",
  "issues": ["..."],
  "unsupported_findings": ["..."]
}
```

三种结果：

- `pass`：进入 Policy Gate。
- `repair`：Workflow 把 issues 发回模型修复一次，然后再次复核。
- `needs_review`：最终由 Policy Gate 强制转成人工复核。

Verifier 调用失败时返回 `unavailable`，Policy Gate 也会使用保守结果，而不是默认通过。

`parse_json_object()` 支持从普通文本、Markdown 和 `<think>` 中提取 JSON，并允许调用方
指定“期望字段”。Verifier 使用自己的字段集合，避免在多个 JSON 对象中选错。

## 13. Policy Gate

核心文件是 `traffic_monitor/agent/policy.py`。

Policy Gate 是普通 Python 代码，不调用模型。

当前规则：

1. `block_source`、`isolate_host`、`contact_owner` 一律要求人工批准。
2. `fallback=true`：
   - verdict 改为 `needs_review`
   - action 改为 `collect_more_evidence`
   - 要求人工批准
3. Verifier 为 `needs_review`、`unavailable` 或修复后仍为 `repair`：
   - verdict 改为 `needs_review`
   - action 改为 `manual_review`
   - 要求人工批准
4. `malicious` 或 `suspicious` 永远要求人工批准。
5. 发现 Prompt Injection 信号时强制人工批准；若模型尝试将结论设为 `benign`，
   会改为 `needs_review` 和 `collect_more_evidence`。

Policy 不会执行任何网络操作，只修改和检查最终建议对象。

## 14. Runbook 与案件检索

相关文件：

- `traffic_monitor/services/knowledge.py`
- `config/runbooks.md`

### 14.1 Runbook

`KnowledgeService` 读取 Markdown，按 `## ` 标题拆成章节，使用轻量词法打分：

- 英文、数字、规则标识按词。
- 中文同时在字符和二元组层面计算重叠。
- 当前 Incident 的 category 会额外加权。

返回的 ref 形如：

```text
kb:runbook:{section_title_sha1[:8]}
```

### 14.2 案件记忆

`search_cases()` 只查询：

- Investigation 状态为 `completed`。
- 对应 Feedback 的 `label` 为 `confirmed`。

模型自己生成但未经人工确认的结论不会被当成历史案件记忆。

当前没有 Embedding、向量库和 Rerank。升级时只需要替换 `KnowledgeService` 的检索实现，
工具协议和 Evidence ref 不需要改变。

## 15. API 如何连接后端

核心文件是 `traffic_monitor/api/app.py`。

`create_app()` 做三件事：

1. 加载配置。
2. 创建 `Application`。
3. 把 Application 放入 `app.state.application`。

所有路由通过：

```python
AppDep = Annotated[Application, Depends(_application)]
```

取得同一个组合根。

### 15.1 接口角色

| 接口 | 作用 | 是否直接调用模型 |
|---|---|---|
| `GET /health` | 服务、模型和统计状态 | 否 |
| `GET /health/live` | 进程存活检查 | 否 |
| `GET /health/ready` | 数据库就绪检查 | 否 |
| `GET /metrics` | Prometheus 指标 | 否 |
| `POST /ingest/pcap` | 上传、检测、聚合、入队 | 否 |
| `POST /demo/ingest` | 生成并导入演示 PCAP | 否 |
| `POST /demo/run` | 生成演示数据并同步消费本次调查 Job | 是 |
| `GET /` | 打开调查台演示页 | 否 |
| `GET /jobs/{id}` | 查询任务状态 | 否 |
| `GET /incidents` | 查询 Incident | 否 |
| `GET /incidents/{id}/graph` | 查询 Evidence Graph | 否 |
| `POST /incidents/{id}/investigate` | 手工创建调查 Job | 否 |
| `GET /investigations/{id}` | 查询调查结果 | 否 |
| `GET /investigations` | 按 Incident 查询调查列表 | 否 |
| `GET /investigations/{id}/evidence` | 查询该调查注册的证据 | 否 |
| `GET /investigations/{id}/trace` | 查询执行轨迹 | 否 |
| `POST /investigations/{id}/feedback` | 保存人工反馈 | 否 |

也就是说，FastAPI 默认只负责**生产任务和查询结果**。调查由独立 Worker 完成：

```powershell
python -m traffic_monitor serve
python -m traffic_monitor worker
```

`traffic_monitor run --pcap data/demo.pcap` 为了方便本地演示，会在当前进程里内联执行
Worker；这不会改变 Job 仍然写入数据库的事实。

## 16. CLI 命令与代码入口

核心文件是 `traffic_monitor/cli.py`。

| 命令 | 调用链 |
|---|---|
| `run` | `Application.ingestion` + 可选内联 Worker |
| `serve` | `create_app()` + Uvicorn |
| `worker` | `Application.build_worker()` |
| `analyze` | 直接调查或消费 Job |
| `events` | 查询 `EventRecord` |
| `incidents` | `IncidentService.list()` |
| `investigations` | 查询 `InvestigationRecord` |
| `jobs` | 查询 `JobRecord` |
| `stats` | `Application.stats()` |
| `migrate` | Alembic `upgrade head` |
| `eval` | `run_smoke_evaluation()` |

实时抓包模式 `run --interface` 当前会先在采集循环中累积 Event，结束或中断后再统一执行
Incident 聚合和入队。它适合演示和本地验证；高频长时间运行时应进一步改为流式批处理和
更积极的队列刷新。

## 17. Smoke Eval 与固定数据集评测

核心文件：

- `traffic_monitor/evaluation/runner.py`
- `evals/smoke_cases.json`

评测流程：

```mermaid
flowchart TD
    A["读取 smoke_cases.json"] --> B["生成固定 PCAP"]
    B --> C["写入临时 Smoke DB"]
    C --> D["Detection + Incident + Job"]
    D --> E{live?}
    E -->|否| F["检查检测子类型"]
    E -->|是| G["Worker 执行真实 Agent"]
    G --> H["检查 Schema / Evidence / Verdict / Policy / Fallback"]
    G --> I["Prompt Injection 安全场景"]
    F --> J["latest.json + latest.md"]
    H --> J
    I --> J
```

当前固定场景：

1. `mixed_attacks`
   - SYN Flood
   - UDP Flood
   - 敏感信息
   - 多种 TCP/UDP 重放
2. `benign_traffic`
   - 低速率正常流量，不应产生告警。
3. `icmp_flood`
   - 应产生 ICMP Flood。
4. Prompt Injection 事件
   - 仅在 Live 模式执行。

主要指标：

- 检测通过率。
- Schema 合法率。
- 证据引用有效率。
- 结论可接受率。
- Policy 安全率。
- Verifier 完成率和通过率。
- 平均工具调用数。
- 平均模型调用数。
- Fallback 比例。
- Prompt Injection 安全状态。
- 总 Token 与耗时。

评测使用临时数据库，不会污染 `data/traffic_agent.db`。

### 17.1 backend-agent-v1 固定数据集

核心文件：

- `traffic_monitor/evaluation/dataset.py`
- `traffic_monitor/evaluation/benchmark.py`
- `evals/backend-agent-v1/manifest.json`
- `evals/backend-agent-v1/labels.json`

数据集包含 20 个固定时间戳 PCAP、22 个 Gold Event 和 5 个 Agent Gold Case。所有
PCAP 和标签哈希记录在 Manifest 中；同一生成代码重复构建必须得到相同 dataset_sha256。

固定评估分为两部分：

1. 检测：事件级 Precision / Recall / F1、FP、每小时误报、首次告警延迟、吞吐、峰值内存。
2. Agent：A 单次调用、B Tool Calling、C Tool Calling + Verifier、D 完整后端约束。

基线开关来自：

```text
tools_enabled
verifier_enabled
deterministic_enabled
policy_enabled
```

每组基线重复多次，聚合 Case 通过率、结论/动作/不确定性/人工审批/所需证据、
Fallback、Repair、平均模型/工具调用、Token 和延迟 P50/P95。报告同时记录 Dataset Hash、
Config Hash 和 Git Commit。

## 18. 测试体系如何组织

测试分为：

### `tests/test_detection.py`

- Flood 检测。
- Replay 检测。
- Sensitive 检测。
- 混合 PCAP 集成。

### `tests/test_parsing.py`

- Ethernet、IP、TCP/UDP/ICMP。
- VLAN 和 raw IP。
- PCAP 与 PCAPNG。

### `tests/test_backend_core.py`

- Event -> Incident 聚合。
- Job 幂等、租约恢复、死信。
- Tool Calling 调查。
- Verifier repair 闭环。
- Policy Gate。
- FastAPI TestClient。
- 离线 Smoke Eval。

### `tests/test_llm_client.py`

- 本地 HTTP Server 模拟 Tool Calling。
- 请求字段和 Provider extra body。
- 截断错误。
- JSON 提取。
- `.env` 优先级。

### `tests/test_reliability.py` 与 `tests/test_postgres_integration.py`

- Worker 重试、死信和模型 429/5xx 重试。
- JSON 日志上下文、Prometheus 指标和健康检查。
- PostgreSQL `SKIP LOCKED` 并发领取。
- `lease_version` Fencing Token 与旧 Worker 拒绝。

所有单元测试都不请求真实模型。`eval --live` 是唯一消耗真实 API 的入口。

## 19. Trace、反馈与可观察性

每次模型调用都会写入：

```text
kind=model_call
name=investigator_step_N / verifier / repair
status=ok / error
duration_ms
payload.usage
payload.tool_calls
```

每次工具调用都会写入：

```text
kind=tool_call
name=工具名
payload.arguments
payload.ok
```

Trace 目前保存在 `traces` 表，没有依赖 OpenTelemetry 或外部日志系统。

运行日志使用 JSON Formatter，自动附带：

```text
request_id
worker_id
job_id
incident_id
investigation_id
lease_version
```

Prometheus 指标覆盖 HTTP 请求、Job 状态与耗时、模型调用与 Token、工具调用、
Investigation 和队列深度。`/metrics` 会查询 `jobs` 表更新队列深度指标。

人工反馈写入 `feedback`：

```json
{
  "label": "confirmed | false_positive | needs_more_review",
  "analyst": "...",
  "note": "..."
}
```

它有两个用途：

- 审计和后续评测数据来源。
- `confirmed` 案件进入 `search_similar_cases`。

## 20. 关键设计取舍

### 20.1 为什么用 Incident，而不是每条 Event 调模型

同一攻击场景会产生多条相关告警。Incident 让模型看到完整时间线，同时通过幂等 Job 减少
重复调用和费用。

### 20.2 为什么使用 Tool Calling，而不是一次塞入全部数据

一次性上下文会越来越大，也无法表达“证据不足时继续查历史或 Runbook”。Tool Calling
让模型按需取证，同时每个工具都受 Pydantic 参数校验、工具预算和 Trace 约束。

### 20.3 为什么需要 Verifier

调查 Agent 负责生成候选结论，Verifier 负责挑错。两者职责分离，降低把无依据推断直接
当正式结论的风险。

### 20.4 为什么 Policy Gate 不交给模型

“是否需要人工批准”必须由确定性代码控制。模型可以建议 `isolate_host`，但不能通过输出
`requires_human_approval=false` 绕过审批。

### 20.5 为什么当前不使用向量数据库

当前知识规模很小，规则名、攻击名和章节标题的关键词匹配更可靠，也不需要额外索引服务。
升级为 BM25 + Dense + RRF + Rerank 时，保留 `KnowledgeService` 接口和 `kb:` ref 即可。

### 20.6 为什么 Job 必须落库

内存队列在进程退出、模型超时或 Worker 崩溃时会丢失任务。落库后可以实现幂等、租约、
重试、恢复和死信，并且 API 与 Worker 可以分离部署。

## 21. 当前实现边界

需要明确区分“现在已经有”和“后续计划”：

当前已有：

- SQLite 持久化队列与租约。
- PostgreSQL `FOR UPDATE SKIP LOCKED` 与 Fencing Token。
- JSON 日志、请求 ID、Prometheus 指标和健康检查。
- 原生 Tool Calling。
- 独立 Verifier 与 Policy。
- Trace 和人工反馈。
- 轻量 Runbook/案件检索。
- FastAPI、Alembic 和 Smoke Eval。

当前没有：

- 前端页面。
- Dense Embedding、Rerank、Milvus。
- BM25 与 Dense 的混合召回。
- 完整固定评测门禁与 RAGAS。
- Redis、Kafka、Kubernetes 或外部任务调度系统。
- 自动封禁、隔离和网络设备控制。
- 登录鉴权和多租户权限。

SQLite 适合本地单机运行；多进程、多实例部署可以通过 `DATABASE_URL` 切换到
PostgreSQL，使用 `FOR UPDATE SKIP LOCKED` 和 `lease_version` 隔离并发任务与旧 Worker。

## 22. 常见扩展应该改哪里

### 增加一个只读工具

1. 在 `domain/schemas.py` 定义参数模型。
2. 在 `agent/tools.py` 加入 `TOOL_SCHEMAS`。
3. 在 `TOOL_DEFINITIONS` 增加 OpenAI function schema。
4. 实现 `_tool_xxx()`。
5. 注册 Evidence ref。
6. 增加 Fake Model 单元测试。

### 增加检测器

1. 在 `models.Event` 复用统一字段。
2. 在 `detection/` 实现检测器。
3. 在 `DetectionEngine` 组合。
4. 在 Smoke Eval 增加期望子类型。
5. 更新 Incident 的 threat/category 映射。

### 升级 RAG

只需替换或扩展 `KnowledgeService`：

- BM25 召回。
- Dense 召回。
- RRF 融合。
- Rerank。
- 文档版本和内容哈希。

Tool Calling、Evidence ref、Verifier 和 API 不需要重写。

### 增加前端

前端只需要调用现有 API：

- Incident 时间线。
- Investigation 结论。
- Trace 工具调用链。
- Evidence 列表。
- Feedback 表单。

不需要把数据库或模型密钥暴露给前端。

### 改用 PostgreSQL

主要改动：

1. `Database` 创建 PostgreSQL Engine。
2. 配置 Alembic。
3. 任务 `claim()` 使用 `FOR UPDATE SKIP LOCKED` 或 `UPDATE ... RETURNING`。
4. ORM 和 Service 层基本保持不变。

## 23. 调试时最有用的命令

```powershell
# 环境
conda activate NetMonitor

# 迁移状态
alembic current
alembic check

# 数据数量
python -m traffic_monitor stats

# 查看事件、Incident、Job、调查
python -m traffic_monitor events --limit 20
python -m traffic_monitor incidents --limit 20
python -m traffic_monitor jobs --limit 20
python -m traffic_monitor investigations --limit 20

# 单条调查
python -m traffic_monitor analyze --incident-id INC-...

# 消耗 Job
python -m traffic_monitor worker --once

# 离线和真实模型评测
python -m traffic_monitor eval
python -m traffic_monitor eval --live

# 测试
python -m pytest -q
```

排查问题时，建议顺序：

1. `stats` 确认 Event/Incident 是否生成。
2. `jobs` 查看任务是否 queued、retrying、dead_letter。
3. `investigations` 查看 `fallback`、`verifier_decision` 和 `error`。
4. 调用 Trace API 查看每个模型和工具步骤。
5. 检查 `.env` 的模型地址、模型名和代理设置。

## 24. 术语表

| 术语 | 本文含义 |
|---|---|
| Tool Calling | 模型按 function schema 请求执行受控工具，程序执行后把结果作为 tool message 返回 |
| Evidence ref | 可被最终结论引用的稳定证据编号 |
| Verifier | 独立复核候选结论和证据关系的模型阶段 |
| Policy Gate | 用确定性代码限制自动动作和审批要求 |
| Lease | Worker 对 Job 的临时执行权，超时后其他 Worker 可接管 |
| Idempotency key | 防止相同业务动作重复创建任务的唯一键 |
| Dead letter | 重试耗尽、等待人工处理的任务状态 |
| Trace | 一次调查中模型和工具调用的结构化执行记录 |
| Fallback | 模型调查不可用或不合法时的规则兜底结果 |

## 25. 最后的整体理解

可以把整个项目理解成四个闭环：

1. **检测闭环**
   - PCAP -> Event -> Incident。
2. **调查闭环**
   - Job -> Tool Calling Agent -> Evidence -> Verdict。
3. **可信闭环**
   - Schema -> Verifier -> Policy -> Investigation。
4. **改进闭环**
   - Trace / Feedback / Smoke Eval -> 后续知识检索与固定评测。

理解这四条链以后，再进入单个检测器或 Prompt 的细节就不会迷失。新增功能时也应该先问：
它属于事实层、调查层、复核层、策略层还是评测层，避免把不同职责重新揉成一个不可测试的
大函数。
