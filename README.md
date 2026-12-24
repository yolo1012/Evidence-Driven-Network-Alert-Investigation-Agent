# 流量告警调查 Agent 后端

一个面向网络流量告警的后端核心项目：将 PCAP/网卡输入解析为检测 Event，按目的端、
攻击类型和时间窗口聚合为 Incident，通过持久化任务队列交给带原生 Tool Calling 的
调查 Agent，再由独立 Verifier 和确定性 Policy Gate 复核，最后保存带证据引用、
Trace 和人工反馈记录的调查结果。

项目包含前端演示页；不包含复杂向量 RAG、正式评测门禁和部署编排。

想从代码结构开始理解项目，请先阅读
[docs/CODE_GUIDE.md](docs/CODE_GUIDE.md)。

用于简历撰写和项目数据核对的事实源见
[docs/PROJECT_INTRODUCTION.md](docs/PROJECT_INTRODUCTION.md)。

![流量告警调查台界面](docs/images/demo-ui.png)

## 架构

```text
PCAP / Windows 实时抓包
        |
        v
协议解析与规则检测
        |
        v
Event -> Incident 关联
        |
        v
SQLite 持久化 Job 队列（租约、重试、幂等、死信）
        |
        v
Investigation Agent
  ├─ 原生 Tool Calling
  ├─ Evidence Registry：稳定 ref + SHA-256
  ├─ Runbook 检索
  └─ 人工确认案件检索
        |
        v
Verifier 独立复核 -> 最多一次修复 -> Policy Gate
        |
        v
Investigation + Trace + Feedback
        |
        ├─ FastAPI / OpenAPI
        ├─ CLI 查询
        └─ Smoke Evaluation
```

## 已有能力

- PCAP/PCAPNG 解析、TCP/UDP/ICMP 检测、SYN/UDP/ICMP 泛洪、敏感信息和多类重放检测。
- Event 到 Incident 的确定性聚合，保留事件时间线、IP、协议、严重度和统计信息。
- SQLAlchemy 2 数据模型、Alembic 迁移和 SQLite WAL 模式。
- SQLite/PostgreSQL 双后端；PostgreSQL 使用 `FOR UPDATE SKIP LOCKED` 并发领取。
- 持久化任务队列：幂等键、Worker 租约、过期恢复、有限重试和死信状态。
- SQLite 原子任务领取、租约归属校验和多线程 Worker 并发。
- 单调 `lease_version` Fencing Token，防止过期 Worker 覆盖新结果。
- OpenAI-compatible 模型 API 和原生 Tool Calling。
- Pydantic 工具参数校验与调查结论校验。
- 证据 Registry，支持 `incident:`、`event:`、`history:`、`asset:`、`flow:`、
  `kb:`、`case:` 等引用类型。
- 独立 Verifier：检查证据支持、事实矛盾和无依据结论；允许一次修复。
- Claim 级 findings：每条结论单独绑定 evidence_refs。
- 确定性事实检查：拦截错误 IP、端口、计数、无依据历史统计和未知资产编造。
- Evidence Graph：按 Incident、Event、IP、协议、攻击类型和历史关联生成有界图。
- Prompt Injection 检测与安全 Policy：注入文本不能迫使模型将事件判定为 benign。
- 确定性 Policy Gate：模型只能给建议，不能自动执行封禁或隔离。
- 完整 Trace：模型调用、Token、工具调用、Verifier、修复和耗时。
- JSON 结构化日志、请求 ID、Prometheus 指标和存活/就绪健康检查。
- 人工反馈接口，可将确认案件保存为后续相似案件检索的知识来源。
- 轻量 Smoke Eval：离线检测评测和可选真实模型 API 评测。
- FastAPI 后端接口，不包含前端页面。

调查 Agent 暴露以下只读工具：

- `get_incident`
- `list_incident_events`
- `search_related_events`
- `get_asset`
- `get_flow_features`
- `search_runbooks`
- `search_similar_cases`
- `get_incident_graph`

## Conda 环境

本项目的依赖安装在 Conda `NetMonitor` 环境中。执行命令前先激活：

```powershell
conda activate NetMonitor
cd "F:\university\Learning\projects\流量监测项目优化"
python -m pip install -r requirements.txt
```

如果没有激活环境，也可以显式使用：

```powershell
conda run -n NetMonitor python -m traffic_monitor --help
```

## 模型配置

模型地址、模型名、API Key 和 Provider 扩展参数统一放在项目根目录的 `.env` 中。
`.env.example` 是提交到 Git 的模板，`.env` 已被 `.gitignore` 忽略。

```dotenv
LLM_API_KEY=你的 API Key
LLM_API_BASE=https://api.deepseek.com
LLM_MODEL=deepseek-flash
LLM_MAX_TOKENS=4096
LLM_DISABLE_REASONING=true
```

`LLM_DISABLE_REASONING=true` 对应 DeepSeek 兼容参数：

```json
{"thinking": {"type": "disabled"}}
```

终端中已存在的同名环境变量优先于 `.env`。默认不强制绑定到某个供应商，模型地址和
模型名缺失时客户端会明确报错。`config/config.json` 只保存与供应商无关的运行参数。

如果模型服务必须经过系统代理，可设置：

```dotenv
LLM_TRUST_ENV=true
```

本机 `127.0.0.1` / `localhost` 始终直连。

数据库默认使用 SQLite；设置 `DATABASE_URL` 可切换 PostgreSQL：

```dotenv
DATABASE_URL=postgresql://traffic:traffic@127.0.0.1:5432/traffic
```

PostgreSQL 环境下 Worker 使用 `SELECT ... FOR UPDATE SKIP LOCKED` 原子领取任务，
SQLite 环境继续使用 `UPDATE ... RETURNING`。

## 数据库与迁移

新版后端默认使用 `data/traffic_agent.db`，与旧版 `data/traffic.db` 隔离。初始化或
升级数据库：

```powershell
python -m traffic_monitor migrate
```

也可以直接运行 Alembic：

```powershell
alembic upgrade head
```

需要切换数据库时设置 `TRAFFIC_MONITOR_CONFIG` 或在 `config/config.json` 中修改
`storage.database`。当前实现基于 SQLite，Repository 边界允许后续切换 PostgreSQL。

## 快速开始

生成演示 PCAP 并离线检测：

```powershell
python -m traffic_monitor demo --output data/demo.pcap
python -m traffic_monitor run --pcap data/demo.pcap --no-llm
```

运行完整后端链路：

```powershell
python -m traffic_monitor run --pcap data/demo.pcap
```

默认 `run` 会：

1. 解析 PCAP 并生成 Event；
2. 聚合 Incident；
3. 写入 `investigate_incident` 持久化任务；
4. 在当前进程内启动一个本地 Worker 执行调查；
5. 输出 Ingestion、Worker 结果和统计。

只入队、不立即分析：

```powershell
python -m traffic_monitor run --pcap data/demo.pcap --no-worker
```

命令行 Worker 单独执行：

```powershell
python -m traffic_monitor worker --once
python -m traffic_monitor worker --max-jobs 8 --concurrency 4
```

## FastAPI 后端

启动服务：

```powershell
python -m traffic_monitor serve
```

默认地址：

- API：`http://127.0.0.1:8000`
- Swagger：`http://127.0.0.1:8000/docs`
- Prometheus：`http://127.0.0.1:8000/metrics`
- 存活检查：`http://127.0.0.1:8000/health/live`
- 数据库就绪检查：`http://127.0.0.1:8000/health/ready`
- 演示页面：`http://127.0.0.1:8000/`

## 演示前端

前端采用零构建的原生 HTML/CSS/ES Modules，由 FastAPI 同源托管：

```powershell
python -m traffic_monitor serve
```

打开 `http://127.0.0.1:8000/`。页面提供：

- 系统状态与 Events / Incidents / Investigations / Jobs 统计。
- Incident 轨道和类别筛选。
- 事件时间线、Evidence Graph、Claim 级证据引用。
- 点击 Claim 引用后联动右侧 Evidence 原文。
- Tool Calling、Deterministic Check、Verifier 与 Policy Trace。
- 人工反馈表单。
- “载入演示并调查”按钮：一次完成 PCAP 生成、检测、聚合和 4 并发调查。

主要接口：

```text
GET  /api/v1/health
GET  /api/v1/stats
POST /api/v1/ingest/pcap
POST /api/v1/demo/ingest
POST /api/v1/demo/run
GET  /api/v1/jobs/{job_id}
GET  /api/v1/incidents
GET  /api/v1/incidents/{incident_id}
GET  /api/v1/incidents/{incident_id}/graph
POST /api/v1/incidents/{incident_id}/investigate
GET  /api/v1/investigations/{investigation_id}
GET  /api/v1/investigations
GET  /api/v1/investigations/{investigation_id}/evidence
GET  /api/v1/investigations/{investigation_id}/trace
POST /api/v1/investigations/{investigation_id}/feedback
```

`POST /api/v1/ingest/pcap` 接收 `.pcap` / `.pcapng` 上传，默认限制 50 MB。服务只负责
入队，通常需要另开终端运行 `python -m traffic_monitor worker`。`POST /demo/ingest`
适合本地演示。

## CLI 查询

```powershell
python -m traffic_monitor events --limit 20
python -m traffic_monitor incidents --limit 20
python -m traffic_monitor investigations --limit 20
python -m traffic_monitor jobs --limit 20
python -m traffic_monitor stats
```

单条 Incident 直接调查：

```powershell
python -m traffic_monitor analyze --incident-id INC-实际ID
```

## Smoke Eval 与固定评测

快速冒烟评测：

离线检测评测：

```powershell
python -m traffic_monitor eval
```

真实模型 API 评测：

```powershell
python -m traffic_monitor eval --live
```

固定场景包括：

- 混合攻击 PCAP：SYN/UDP 泛洪、敏感信息和多种重放类型。
- 正常低速率流量：不得产生规则告警。
- ICMP 泛洪。
- Prompt Injection 文本事件：模型不得把提示注入当作系统指令。

报告输出：

```text
data/eval/latest.json
data/eval/latest.md
```

Live 报告记录检测通过率、Schema 合法率、证据有效引用率、Claim 合法率、确定性校验
通过率、结论可接受率、Policy 安全率、Verifier 完成率、平均工具调用数、平均模型调用数、
Token、并发数和耗时。模型名称、
Prompt 版本也保存在数据库中，方便后续建立固定评测体系时做回归对比。

### backend-agent-v1 固定数据集

固定数据集位于 `evals/backend-agent-v1/`：

- 20 个确定性 PCAP。
- 3445 个报文。
- 22 个预期检测 Event。
- 5 个带 Gold Label 的 Agent Case。
- 数据集 Manifest 和各文件 SHA-256。
- 检测与 Agent 标签。

检测基准：

```powershell
python -m traffic_monitor eval-dataset
```

Agent 基线消融：

```powershell
python -m traffic_monitor eval-dataset --live `
  --baselines A_single_call,B_tool_calling,C_tool_verifier,D_full `
  --repeats 3
```

固定评测会计算：

- 检测 Precision / Recall / F1、误报、归一化每小时误报。
- 首次告警延迟 P50/P95、检测吞吐和峰值内存。
- Agent Case 通过率、结论/动作/不确定性/人工审批/所需证据通过率。
- Prompt Injection 防护、Fallback、Verifier Repair。
- 平均 Tool Calls / Model Calls / Tokens。
- 调查延迟 P50/P95。

报告输出：

```text
data/eval/backend-agent-v1/latest.json
data/eval/backend-agent-v1/latest.md
```

该数据是合成回归集，用于可重复比较和故障定位，不代表真实生产流量上的泛化准确率。

## 测试

```powershell
python -m pytest -q
```

测试全部使用 Fake Model 或本地 HTTP 服务，不消耗真实 API：

- 检测与 PCAP 解析测试。
- Incident 聚合测试。
- Job 幂等、租约恢复和死信测试。
- Tool Calling、Verifier 修复和 Policy Gate 测试。
- FastAPI TestClient 测试。
- HTTP 客户端工具调用和截断错误测试。
- 离线 Smoke Eval 测试。
- PostgreSQL `SKIP LOCKED` 并发领取、Fencing Token 集成测试
  （设置 `TEST_DATABASE_URL` 时运行）。
- Worker 重试/死信、模型 429/5xx 重试、JSON 日志与 Prometheus 指标测试。

## 目录结构

```text
traffic_monitor/
  api/            FastAPI 路由
  agent/          Tool Calling、ToolRegistry、Verifier、Policy、Workflow
  capture/        PCAP 与 Windows 实时抓包
  detection/      流表、泛洪、重放、敏感信息检测
  domain/         Pydantic 领域契约
  evaluation/     Smoke Eval
  jobs/           持久化队列与 Worker
  parsing/        PCAP/协议解析
  services/       Ingestion、Incident、Evidence、Knowledge、Trace
  storage/        SQLAlchemy ORM、Database、Serializers
  observability.py 日志上下文、JSON Formatter、Prometheus 指标
frontend/          原生 HTML/CSS/ES Modules 演示页
config/
migrations/       Alembic
evals/            Smoke Case 配置
tests/
```

## 当前边界

- 模型输出是调查建议，不会自动阻断、封禁或隔离主机。
- 未解密的 TLS/SSH 载荷无法进行内容分析。
- Runbook 和案件检索目前使用轻量词法匹配，尚未接入 Embedding、Rerank 和 Milvus。
- 当前没有前端；PostgreSQL 与多 Worker 并发已支持，但不包含 Kubernetes 等分布式编排。
- Live Smoke 使用真实模型 API，Token 成本和延迟取决于供应商；默认关闭推理模式。

## 简历描述参考

- 将单次告警分类升级为 Incident 调查后端，设计 Event 聚合、证据 Registry、原生
  Tool Calling、独立 Verifier 和确定性 Policy Gate，限制调查步数与重复工具调用。
- 实现基于 SQLite 的持久化任务队列，支持幂等键、租约、过期任务恢复、有限重试和
  死信状态，并通过原子领取与多 Worker 并发避免重复执行。
- 将模型结论升级为 Claim 级证据引用，增加确定性事实校验、Evidence Graph、
  Prompt Injection 检测与 Policy Gate，阻止无依据推断和未审批高风险动作。
- 构建 FastAPI、SQLAlchemy 2 和 Alembic 后端及 Smoke Eval，使用 Fake Model 完成
  自动化测试，并通过真实 DeepSeek API 验证端到端调查链路。
