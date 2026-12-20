# 流量监测与大模型 API 研判

一个可在 Windows 上直接运行的轻量网络流量分析项目：从网卡或 PCAP/PCAPNG
读取流量，解析 Ethernet、IPv4/IPv6、TCP、UDP 和 ICMP，经过规则检测生成告警，
再把告警和有限上下文交给大模型 API 做结构化研判。

项目定位是可演示、可扩展的工程蓝本，不包含容器、平台同步、控制服务、syslog
投递、主机封禁或生产部署脚本。模型只负责分析，不会自动执行处置动作。

## 核心流程

```text
PCAP 回放 / Windows 网卡抓包
             |
             v
  协议解析 -> 流表 -> 三类规则检测
             |       Flood / Replay / SensitiveInfo
             v
   SQLite + alerts.jsonl
             |
             v
  OpenAI-compatible API（异步）
             |
             v
  结构化研判 -> JSON 校验 -> 入库
```

主要特性：

- 纯标准库实现 PCAP/PCAPNG 二进制解析，不依赖 tshark 或 Wireshark。
- 泛洪检测覆盖 SYN、UDP、ICMP；重放检测覆盖 TCP 序号/时间戳异常、重复载荷与
  跨连接指纹；敏感信息检测支持 `literal`、`keyword`、`regex` 规则。
- 大模型通过 OpenAI-compatible Chat Completions API 调用，密钥只从环境变量读取。
- API 输出经过字段和证据引用校验；接口失败或输出不合法时使用明确标记的规则兜底，
  不会中断检测主链路。
- 异步队列隔离抓包和模型调用，结果同时写入 SQLite 与 JSONL。
- Windows 实时抓包使用 Scapy + Npcap；PCAP 回放与单元测试不要求管理员权限。

## Windows 快速开始

要求 Python 3.10 或更高版本。在 PowerShell 中执行：

```powershell
cd "F:\university\Learning\projects\流量监测项目优化"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

python -m traffic_monitor demo --output data/demo.pcap

# 已有本地 .env 时直接填写 LLM_API_KEY；新拉取的项目先复制模板：
Copy-Item .env.example .env
notepad .env

python -m traffic_monitor run --pcap data/demo.pcap
```

`.env` 已被 `.gitignore` 忽略，API Key 不需要写入 JSON 配置。默认配置使用
OpenAI-compatible 接口。切换到其他兼容服务时只需修改 `.env`：

```dotenv
LLM_API_KEY=你的 API Key
LLM_API_BASE=https://your-provider.example/v1
LLM_MODEL=your-model-name
```

不调用模型、只验证检测链路：

```powershell
python -m traffic_monitor run --pcap data/demo.pcap --no-llm
```

演示 PCAP 会生成正常流量、SYN/UDP 泛洪、敏感信息明文和多种重放流量。检测结果在
`data/traffic.db`，告警副本在 `data/alerts.jsonl`。

## Windows 实时抓包

实时模式需要安装 Scapy 和 [Npcap](https://npcap.com/)，并以管理员身份打开终端：

```powershell
python -m traffic_monitor interfaces
python -m traffic_monitor run --interface "你的网卡名称"
```

如果抓包启动失败，先确认 Npcap 已安装、网卡名称与 `interfaces` 输出一致，并检查
终端权限。离线 PCAP 功能不依赖 Npcap。

## 常用命令

```powershell
python -m traffic_monitor events --limit 20
python -m traffic_monitor events --category Replay
python -m traffic_monitor assessments --limit 20
python -m traffic_monitor analyze --limit 50
python -m traffic_monitor analyze --event-id EVT-20260101-XXXXXXXXXX
python -m traffic_monitor stats
python -m unittest discover -s tests -v
```

`run` 默认异步研判新告警。`analyze` 用于补跑尚未研判的事件，重复执行是幂等的：
同一事件已存在研判结果时会直接返回原结果。

## 配置

默认配置文件是 `config/config.json`，相对路径按配置文件所在目录解析。

- `capture`：网卡、抓包长度、实时抓包队列大小。
- `storage`：SQLite 和 JSONL 路径。
- `flood`、`replay`、`sensitive`：各类检测阈值和冷却时间。
- `llm`：API 地址、模型名、超时、重试次数、历史和资产上下文上限。
- `config/assets.json`：可选资产信息。
- `config/runbooks.md`：提供给模型的研判规则。
- `config/sensitive_dict.example.txt`：敏感信息规则示例，可按业务替换。

程序使用 `python-dotenv` 加载项目根目录的 `.env`。终端中已经存在的同名环境变量
优先级更高，不会被 `.env` 覆盖；如需指定其他文件，可设置
`TRAFFIC_MONITOR_ENV_FILE`。`LLM_API_KEY` 只会被读取，不会写入 JSON 配置或数据库。

## 事件与输出

每条事件包含五元组、协议、包数/字节数、pps/bps、时间窗口、检测来源和规则特征。
敏感信息事件只记录规则名、命中数量和 payload SHA-256，不把匹配原文写入告警；
`keyword` 规则会保留配置中的关键词本身，便于解释命中原因。

模型研判统一输出以下字段：

- `verdict`：`malicious`、`suspicious`、`benign`、`needs_review`
- `risk_level`：`critical`、`high`、`medium`、`low`、`info`
- `findings`、`uncertainties`、`evidence_refs`
- `recommended_action`、`requires_human_approval`

模型只能引用上下文中实际提供的 `event:`、`history:`、`asset:`、`runbook:` 证据。
任何可疑结论都默认需要人工确认。

## 项目结构

```text
traffic_monitor/
  capture/        PCAP 与 Windows 实时抓包
  parsing/        以太网/IP/传输层和 PCAP/PCAPNG 解析
  detection/      流表、泛洪、重放、敏感信息检测
  agent/          API 客户端、提示词、校验和分析队列
  storage/        SQLite 事件与研判结果
  runtime.py      采集到研判的主链路
  cli.py          命令行入口
config/
tests/
```

## 当前边界

- 实时抓包只做被动监听，不发送、不阻断、不自动处置流量。
- 无法分析未解密的 TLS/SSH 载荷；泛洪和重放检测是启发式规则，阈值需要按网络基线
  调整，单条告警不能直接证明攻击。
- 模型 API 的可用性取决于外部服务；失败时会明确显示 `fallback=true`，便于后续补跑。

## 简历描述参考

- 独立实现 Windows 可运行的网络流量监测与大模型研判项目，支持 PCAP/PCAPNG
  离线回放及 Npcap 实时抓包。
- 使用 Python 标准库完成 Ethernet、IPv4/IPv6、TCP/UDP/ICMP 解析，设计流表和
  泛洪、重放、敏感信息检测器，并将命中的载荷脱敏为规则、数量和哈希证据。
- 接入 OpenAI-compatible 大模型 API，构建异步研判队列、证据上下文约束、JSON
  Schema 校验和失败兜底机制，提升告警解释性并避免模型阻塞采集链路。
