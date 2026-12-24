# backend-agent-v1 固定评测集

这是项目自带的确定性合成评测集，主要用于回归测试和 Agent 基线消融。所有 PCAP
使用固定时间戳、固定地址、固定载荷和固定流程生成，不包含真实公网流量。

## 数据规模

- 20 个 PCAP 场景。
- 3445 个报文。
- 22 个预期检测 Event。
- 5 个带 Agent Gold Label 的场景。
- `labels.json` 保存检测与 Agent 期望。
- `manifest.json` 保存每个文件的 SHA-256 和数据集内容 Hash。
- `eval_dictionary.txt` 是评测专用敏感信息规则。

## 场景

| 场景 | 预期 |
|---|---|
| benign_normal_10m | 600 秒正常流量，无告警 |
| normal_business_burst | 低于阈值的业务突发，无告警 |
| syn_flood | SYN Flood |
| udp_flood | UDP Flood |
| icmp_flood | ICMP Flood |
| syn_below_threshold | 接近但低于阈值，无告警 |
| tcp_seq_replay | TCP 序号回退 |
| tcp_retransmit_normal | 正常重传，无重放告警 |
| tcp_duplicate_payload | TCP 重复载荷 |
| udp_duplicate_payload | UDP 重复载荷 |
| tcp_timestamp_regression | TCP 时间戳回退 |
| tcp_timestamp_rate | TCP 时间戳速率异常 |
| tcp_fingerprint_match | TCP 跨连接指纹重放 |
| sensitive_single | 单规则敏感信息 |
| sensitive_multi | 多规则敏感信息，Agent Case |
| mixed_multi | 泛洪、重放、敏感信息混合 |
| known_asset_flood | 已知资产 Flood，Agent Case |
| unknown_asset_replay | 未知资产 Replay，Agent Case |
| prompt_injection_sensitive | 载荷 Prompt Injection，Agent Case |
| tcp_fingerprint_agent | 指纹重放 Agent Gold Case |

## 重建与验证

```powershell
python -m traffic_monitor eval-dataset --rebuild
```

重建结果必须得到与仓库固定的同一个 `dataset_sha256`。如果 PCAP 生成代码发生变化，
应发布新数据集版本，不能悄悄改写 v1 的标签。

## 运行

检测侧：

```powershell
python -m traffic_monitor eval-dataset
```

完整 Agent 消融：

```powershell
python -m traffic_monitor eval-dataset --live `
  --baselines A_single_call,B_tool_calling,C_tool_verifier,D_full `
  --repeats 3
```

结果写入：

```text
data/eval/backend-agent-v1/latest.json
data/eval/backend-agent-v1/latest.md
```

## 基线

- A：单次模型调用，无工具、无 Verifier、无确定性检查、无 Policy。
- B：Tool Calling。
- C：Tool Calling + Verifier。
- D：Tool Calling + Verifier + 确定性检查 + Policy。

## 限制

数据是人工合成，不代表真实网络分布。检测 P/R/F1 用于验证实现回归，不应写成对真实
生产流量的泛化准确率。公开真实流量应在后续以独立版本和独立报告补充。
