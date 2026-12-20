# 流量告警研判手册（示例）

## Flood（泛洪）

- 先确认目的资产的角色和业务窗口：Web 入口、DNS、API 网关的基线差异很大。
- 查看 `unique_src_count`：少量源的高 pps 更像单点压测或异常主机；大量源分散更像分布式泛洪。
- 查看 SYN 与 ACK 的比例、半开连接和目的端响应；只有 SYN 没有后续握手时优先怀疑 SYN Flood。
- 处置建议：先人工确认业务影响，再考虑限速、清洗或上游封禁；不要仅凭单条阈值告警自动封禁。
- 需要补充的证据：目的端连接表、负载均衡/防火墙计数、同时间段其他采集点的告警。

## SensitiveInfo（敏感信息）

- 只覆盖明文载荷；TLS/SSH 等加密流量在不解密的前提下无法做内容级判断。
- 先确认命中的规则名和命中数量；原文不会写入告警，必要时由授权人员在受控环境复核 payload 哈希对应流量。
- 结合目的资产和协议判断：HTTP 表单、邮件、FTP、日志上报是常见外发渠道。
- 处置建议：通知资产负责人确认数据是否应出现；涉及个人信息时按组织的数据安全流程处理，不要在告警备注中粘贴原文。
- 需要补充的证据：应用日志、访问者身份、数据分类分级信息。

## Replay（重放）

- 当前覆盖网络侧可观测的六类模式：TCP 序号大幅回退、TCP 时间戳回退、TCP 时间戳速率异常、
  TCP/UDP 重复 payload、TCP 跨连接指纹。凭证重放、事务 nonce/会话 ID 重放需要应用日志配合，
  不能仅凭流量下结论。
- `TCP_Replay_SequenceAnomaly`：查看 `extra.delta`、`seqBefore`、`seqCurrent`。先排除抓包点
  中途接入、报文乱序、NAT/负载均衡改写序列号和 TCP 重传；`delta` 达到上亿字节且同流持续出现时
  优先怀疑旧报文注入。
- `TCP_Replay_TimestampRegression`：查看 `timestampBefore`、`timestampCurrent`、`delta`。
  时间戳随主机时钟单调前进，明显回退通常意味着旧报文被注入；但虚拟机迁移、时钟校时、
  中间设备改写也可能导致跳变。结合同流序号是否同时异常判断。
- `TCP_Replay_TimestampRateAnomaly`：查看 `timestampDelta`、`wallDeltaSeconds`、`rate` 和
  `baselineRate`。先确认样本数是否足够（`timestamp_rate_min_samples`），再排除时间戳单位
  变化、设备重启和抓包点切换；只有速率长期显著偏离基线才作为重放证据。
- `*_DuplicatePayload`：查看 `payload_sha256`、`repeat_count`、`distinct_tcp_seq` 和
  `window_seconds`。纯 TCP 重传只有同一序号，检测器已排除；若重复出现在不同序号上，需确认是否
  为幂等轮询、客户端重试或负载均衡重复请求。
- `TCP_Replay_FingerprintMatch`：查看 `previous_flow_id`、`current_flow_id`、`interval_seconds`
  和 `fingerprint`。同一五元组内命中已按重传处理；跨五元组命中才告警。需要确认两端是否为
  负载均衡/连接复用，或客户端是否在短时间内重新发起同一请求。
- 结合源/目的资产、同流历史和业务窗口判断。敏感业务请求被重复提交时，优先人工联系资产负责人
  确认是否已产生重复操作，不要仅凭告警自动封禁。
- 需要补充的证据：应用访问日志、认证/会话日志、负载均衡计数、同时间段其他采集点告警。
