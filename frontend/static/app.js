const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const state = {
  health: null,
  ready: null,
  stats: null,
  incidents: [],
  filter: "all",
  selectedIncidentId: null,
  incident: null,
  graph: null,
  investigations: [],
  selectedInvestigationId: null,
  investigation: null,
  evidence: [],
  trace: [],
  activeTab: "evidence",
  selectedRef: null,
  selectionToken: 0,
};

const VERDICT_LABELS = {
  malicious: "恶意",
  suspicious: "可疑",
  benign: "正常",
  needs_review: "需要复核",
};

const RISK_LABELS = {
  critical: "严重",
  high: "高",
  medium: "中",
  low: "低",
  info: "提示",
};

const ACTION_LABELS = {
  monitor: "持续监控",
  manual_review: "人工复核",
  isolate_host: "隔离主机",
  block_source: "封禁来源",
  contact_owner: "联系资产负责人",
  collect_more_evidence: "补充证据",
};

const CATEGORY_LABELS = {
  Flood: "泛洪",
  Replay: "重放",
  SensitiveInfo: "敏感信息",
};

const TRUST_LABELS = {
  authoritative: "权威事实",
  authoritative_with_untrusted_fields: "含不可信字段",
  guidance: "指导知识",
  confirmed_memory: "确认案件",
  untrusted_content: "不可信内容",
};

const GRAPH_COLORS = {
  incident: "#d8902f",
  event: "#1d5f9e",
  ip: "#167d77",
  attack_type: "#c65143",
  protocol: "#758b99",
  history_event: "#7b729d",
};

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { Accept: "application/json", ...(options.headers || {}) },
    ...options,
  });
  let payload = null;
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    payload = await response.json();
  } else {
    payload = await response.text();
  }
  if (!response.ok) {
    const detail =
      payload && typeof payload === "object" ? payload.detail : payload;
    throw new Error(detail || `请求失败（${response.status}）`);
  }
  return payload;
}

function formatTime(epochSeconds, withDate = true) {
  if (!epochSeconds) return "—";
  const date = new Date(epochSeconds * 1000);
  const options = withDate
    ? {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      }
    : {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      };
  return new Intl.DateTimeFormat("zh-CN", options).format(date);
}

function formatUtcTime(epochSeconds) {
  if (!epochSeconds) return "—";
  return new Date(epochSeconds * 1000).toISOString().slice(11, 19) + " UTC";
}

function formatBytes(value) {
  const bytes = Number(value || 0);
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
}

function formatDuration(ms) {
  const value = Number(ms || 0);
  if (value < 1000) return `${value.toFixed(value < 10 ? 1 : 0)} ms`;
  return `${(value / 1000).toFixed(2)} s`;
}

function severityClass(severity) {
  const value = Number(severity);
  if (value <= 2) return "sev-critical";
  if (value === 3) return "sev-high";
  if (value === 4) return "sev-medium";
  return "sev-low";
}

function showToast(message, type = "") {
  const region = $("#toastRegion");
  const item = document.createElement("div");
  item.className = `toast ${type}`.trim();
  item.textContent = message;
  region.append(item);
  window.setTimeout(() => item.remove(), 5200);
}

function setActionLoading(button, loading, label) {
  if (!button) return;
  button.disabled = loading;
  button.classList.toggle("loading", loading);
  const labelElement = $(".button-label", button);
  if (labelElement && label) labelElement.textContent = label;
}

function renderStatus() {
  const target = $("#systemStatus");
  if (!state.health || !state.ready) {
    target.innerHTML =
      '<span class="status-chip error"><i></i><span>后端不可用</span></span>';
    return;
  }
  const database = String(state.ready.database || "database").toUpperCase();
  const model = state.health.model || "未配置模型";
  target.innerHTML = `
    <span class="status-chip ready" title="后端状态">
      <i></i>
      <span>${escapeHtml(database)} · ${escapeHtml(model)} · ${
        state.health.llm_enabled ? "Agent 在线" : "仅检测模式"
      }</span>
    </span>
  `;
}

function renderStats() {
  const stats = state.stats || state.health?.stats || {};
  $("#statEvents").textContent = stats.events ?? "—";
  $("#statIncidents").textContent = stats.incidents ?? "—";
  $("#statInvestigations").textContent = stats.investigations ?? "—";
  $("#statJobs").textContent = stats.jobs ?? "—";
}

function filteredIncidents() {
  if (state.filter === "all") return state.incidents;
  return state.incidents.filter(
    (item) => item.primary_category === state.filter,
  );
}

function renderIncidentList() {
  const list = $("#incidentList");
  const incidents = filteredIncidents();
  $("#incidentCount").textContent = `${incidents.length} 个案件`;
  if (!incidents.length) {
    list.innerHTML =
      '<div class="rail-placeholder">当前筛选下没有 Incident。可切换分类或载入演示数据。</div>';
    return;
  }
  list.innerHTML = incidents
    .map((item) => {
      const selected = item.incident_id === state.selectedIncidentId;
      return `
        <button
          class="incident-item ${selected ? "selected" : ""}"
          type="button"
          data-incident-id="${escapeHtml(item.incident_id)}"
          aria-pressed="${selected}"
        >
          <span class="incident-item-top">
            <span class="incident-category ${escapeHtml(item.primary_category)}">
              ${escapeHtml(CATEGORY_LABELS[item.primary_category] || item.primary_category)}
            </span>
            <i class="incident-severity ${severityClass(item.severity)}" title="严重度 ${escapeHtml(item.severity)}"></i>
          </span>
          <h3>${escapeHtml(item.title)}</h3>
          <span class="incident-item-meta">
            <span>${item.event_count} Events</span>
            <span>${item.packet_count} 包</span>
          </span>
        </button>
      `;
    })
    .join("");
}

function showEmptyCase(message) {
  $("#caseContent").classList.add("hidden");
  $("#emptyCase").classList.remove("hidden");
  if (message) $(".empty-case p").textContent = message;
}

function showCaseContent() {
  $("#emptyCase").classList.add("hidden");
  $("#caseContent").classList.remove("hidden");
}

function renderCaseHeader() {
  const incident = state.incident;
  const category = incident.primary_category;
  $("#caseCategory").textContent =
    CATEGORY_LABELS[category] || category;
  $("#caseCategory").className = `category-badge ${category}`;
  $("#caseId").textContent = incident.incident_id;
  $("#caseTitle").textContent = incident.title;
  $("#caseWindow").textContent = `${formatTime(
    incident.start_time,
  )} — ${formatTime(incident.end_time, false)}`;

  $("#caseFacts").innerHTML = `
    <div class="case-fact">
      <span>事件数量</span>
      <strong>${incident.event_count}</strong>
    </div>
    <div class="case-fact">
      <span>总数据包</span>
      <strong>${Number(incident.packet_count).toLocaleString("zh-CN")}</strong>
    </div>
    <div class="case-fact">
      <span>目的地址</span>
      <strong title="${escapeHtml(incident.dst_ips.join(", "))}">${escapeHtml(
        incident.dst_ips.join(", "),
      )}</strong>
    </div>
    <div class="case-fact">
      <span>攻击类型</span>
      <strong title="${escapeHtml(incident.attack_types.join(", "))}">${escapeHtml(
        incident.attack_types.join(" / "),
      )}</strong>
    </div>
  `;
}

function renderInvestigationSelect() {
  const select = $("#investigationSelect");
  if (!state.investigations.length) {
    select.innerHTML = '<option value="">尚无调查</option>';
    select.disabled = true;
    return;
  }
  select.disabled = false;
  select.innerHTML = state.investigations
    .map((item, index) => {
      const label = `${formatTime(item.created_at, true)} · ${
        VERDICT_LABELS[item.verdict] || item.verdict || "进行中"
      }${index === 0 ? " · 最新" : ""}`;
      return `<option value="${escapeHtml(item.investigation_id)}" ${
        item.investigation_id === state.selectedInvestigationId
          ? "selected"
          : ""
      }>${escapeHtml(label)}</option>`;
    })
    .join("");
}

function renderVerdict() {
  const investigation = state.investigation;
  const meta = $("#verdictMeta");
  const body = $("#verdictBody");
  if (!investigation) {
    meta.innerHTML = "";
    body.innerHTML = `
      <div class="no-investigation">
        <strong>这个 Incident 尚未完成调查</strong>
        可点击“重新调查”创建任务，并确认独立 Worker 或 API 的内联演示流程正在运行。
      </div>
    `;
    return;
  }
  const tags = [
    `<span class="meta-tag">${escapeHtml(investigation.model || "model")}</span>`,
    `<span class="meta-tag">Verifier · ${escapeHtml(
      investigation.verifier_decision || "未运行",
    )}</span>`,
    investigation.fallback
      ? '<span class="meta-tag warning">规则兜底</span>'
      : '<span class="meta-tag positive">模型结论</span>',
  ];
  if (investigation.security_flags?.length) {
    tags.push('<span class="meta-tag warning">检测到注入文本</span>');
  }
  meta.innerHTML = tags.join("");

  const uncertainties =
    investigation.uncertainties?.length > 0
      ? `
        <div class="uncertainty-block">
          <h3>尚待确认</h3>
          <ul>${investigation.uncertainties
            .map((item) => `<li>${escapeHtml(item)}</li>`)
            .join("")}</ul>
        </div>
      `
      : "";
  body.innerHTML = `
    <div class="verdict-card">
      <div class="verdict-stamp" data-verdict="${escapeHtml(investigation.verdict || "needs_review")}">
        <span>最终研判</span>
        <strong>${escapeHtml(VERDICT_LABELS[investigation.verdict] || investigation.verdict)}</strong>
        <small>${escapeHtml(
          investigation.requires_human_approval
            ? "需要人工确认后，才能进入任何处置动作"
            : "当前未要求人工审批",
        )}</small>
      </div>
      <div class="verdict-summary">
        <div class="verdict-summary-item">
          <span>风险等级</span>
          <strong>${escapeHtml(RISK_LABELS[investigation.risk_level] || investigation.risk_level || "—")}</strong>
        </div>
        <div class="verdict-summary-item">
          <span>建议动作</span>
          <strong>${escapeHtml(
            ACTION_LABELS[investigation.recommended_action] ||
              investigation.recommended_action ||
              "—",
          )}</strong>
        </div>
        <div class="verdict-summary-item">
          <span>威胁类型</span>
          <strong>${escapeHtml(investigation.threat_type || "unknown")}</strong>
        </div>
      </div>
    </div>
    ${uncertainties}
  `;
}

function renderTimeline() {
  const events = state.incident.events || [];
  $("#timelineCaption").textContent = `${events.length} 个规则事件`;
  if (!events.length) {
    $("#eventTimeline").innerHTML =
      '<div class="rail-placeholder">该 Incident 没有可显示的事件。</div>';
    return;
  }
  $("#eventTimeline").innerHTML = events
    .map((event, index) => {
      const protocol = escapeHtml(event.protocol);
      return `
        <article class="timeline-item">
          <span class="timeline-sequence">${String(index + 1).padStart(2, "0")}</span>
          <div class="timeline-content">
            <div class="timeline-top">
              <span class="timeline-type">${escapeHtml(event.category)} / ${escapeHtml(event.sub_type)}</span>
              <time class="timeline-time">${formatTime(event.start_time)}</time>
            </div>
            <div class="timeline-flow">
              <span>${escapeHtml(event.src_ip)}:${escapeHtml(event.src_port)}</span>
              <b>→</b>
              <span>${escapeHtml(event.dst_ip)}:${escapeHtml(event.dst_port)}</span>
              <span>· ${protocol}</span>
            </div>
            <div class="timeline-stats">
              ${event.packet_count} 包 · ${Number(event.pps).toFixed(1)} pps ·
              ${formatBytes(event.byte_count)} · 严重度 ${event.severity}
            </div>
          </div>
        </article>
      `;
    })
    .join("");
}

function graphLayout(nodes) {
  const priority = {
    incident: 0,
    event: 1,
    ip: 2,
    attack_type: 3,
    protocol: 4,
    history_event: 5,
  };
  const selected = [...nodes]
    .sort((a, b) => (priority[a.type] ?? 9) - (priority[b.type] ?? 9))
    .slice(0, 34);
  const positions = new Map();
  const center = { x: 320, y: 150 };
  const incidentNode = selected.find((node) => node.type === "incident");
  if (incidentNode) positions.set(incidentNode.id, center);

  const inner = selected.filter(
    (node) => node.type === "event" && node.id !== incidentNode?.id,
  );
  const outer = selected.filter(
    (node) =>
      node.type !== "event" &&
      node.type !== "incident",
  );
  inner.forEach((node, index) => {
    const angle = -Math.PI / 2 + (index * Math.PI * 2) / Math.max(1, inner.length);
    positions.set(node.id, {
      x: center.x + Math.cos(angle) * 82,
      y: center.y + Math.sin(angle) * 82,
    });
  });
  outer.forEach((node, index) => {
    const angle =
      -Math.PI / 2 + 0.24 + (index * Math.PI * 2) / Math.max(1, outer.length);
    const radius = 132 + (index % 2) * 12;
    positions.set(node.id, {
      x: center.x + Math.cos(angle) * radius,
      y: center.y + Math.sin(angle) * radius * 0.72,
    });
  });
  return { selected: selected.filter((node) => positions.has(node.id)), positions };
}

function renderGraph() {
  const wrap = $("#graphWrap");
  const graph = state.graph;
  if (!graph || !graph.nodes?.length) {
    wrap.innerHTML =
      '<div class="rail-placeholder">该 Incident 暂无关系图。</div>';
    return;
  }
  const { selected, positions } = graphLayout(graph.nodes);
  const ids = new Set(positions.keys());
  const edges = graph.edges.filter(
    (edge) => ids.has(edge.source) && ids.has(edge.target),
  );
  $("#graphCaption").textContent =
    `${graph.nodes.length} 节点 · ${graph.edges.length} 关系` +
    (graph.truncated ? " · 已截断" : "");

  const edgeMarkup = edges
    .map((edge, index) => {
      const source = positions.get(edge.source);
      const target = positions.get(edge.target);
      const midX = (source.x + target.x) / 2;
      const midY = (source.y + target.y) / 2;
      const label =
        index < 16
          ? `<text class="graph-edge-label" x="${midX}" y="${midY - 3}" text-anchor="middle">${escapeHtml(edge.relation)}</text>`
          : "";
      return `<line class="graph-edge" x1="${source.x}" y1="${source.y}" x2="${target.x}" y2="${target.y}"></line>${label}`;
    })
    .join("");

  const nodeMarkup = selected
    .map((node) => {
      const position = positions.get(node.id);
      const radius = node.type === "incident" ? 15 : node.type === "event" ? 10 : 8;
      const label = String(node.label || node.id).slice(0, 18);
      return `
        <g class="graph-node" transform="translate(${position.x} ${position.y})">
          <circle r="${radius}" fill="${GRAPH_COLORS[node.type] || "#9aabb5"}"></circle>
          <text y="${radius + 12}" text-anchor="middle">${escapeHtml(label)}</text>
        </g>
      `;
    })
    .join("");

  wrap.innerHTML = `
    <svg viewBox="0 0 640 310" role="img" aria-label="Incident 证据关系图">
      ${edgeMarkup}
      ${nodeMarkup}
    </svg>
    <div class="graph-legend">
      <span><i style="background:${GRAPH_COLORS.incident}"></i>Incident</span>
      <span><i style="background:${GRAPH_COLORS.event}"></i>Event</span>
      <span><i style="background:${GRAPH_COLORS.ip}"></i>IP / 资产</span>
      <span><i style="background:${GRAPH_COLORS.attack_type}"></i>攻击类型</span>
      <span><i style="background:${GRAPH_COLORS.protocol}"></i>协议</span>
    </div>
  `;
}

function renderClaims() {
  const container = $("#claimList");
  const investigation = state.investigation;
  if (!investigation) {
    container.innerHTML =
      '<div class="rail-placeholder">完成调查后，这里会显示每条 Claim 及其证据引用。</div>';
    return;
  }
  if (!investigation.findings?.length) {
    container.innerHTML =
      '<div class="rail-placeholder">本次调查没有返回 Claim。</div>';
    return;
  }
  container.innerHTML = investigation.findings
    .map((claim, index) => {
      const refs = claim.evidence_refs || [];
      return `
        <article class="claim-item">
          <span class="claim-number">C${index + 1}</span>
          <div class="claim-body">
            <p class="claim-text">${escapeHtml(claim.text)}</p>
            <div class="ref-list">
              ${refs
                .map(
                  (ref) => `
                    <button
                      class="ref-link ${state.selectedRef === ref ? "selected" : ""}"
                      type="button"
                      data-ref="${escapeHtml(ref)}"
                    >${escapeHtml(ref)}</button>
                  `,
                )
                .join("")}
            </div>
          </div>
        </article>
      `;
    })
    .join("");
}

function prettyContent(content) {
  try {
    return JSON.stringify(JSON.parse(content), null, 2);
  } catch {
    return content;
  }
}

function renderEvidence() {
  const panel = $("#panel-evidence");
  if (!state.selectedInvestigationId) {
    panel.innerHTML =
      '<div class="panel-placeholder">选择一条调查后，这里会显示可追溯的证据编号与内容摘要。</div>';
    return;
  }
  const cited = new Set(state.investigation?.evidence_refs || []);
  const items = [...state.evidence].sort((a, b) => {
    const aCited = cited.has(a.ref) ? 0 : 1;
    const bCited = cited.has(b.ref) ? 0 : 1;
    return aCited - bCited;
  });
  if (!items.length) {
    panel.innerHTML =
      '<div class="panel-placeholder">这次调查没有登记证据。</div>';
    return;
  }
  panel.innerHTML = `
    <div class="evidence-summary">
      <span>已登记证据</span>
      <strong>${items.length} 项 · ${cited.size} 项被引用</strong>
    </div>
    ${items
      .map((item) => {
        const focused = state.selectedRef === item.ref;
        return `
          <article class="evidence-item ${focused ? "focused" : ""}" data-evidence-ref="${escapeHtml(item.ref)}">
            <div class="evidence-top">
              <span class="evidence-kind">${escapeHtml(item.kind)}</span>
              <span class="evidence-trust">${escapeHtml(TRUST_LABELS[item.trust_level] || item.trust_level)}</span>
            </div>
            <code class="evidence-ref">${escapeHtml(item.ref)}</code>
            <details ${focused ? "open" : ""}>
              <summary>${escapeHtml(item.title || "查看内容")}</summary>
              <pre>${escapeHtml(prettyContent(item.content))}</pre>
            </details>
          </article>
        `;
      })
      .join("")}
  `;
  if (state.selectedRef) {
    requestAnimationFrame(() => {
      const target = panel.querySelector(
        `[data-evidence-ref="${CSS.escape(state.selectedRef)}"]`,
      );
      target?.scrollIntoView({ block: "nearest", behavior: "smooth" });
    });
  }
}

function traceClass(kind, status) {
  if (status === "error") return "error";
  if (kind === "tool_call") return "tool";
  if (kind === "deterministic_check") return "check";
  return "";
}

function renderTrace() {
  const panel = $("#panel-trace");
  if (!state.selectedInvestigationId) {
    panel.innerHTML =
      '<div class="panel-placeholder">模型调用、工具调用、确定性检查和 Verifier 会按时间排列在这里。</div>';
    return;
  }
  if (!state.trace.length) {
    panel.innerHTML =
      '<div class="panel-placeholder">这次调查没有记录执行轨迹。</div>';
    return;
  }
  panel.innerHTML = `
    <div class="evidence-summary">
      <span>执行步骤</span>
      <strong>${state.trace.length} 条 Trace</strong>
    </div>
    <div class="trace-list">
      ${state.trace
        .map(
          (item) => `
            <article class="trace-item ${traceClass(item.kind, item.status)}">
              <div class="trace-head">
                <span class="trace-name">${escapeHtml(item.name)}</span>
                <span class="trace-duration">${formatDuration(item.duration_ms)}</span>
              </div>
              <span class="trace-kind">${escapeHtml(item.kind)} · ${escapeHtml(item.status)}</span>
              <details>
                <summary>查看详细数据</summary>
                <pre>${escapeHtml(JSON.stringify(item.payload, null, 2))}</pre>
              </details>
            </article>
          `,
        )
        .join("")}
    </div>
  `;
}

function switchTab(tab) {
  state.activeTab = tab;
  $$(".panel-tab").forEach((button) => {
    const active = button.dataset.tab === tab;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
  });
  $$(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `panel-${tab}`);
  });
}

async function loadInvestigationDetails() {
  if (!state.selectedInvestigationId) {
    state.investigation = null;
    state.evidence = [];
    state.trace = [];
    renderVerdict();
    renderClaims();
    renderEvidence();
    renderTrace();
    return;
  }
  state.investigation =
    state.investigations.find(
      (item) => item.investigation_id === state.selectedInvestigationId,
    ) || null;
  const [evidenceResponse, traceResponse] = await Promise.all([
    api(
      `/api/v1/investigations/${encodeURIComponent(
        state.selectedInvestigationId,
      )}/evidence`,
    ).catch(() => ({ evidence: [] })),
    api(
      `/api/v1/investigations/${encodeURIComponent(
        state.selectedInvestigationId,
      )}/trace`,
    ).catch(() => ({ trace: [] })),
  ]);
  state.evidence = evidenceResponse.evidence || [];
  state.trace = traceResponse.trace || [];
  renderInvestigationSelect();
  renderVerdict();
  renderClaims();
  renderEvidence();
  renderTrace();
}

async function selectInvestigation(id) {
  state.selectedInvestigationId = id || null;
  state.selectedRef = null;
  await loadInvestigationDetails();
}

async function selectIncident(incidentId) {
  const token = ++state.selectionToken;
  state.selectedIncidentId = incidentId;
  state.selectedRef = null;
  renderIncidentList();
  const [incident, graph, investigationResponse] = await Promise.all([
    api(`/api/v1/incidents/${encodeURIComponent(incidentId)}`),
    api(`/api/v1/incidents/${encodeURIComponent(incidentId)}/graph`).catch(
      () => null,
    ),
    api(
      `/api/v1/investigations?incident_id=${encodeURIComponent(
        incidentId,
      )}&limit=50`,
    ),
  ]);
  if (token !== state.selectionToken) return;
  state.incident = incident;
  state.graph = graph;
  state.investigations = investigationResponse.investigations || [];
  state.selectedInvestigationId =
    state.investigations[0]?.investigation_id || null;
  showCaseContent();
  renderCaseHeader();
  renderTimeline();
  renderGraph();
  await loadInvestigationDetails();
}

async function refreshAll({ preserveSelection = true } = {}) {
  const selected = preserveSelection ? state.selectedIncidentId : null;
  try {
    const [ready, health, stats, incidentsResponse] = await Promise.all([
      api("/health/ready"),
      api("/api/v1/health"),
      api("/api/v1/stats"),
      api("/api/v1/incidents?limit=200"),
    ]);
    state.ready = ready;
    state.health = health;
    state.stats = stats;
    state.incidents = incidentsResponse.incidents || [];
    renderStatus();
    renderStats();

    if (!state.incidents.length) {
      state.selectedIncidentId = null;
      renderIncidentList();
      showEmptyCase(
        "还没有 Incident。点击“载入演示并调查”，从一份合成 PCAP 开始。",
      );
      return;
    }
    const targetId =
      selected && state.incidents.some((item) => item.incident_id === selected)
        ? selected
        : state.incidents[0].incident_id;
    await selectIncident(targetId);
  } catch (error) {
    document.querySelector("#systemStatus").innerHTML =
      '<span class="status-chip error"><i></i><span>后端不可达</span></span>';
    showToast(`无法连接后端：${error.message}`, "error");
    renderIncidentList();
  }
}

async function runDemo(button) {
  const originalLabel = $(".button-label", button)?.textContent || "载入演示并调查";
  $$("#demoButton, #emptyDemoButton").forEach((item) => {
    item.disabled = true;
    if (item.id === "demoButton") item.classList.add("loading");
  });
  const label = $(".button-label", button);
  if (label) label.textContent = "正在检测与调查";
  $("#runNote").textContent =
    "正在生成 PCAP、聚合 Incident，并等待 Agent 完成 Tool Calling 与 Verifier 复核…";
  try {
    const result = await api("/api/v1/demo/run?concurrency=4", {
      method: "POST",
    });
    await refreshAll({ preserveSelection: false });
    const processed = result.processed_jobs ?? 0;
    showToast(
      processed > 0
        ? `演示数据已生成，${processed} 个调查任务已完成。`
        : "演示数据已生成；当前配置未启用模型，可查看检测与 Incident。",
    );
    $("#runNote").textContent =
      "演示流程已完成：PCAP → Event → Incident → Tool Calling → Verifier → Policy。";
  } catch (error) {
    showToast(`演示流程失败：${error.message}`, "error");
    $("#runNote").textContent = "演示流程失败，请检查后端日志和模型 API 配置。";
  } finally {
    $$("#demoButton, #emptyDemoButton").forEach((item) => {
      item.disabled = false;
    });
    $("#demoButton").classList.remove("loading");
    if (label) label.textContent = originalLabel;
  }
}

async function queueInvestigation() {
  if (!state.selectedIncidentId) return;
  const button = $("#investigateButton");
  button.disabled = true;
  try {
    const result = await api(
      `/api/v1/incidents/${encodeURIComponent(
        state.selectedIncidentId,
      )}/investigate`,
      { method: "POST" },
    );
    showToast(
      `调查任务已加入队列：${result.job_id}。请确认 Worker 正在运行。`,
      "warning",
    );
    $("#runNote").textContent =
      "调查任务已入队；独立 Worker 会按租约领取并执行。";
  } catch (error) {
    showToast(`无法创建调查任务：${error.message}`, "error");
  } finally {
    button.disabled = false;
  }
}

async function submitFeedback(event) {
  event.preventDefault();
  if (!state.selectedInvestigationId) {
    showToast("请先选择一条已完成的调查记录。", "warning");
    return;
  }
  const button = $("#feedbackSubmit");
  button.disabled = true;
  try {
    const label = $('input[name="label"]:checked').value;
    const result = await api(
      `/api/v1/investigations/${encodeURIComponent(
        state.selectedInvestigationId,
      )}/feedback`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          label,
          analyst: $("#analystInput").value.trim() || "演示分析员",
          note: $("#feedbackNote").value.trim(),
        }),
      },
    );
    $("#feedbackNote").value = "";
    showToast(`反馈已保存：${result.feedback_id}`);
  } catch (error) {
    showToast(`反馈提交失败：${error.message}`, "error");
  } finally {
    button.disabled = false;
  }
}

function bindEvents() {
  $("#refreshButton").addEventListener("click", () => refreshAll());
  $("#demoButton").addEventListener("click", (event) =>
    runDemo(event.currentTarget),
  );
  $("#emptyDemoButton").addEventListener("click", (event) =>
    runDemo(event.currentTarget),
  );
  $("#investigateButton").addEventListener("click", queueInvestigation);
  $("#feedbackForm").addEventListener("submit", submitFeedback);

  $("#incidentList").addEventListener("click", (event) => {
    const button = event.target.closest("[data-incident-id]");
    if (button) selectIncident(button.dataset.incidentId);
  });

  $(".filter-row").addEventListener("click", (event) => {
    const button = event.target.closest("[data-filter]");
    if (!button) return;
    state.filter = button.dataset.filter;
    $$(".filter-button").forEach((item) =>
      item.classList.toggle("active", item === button),
    );
    renderIncidentList();
  });

  $("#investigationSelect").addEventListener("change", (event) => {
    selectInvestigation(event.target.value || null);
  });

  $(".panel-tabs").addEventListener("click", (event) => {
    const button = event.target.closest("[data-tab]");
    if (button) switchTab(button.dataset.tab);
  });

  $("#caseContent").addEventListener("click", (event) => {
    const reference = event.target.closest(".ref-link");
    if (!reference) return;
    state.selectedRef = reference.dataset.ref;
    renderClaims();
    switchTab("evidence");
    renderEvidence();
  });
}

bindEvents();
refreshAll();
