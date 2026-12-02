// Feature A: Data Preprocessing & Analysis Module Telemetry & Vector Inspector
let latestInspectedFlows = [];
let latestFeatureColumns = [];
let pinnedFlowSeq = null;

async function fetchPreprocessingStats() {
  if (typeof isRedirecting !== 'undefined' && isRedirecting) return;

  try {
    const res = await fetch('/api/preprocessing/stats');
    if (!res.ok) return;
    const data = await res.json();
    updatePreprocessingUI(data);
  } catch (err) {
    // Ignore transient network errors while offline
  }
}

function updatePreprocessingUI(data) {
  latestFeatureColumns = Array.isArray(data.feature_columns) ? data.feature_columns : [];
  latestInspectedFlows = Array.isArray(data.recent_inspected_flows) ? data.recent_inspected_flows : [];

  const elFeatCnt = document.getElementById('prep-feature-count');
  if (elFeatCnt) elFeatCnt.innerText = `${data.feature_count || 0} Features`;

  const elScaler = document.getElementById('prep-scaler-status');
  if (elScaler) {
    elScaler.innerText = data.scaler_loaded
      ? data.scaler_type
      : 'Scaler not loaded';
  }

  const proto = data.protocol_distribution || {};
  const elProto = document.getElementById('prep-proto-summary');
  if (elProto) {
    elProto.innerText = `TCP: ${proto.TCP || 0} \u2022 UDP: ${proto.UDP || 0} \u2022 ICMP: ${proto.ICMP || 0}`;
  }

  const src = data.source_distribution || {};
  const elSrc = document.getElementById('prep-source-summary');
  if (elSrc) {
    elSrc.innerText = `Live: ${src.live || 0} \u2022 CNS2022 Replay: ${src.cns2022_test_replay || 0}`;
  }

  const elEdge = document.getElementById('prep-edge-summary');
  if (elEdge) {
    elEdge.innerText = `${data.single_packet_flows || 0} 1-pkt \u2022 ${data.zero_duration_flows || 0} zero-dur`;
  }

  const elTimeout = document.getElementById('prep-timeout-summary');
  if (elTimeout) {
    elTimeout.innerText = `${data.flow_timeout_seconds}s idle timeout \u2022 ${data.flow_max_packets} max pkts`;
  }

  const q = data.db_write_queue || {};
  const elQ = document.getElementById('prep-queue-summary');
  if (elQ) {
    elQ.innerText = `${q.written || 0} written \u2022 ${q.pending || 0} pending`;
  }

  const elQP = document.getElementById('prep-queue-policy');
  if (elQP) {
    elQP.innerText = `${q.dropped || 0} dropped \u2022 ${q.overflow_policy || 'drop_newest'} (cap ${q.capacity || 0})`;
  }

  renderInspectedFlowVector();
}

function inspectFlowBySeq(flowSeq) {
  pinnedFlowSeq = flowSeq;
  const btnUnpin = document.getElementById('btn-unpin-flow');
  if (btnUnpin) btnUnpin.style.display = 'inline-block';
  renderInspectedFlowVector();
}

function clearPinnedFlow() {
  pinnedFlowSeq = null;
  const btnUnpin = document.getElementById('btn-unpin-flow');
  if (btnUnpin) btnUnpin.style.display = 'none';
  renderInspectedFlowVector();
}

function renderInspectedFlowVector() {
  const tbody = document.getElementById('feature-vector-tbody');
  const metaEl = document.getElementById('inspector-flow-meta');
  if (!tbody) return;

  if (!latestInspectedFlows.length || !latestFeatureColumns.length) {
    return;
  }

  let selected = null;
  if (pinnedFlowSeq !== null) {
    selected = latestInspectedFlows.find(f => f.flow_seq === pinnedFlowSeq) || null;
  }
  if (!selected) {
    selected = latestInspectedFlows[latestInspectedFlows.length - 1];
  }

  if (metaEl) {
    const srcTag = selected.source === 'cns2022_test_replay' ? 'CNS2022 Test Replay' : 'Live Npcap';
    metaEl.innerText = `Flow #${selected.flow_seq} [${srcTag}] \u2022 ${selected.src} \u2192 ${selected.dst} (${selected.protocol}) \u2022 ${selected.label} (${selected.confidence}, ${selected.latency_ms} ms)`;
  }

  const raw = selected.raw_features || {};
  const scaled = selected.scaled_features || {};

  let rows = '';
  latestFeatureColumns.forEach((col, idx) => {
    const rVal = raw[col] !== undefined ? raw[col] : 0;
    const sVal = scaled[col] !== undefined ? scaled[col] : 0;
    const zColor = Math.abs(sVal) >= 3.0 ? 'color: var(--accent-amber); font-weight: 600;' : 'color: var(--accent-cyan);';
    rows += `
      <tr>
        <td style="color: var(--text-dim); font-family: var(--font-mono); font-size: 0.75rem;">${idx + 1}</td>
        <td style="font-family: var(--font-mono); font-size: 0.78rem;"><code>${col}</code></td>
        <td style="font-family: var(--font-mono); font-size: 0.78rem;">${rVal}</td>
        <td style="font-family: var(--font-mono); font-size: 0.78rem; ${zColor}">${sVal > 0 ? '+' : ''}${Number(sVal).toFixed(4)}</td>
      </tr>`;
  });
  tbody.innerHTML = rows;
}

window.fetchPreprocessingStats = fetchPreprocessingStats;
window.inspectFlowBySeq = inspectFlowBySeq;
window.clearPinnedFlow = clearPinnedFlow;

document.addEventListener('DOMContentLoaded', () => {
  if (document.getElementById('feature-vector-tbody')) {
    fetchPreprocessingStats();
    setInterval(fetchPreprocessingStats, 1500);
  }
});
