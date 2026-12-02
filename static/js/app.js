// Global state and telemetry management
let currentActiveIncident = null;
let latestRecentAlerts = [];
let isRedirecting = false;
let hostingOffline = false;
let isSnifferRunning = false;
let isSnifferPending = false;

// Telemetry Poller & Host Connection Monitor
async function fetchTelemetry() {
  if (isRedirecting) return;

  try {
    const res = await fetch('/api/stats');

    // 1. Session invalidation (server stopped, restarted, superseded, or terminated by admin)
    if (res.status === 401) {
      isRedirecting = true;
      const data = await res.json().catch(() => ({}));
      if (data.redirect) {
        window.location.href = data.redirect;
        return;
      }
      let reason = 'restarted';
      if (data.error === 'session_terminated') reason = 'terminated';
      else if (data.error === 'session_superseded') reason = 'superseded';
      window.location.href = `/login?reason=${reason}`;
      return;
    }

    // 2. Redirected to login by backend
    if (res.redirected && res.url.includes('/login')) {
      isRedirecting = true;
      window.location.href = res.url;
      return;
    }

    if (!res.ok) return;
    const data = await res.json();

    // If server was previously offline and came back, check authentication
    if (hostingOffline) {
      hostingOffline = false;
      const authRes = await fetch('/api/auth/status').then(r => r.json()).catch(() => ({ authenticated: false }));
      if (!authRes.authenticated) {
        isRedirecting = true;
        window.location.href = '/login?reason=restarted';
        return;
      }
    }

    updateDashboardUI(data);
  } catch (err) {
    // Hosting process stopped (e.g. Ctrl+C in terminal)
    hostingOffline = true;
    const statusText = document.getElementById('live-status-text');
    const pulseDot = document.getElementById('pulse-dot');
    if (statusText) statusText.innerText = "HOSTING STOPPED";
    if (pulseDot) {
      pulseDot.className = "pulse-dot inactive";
      pulseDot.style.backgroundColor = "#dc3545";
    }
  }
}

function updateDashboardUI(data) {
  // Update Top Metrics
  const elPkts = document.getElementById('stat-total-packets');
  if (elPkts) elPkts.innerText = data.total_packets.toLocaleString();

  const elFlows = document.getElementById('stat-total-flows');
  if (elFlows) elFlows.innerText = data.total_flows.toLocaleString();

  const elActiveFlows = document.getElementById('stat-active-flows');
  if (elActiveFlows) elActiveFlows.innerText = data.active_flows_in_buffer;

  const elAttacks = document.getElementById('stat-total-attacks');
  if (elAttacks) elAttacks.innerText = data.total_attacks.toLocaleString();

  // Feature D: Wire previously static Critical count & live Inference Latency KPIs
  const elCritical = document.getElementById('stat-critical-count');
  if (elCritical) {
    elCritical.innerText = (data.critical_alerts_count || 0).toLocaleString();
  }

  const elLatency = document.getElementById('stat-latency');
  const elLatencySub = document.getElementById('stat-latency-sub');
  if (elLatency) {
    if (data.avg_latency_ms !== null && data.avg_latency_ms !== undefined) {
      elLatency.innerText = `${Number(data.avg_latency_ms).toFixed(2)} ms`;
      if (elLatencySub) {
        const p95Text = data.p95_latency_ms !== null && data.p95_latency_ms !== undefined
          ? `P95: ${Number(data.p95_latency_ms).toFixed(2)} ms`
          : 'Live measured';
        elLatencySub.innerText = `${p95Text} \u2022 Random Forest (${data.feature_count || 25} features)`;
      }
    } else {
      elLatency.innerText = '-- ms';
      if (elLatencySub) elLatencySub.innerText = `Waiting for first flow (${data.feature_count || 25} features)`;
    }
  }

  const elArchFeat = document.getElementById('arch-feature-count');
  if (elArchFeat && data.feature_count) {
    elArchFeat.innerText = data.feature_count;
  }

  // Status & Rates
  const thHist = data.throughput_history;
  if (thHist && thHist.length > 0) {
    const latest = thHist[thHist.length - 1];
    const elPps = document.getElementById('stat-live-pps');
    if (elPps) elPps.innerText = latest.pps.toFixed(1);
  }

  // Sniffer Engine State
  const statusText = document.getElementById('live-status-text');
  const pulseDot = document.getElementById('pulse-dot');
  const badgeStatus = document.getElementById('engine-status-badge');
  const btnToggle = document.getElementById('btn-toggle-sniffer');
  const iconPlay = document.getElementById('icon-sniffer-play');
  const iconStop = document.getElementById('icon-sniffer-stop');
  const btnLabel = document.getElementById('btn-sniffer-label');
  const elIface = document.getElementById('engine-iface-name');

  if (elIface) elIface.innerText = data.interface || 'Default Interface';

  isSnifferRunning = Boolean(data.is_running);

  if (data.is_running) {
    if (statusText) statusText.innerText = "SNIFFING LIVE";
    if (pulseDot) { pulseDot.className = "pulse-dot"; }
    if (badgeStatus) { badgeStatus.className = "badge badge-info"; badgeStatus.innerText = "RUNNING"; }
    
    // Update toggle button visuals if not currently awaiting an API response
    if (btnToggle && !isSnifferPending) {
      btnToggle.className = "btn btn-danger btn-sm";
      btnToggle.disabled = false;
      if (iconPlay) iconPlay.style.display = "none";
      if (iconStop) iconStop.style.display = "inline";
      if (btnLabel) btnLabel.innerText = "Stop Sniffer";
    }
  } else {
    if (statusText) statusText.innerText = "ENGINE IDLE";
    if (pulseDot) { pulseDot.className = "pulse-dot inactive"; }
    if (badgeStatus) { badgeStatus.className = "badge badge-medium"; badgeStatus.innerText = "IDLE"; }
    
    // Update toggle button visuals if not currently awaiting an API response
    if (btnToggle && !isSnifferPending) {
      btnToggle.className = "btn btn-primary btn-sm";
      btnToggle.disabled = false;
      if (iconPlay) iconPlay.style.display = "inline";
      if (iconStop) iconStop.style.display = "none";
      if (btnLabel) btnLabel.innerText = "Start Live Sniffer";
    }
  }

  // Update Live Alerts Table (Dashboard Page with Feature D Interactive Filtering)
  if (data.recent_alerts) {
    latestRecentAlerts = data.recent_alerts;
    renderFilteredAlerts();
  }

  // Update Raw Packets Feed (Traffic Monitor Page)
  const tbodyPkts = document.getElementById('raw-packets-tbody');
  if (tbodyPkts && data.recent_packets) {
    const badgePkt = document.getElementById('packet-count-badge');
    if (badgePkt) badgePkt.innerText = `${data.total_packets} packets`;

    if (data.recent_packets.length > 0) {
      let pktRows = "";
      const reversedPkts = [...data.recent_packets].reverse();
      reversedPkts.forEach(p => {
        pktRows += `
          <tr>
            <td style="font-family: var(--font-mono); font-size: 0.75rem;">${p.time}</td>
            <td><span class="badge badge-medium">${p.proto}</span></td>
            <td style="font-family: var(--font-mono); font-size: 0.78rem;">${p.src}</td>
            <td style="font-family: var(--font-mono); font-size: 0.78rem;">${p.dst}</td>
            <td>${p.length} B</td>
          </tr>`;
      });
      tbodyPkts.innerHTML = pktRows;
    }
  }

  // Update Extracted Flows Feed (Traffic Monitor Page)
  const tbodyFlows = document.getElementById('flows-tbody');
  if (tbodyFlows && data.recent_flows) {
    const badgeFlow = document.getElementById('flow-count-badge');
    if (badgeFlow) badgeFlow.innerText = `${data.total_flows} flows`;

    if (data.recent_flows.length > 0) {
      let flowRows = "";
      const reversedFlows = [...data.recent_flows].reverse();
      reversedFlows.forEach(fl => {
        const labelBadge = fl.is_malicious ? `<span class="badge badge-critical">${fl.label}</span>` : `<span class="badge badge-info">NORMAL</span>`;
        const inspectBtn = fl.flow_seq
          ? `<button class="btn btn-secondary btn-sm" onclick="inspectFlowBySeq(${fl.flow_seq})" title="Inspect 25-feature raw &amp; standardized vector">Inspect (${fl.latency_ms}ms)</button>`
          : `<span style="color: var(--accent-green);">${fl.latency_ms} ms</span>`;
        flowRows += `
          <tr>
            <td style="font-family: var(--font-mono); font-size: 0.75rem;">
              ${fl.src} &rarr; ${fl.dst} (${fl.protocol})
            </td>
            <td>${fl.duration}s</td>
            <td>${fl.packets} pkts (${fl.bytes} B)</td>
            <td>${labelBadge} <small style="color:var(--text-dim);">${fl.confidence}</small></td>
            <td>${inspectBtn}</td>
          </tr>`;
      });
      tbodyFlows.innerHTML = flowRows;
    }
  }

  // Update Charts if active
  if (window.updateChartsWithData) {
    window.updateChartsWithData(data);
  }
}

function renderFilteredAlerts() {
  const tbodyAlerts = document.getElementById('live-alerts-tbody');
  if (!tbodyAlerts) return;

  if (!latestRecentAlerts || latestRecentAlerts.length === 0) {
    tbodyAlerts.innerHTML = `
      <tr>
        <td colspan="7" style="text-align: center; color: var(--text-dim); padding: 2rem;">
          Listening for network traffic... No active intrusion alerts detected.
        </td>
      </tr>`;
    return;
  }

  const sevFilter = (document.getElementById('alert-filter-severity')?.value || 'ALL');
  const catFilter = (document.getElementById('alert-filter-category')?.value || 'ALL');
  const searchTerm = (document.getElementById('alert-filter-search')?.value || '').trim().toLowerCase();

  const filtered = [...latestRecentAlerts].reverse().filter(al => {
    if (sevFilter !== 'ALL' && al.severity !== sevFilter) return false;
    if (catFilter !== 'ALL' && al.attack_type !== catFilter) return false;
    if (searchTerm) {
      const hay = `${al.src_ip} ${al.dst_ip}:${al.dst_port} ${al.attack_type} ${al.severity}`.toLowerCase();
      if (!hay.includes(searchTerm)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    tbodyAlerts.innerHTML = `
      <tr>
        <td colspan="7" style="text-align: center; color: var(--text-dim); padding: 1.5rem;">
          No alerts match the current filter criteria.
        </td>
      </tr>`;
    return;
  }

  let rows = "";
  filtered.forEach(al => {
    const sevClass = (al.severity || 'Medium').toLowerCase();
    rows += `
      <tr>
        <td style="font-family: var(--font-mono); font-size: 0.78rem;">${al.timestamp.split(' ')[1] || al.timestamp}</td>
        <td><strong>${al.attack_type}</strong></td>
        <td><span class="badge badge-${sevClass}">${al.severity}</span></td>
        <td style="color: var(--accent-red); font-weight: 600;">${al.src_ip}</td>
        <td>${al.dst_ip}:${al.dst_port}</td>
        <td style="color: var(--accent-cyan); font-weight: 600;">${al.confidence}</td>
        <td>
          <button class="btn btn-secondary btn-sm" onclick='openModalWithAlert(${JSON.stringify(al)})'>
            Containment Plan
          </button>
        </td>
      </tr>`;
  });
  tbodyAlerts.innerHTML = rows;
}
window.renderFilteredAlerts = renderFilteredAlerts;

// Unified single-button sniffer toggle with anti-spam protection
async function handleSnifferToggle() {
  if (isSnifferPending) return; // Prevent spam clicks while transition is underway

  const btnToggle = document.getElementById('btn-toggle-sniffer');
  const btnLabel = document.getElementById('btn-sniffer-label');
  const shouldStart = !isSnifferRunning;
  const endpoint = shouldStart ? '/api/sniffer/start' : '/api/sniffer/stop';

  // Immediately lock and grey out button to prevent duplicate clicks
  isSnifferPending = true;
  if (btnToggle) {
    btnToggle.disabled = true;
  }
  if (btnLabel) {
    btnLabel.innerText = shouldStart ? "Starting engine..." : "Stopping engine...";
  }

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const result = await res.json().catch(() => ({}));
    if (result.error) {
      alert("Packet capture engine notice: " + result.error);
    }
  } catch (err) {
    alert("Error communicating with packet capture engine: " + err);
  } finally {
    isSnifferPending = false;
    await fetchTelemetry();
  }
}

// Legacy alias for compatibility
function toggleSniffer(start) {
  handleSnifferToggle();
}

// Traffic simulation trigger
async function triggerSimulation(attackType, count = 1) {
  try {
    const res = await fetch('/api/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ attack_type: attackType, count: count })
    });
    const result = await res.json();
    fetchTelemetry();
  } catch (err) {
    console.error("Traffic simulation error:", err);
  }
}

// Modal actions
function openModalWithAlert(al) {
  currentActiveIncident = al;
  const recom = al.recommendation;
  
  document.getElementById('modal-title').innerText = `${al.attack_type} Incident (#${al.id || 'LIVE'})`;
  document.getElementById('modal-src-ip').innerText = al.src_ip;
  document.getElementById('modal-dst-target').innerText = `${al.dst_ip}:${al.dst_port} (${al.protocol})`;
  document.getElementById('modal-confidence').innerText = al.confidence;
  document.getElementById('modal-cwe').innerText = recom.cwe_id || 'CWE Security Violation';

  const sevBadge = document.getElementById('modal-severity-badge');
  sevBadge.innerText = al.severity.toUpperCase();
  sevBadge.className = `badge badge-${al.severity.toLowerCase()}`;

  const stepsCont = document.getElementById('modal-steps-container');
  stepsCont.innerHTML = `<ul style="padding-left: 1.2rem;">${recom.steps.map(s => `<li>${s}</li>`).join('')}</ul>`;

  const codeEl = document.getElementById('modal-code-syntax');
  codeEl.innerText = recom.firewall_rules.windows_netsh || recom.firewall_rules.linux_iptables;

  document.getElementById('modal-port-guide').innerText = recom.port_inspection_guide;

  document.getElementById('incident-modal').style.display = 'flex';
}

function closeModal() {
  document.getElementById('incident-modal').style.display = 'none';
  currentActiveIncident = null;
}

function copyModalCode() {
  const code = document.getElementById('modal-code-syntax').innerText;
  navigator.clipboard.writeText(code).then(() => {
    alert("Firewall rule syntax copied to clipboard!");
  });
}

async function executeMitigationFromModal() {
  if (!currentActiveIncident || !currentActiveIncident.id) {
    alert("Cannot execute mitigation without an existing incident reference ID.");
    return;
  }
  
  try {
    const res = await fetch('/api/mitigate/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        incident_id: currentActiveIncident.id,
        action_type: 'firewall_block',
        platform: 'windows_netsh'
      })
    });
    const data = await res.json();
    if (data.success) {
      alert(`Mitigation command logged (Status: ${data.status}). Action ID #${data.action_id} recorded in SOC audit log.\nApply command manually on target host/firewall.`);
      closeModal();
      if (window.location.pathname.includes('/mitigation')) {
        window.location.reload();
      } else {
        fetchTelemetry();
      }
    } else {
      alert("Mitigation logging failed: " + data.message);
    }
  } catch (err) {
    alert("Error logging mitigation command: " + err);
  }
}

// Responsive Mobile Navigation Setup
function initMobileNavigation() {
  const toggleBtn = document.getElementById('mobile-nav-toggle');
  const navMenu = document.getElementById('main-nav');
  const backdrop = document.getElementById('nav-backdrop');
  if (!toggleBtn || !navMenu) return;

  const iconMenu = toggleBtn.querySelector('.icon-menu');
  const iconClose = toggleBtn.querySelector('.icon-close');

  function openNav() {
    navMenu.classList.add('open');
    toggleBtn.classList.add('active');
    toggleBtn.setAttribute('aria-expanded', 'true');
    if (backdrop) backdrop.classList.add('visible');
    if (iconMenu) iconMenu.style.display = 'none';
    if (iconClose) iconClose.style.display = 'block';
  }

  function closeNav() {
    navMenu.classList.remove('open');
    toggleBtn.classList.remove('active');
    toggleBtn.setAttribute('aria-expanded', 'false');
    if (backdrop) backdrop.classList.remove('visible');
    if (iconMenu) iconMenu.style.display = 'block';
    if (iconClose) iconClose.style.display = 'none';
  }

  toggleBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (navMenu.classList.contains('open')) {
      closeNav();
    } else {
      openNav();
    }
  });

  if (backdrop) {
    backdrop.addEventListener('click', closeNav);
  }

  // Close when clicking nav links
  navMenu.querySelectorAll('a').forEach(link => {
    link.addEventListener('click', () => {
      if (window.innerWidth <= 992) closeNav();
    });
  });

  // Close on Escape key
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeNav();
  });

  // Close on window resize to desktop
  window.addEventListener('resize', () => {
    if (window.innerWidth > 992 && navMenu.classList.contains('open')) {
      closeNav();
    }
  });
}

// Start polling and interactions on load
document.addEventListener('DOMContentLoaded', () => {
  initMobileNavigation();
  fetchTelemetry();
  setInterval(fetchTelemetry, 1500);
});

