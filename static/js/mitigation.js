async function showMitigationDetail(incidentId) {
  try {
    const res = await fetch(`/api/incidents/${incidentId}`);
    if (!res.ok) {
      alert("Incident details could not be retrieved.");
      return;
    }
    const data = await res.json();
    const inc = data.incident;
    const recom = data.recommendation;

    const modalAlertObj = {
      id: inc.id,
      timestamp: inc.timestamp,
      src_ip: inc.src_ip,
      dst_ip: inc.dst_ip,
      src_port: inc.src_port,
      dst_port: inc.dst_port,
      protocol: inc.protocol,
      attack_type: inc.predicted_label,
      severity: inc.severity,
      confidence: `${(inc.confidence * 100).toFixed(1)}%`,
      recommendation: recom
    };

    // If modal elements exist on page, open modal
    const modalEl = document.getElementById('incident-modal');
    if (modalEl) {
      openModalWithAlert(modalAlertObj);
    } else {
      // Build on-the-fly alert modal if inspecting from mitigation page
      let msg = `Incident #${inc.id} [${inc.predicted_label} - ${inc.severity}]\n\n`;
      msg += `Attacker: ${inc.src_ip} -> Target: ${inc.dst_ip}:${inc.dst_port}\n`;
      msg += `Confidence: ${(inc.confidence * 100).toFixed(1)}%\n\n`;
      msg += `Windows Firewall Command:\n${recom.firewall_rules.windows_netsh}\n\n`;
      msg += `Linux Iptables Command:\n${recom.firewall_rules.linux_iptables}\n\n`;
      msg += `Steps:\n${recom.steps.join('\n')}`;
      alert(msg);
    }
  } catch (err) {
    alert("Error fetching mitigation details: " + err);
  }
}

async function applyQuickMitigation(incidentId, platform = 'windows_netsh') {
  if (!confirm(`Log recommended containment command for Incident #${incidentId} using ${platform}? (Advisory only — apply manually on host/firewall)`)) return;

  try {
    const res = await fetch('/api/mitigate/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        incident_id: incidentId,
        action_type: 'firewall_block',
        platform: platform
      })
    });
    const data = await res.json();
    if (data.success) {
      alert(`Mitigation command logged (Status: ${data.status}). Action ID #${data.action_id}.\nApply manually:\n${data.command_syntax}`);
      window.location.reload();
    } else {
      alert("Mitigation logging failed: " + data.message);
    }
  } catch (err) {
    alert("Error logging mitigation command: " + err);
  }
}

