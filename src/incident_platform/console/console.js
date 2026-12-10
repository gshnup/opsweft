(function () {
  "use strict";

  let authToken = "";
  let selectedIncidentId = null;

  const tokenInput = document.getElementById("token-input");
  const authForm = document.getElementById("auth-form");
  const refreshBtn = document.getElementById("refresh-btn");
  const statusBanner = document.getElementById("status-banner");
  const healthSummary = document.getElementById("health-summary");
  const resetBreakerBtn = document.getElementById("reset-breaker-btn");
  const incidentCountsEl = document.getElementById("incident-counts");
  const queueCountsEl = document.getElementById("queue-counts");
  const approvalsListEl = document.getElementById("approvals-list");
  const approvalCountEl = document.getElementById("approval-count");
  const statusFilterEl = document.getElementById("status-filter");
  const incidentsListEl = document.getElementById("incidents-list");
  const incidentDetailEl = document.getElementById("incident-detail");
  const selectedIdEl = document.getElementById("selected-id");

  function clearEl(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function showBanner(msg, isError) {
    statusBanner.textContent = msg;
    statusBanner.className = isError ? "banner error" : "banner";
  }

  async function apiFetch(path, options) {
    const opts = options || {};
    const headers = Object.assign(
      { Authorization: "Bearer " + authToken },
      opts.headers || {}
    );
    const resp = await fetch(path, Object.assign({}, opts, { headers: headers }));
    const data = await resp.json().catch(function () { return {}; });
    if (!resp.ok) {
      const err = new Error(data.detail || "HTTP " + resp.status);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function resetConsoleViews() {
    authToken = "";
    selectedIncidentId = null;
    refreshBtn.disabled = true;
    resetBreakerBtn.className = "btn-danger hidden";
    selectedIdEl.textContent = "None selected";
    healthSummary.textContent = "Connect with an operator token to inspect state.";
    incidentCountsEl.textContent = "—";
    queueCountsEl.textContent = "—";
    approvalCountEl.textContent = "0";
    approvalsListEl.textContent = "Connect to view pending approvals.";
    incidentsListEl.textContent = "Connect to load incidents.";
    incidentDetailEl.textContent = "Select an incident to inspect telemetry, grounded AI synthesis, deterministic policy decision, remediation history, recovery verification, and hash-chained audit trail.";
  }

  function statusClass(val) {
    const up = String(val || "").toUpperCase();
    if (up === "RECOVERED" || up === "OK" || up === "VERIFIED_RECOVERED" || up === "SUCCEEDED") return "ok";
    if (up === "ESCALATED" || up === "UNAVAILABLE" || up === "FAILED" || up === "VERIFICATION_FAILED" || up === "CRITICAL") return "danger";
    if (up === "AWAITING_APPROVAL" || up === "WARNING" || up === "DRY_RUN_LOGGED") return "warn";
    return "accent";
  }

  function renderPillMap(el, countsObj) {
    clearEl(el);
    const entries = Object.entries(countsObj || {}).filter(function (kv) { return kv[1] > 0; });
    if (!entries.length) {
      el.appendChild(makeEl("span", "muted", "All counts at 0"));
      return;
    }
    entries.forEach(function (kv) {
      el.appendChild(makeEl("span", "pill " + statusClass(kv[0]), kv[0] + ": " + kv[1]));
    });
  }

  function renderHealth(overview) {
    clearEl(healthSummary);
    const h = overview.health || {};
    const flags = overview.runtime_flags || {};
    const breakerOpen = Boolean(h.circuit_breaker && h.circuit_breaker.open);
    const aiLabel = flags.llm_provider === "ollama"
      ? flags.llm_provider + " (" + flags.ollama_model + ")"
      : String(flags.llm_provider || "disabled");
    const dbLabel = h.storage_backend === "postgres" ? "PostgreSQL" : "SQLite WAL";
    const dbHealthy = h.db_ok !== undefined ? h.db_ok : h.sqlite_ok;
    const rows = [
      [dbLabel, dbHealthy ? "healthy" : "degraded"],
      ["Audit Hash Chain", h.audit_chain_valid ? "verified" : "MISMATCH"],
      ["Execution Mode", flags.dry_run ? "DRY_RUN=true (safe default)" : "LIVE ANSIBLE ALLOWED"],
      ["Auto-Remediate", String(Boolean(flags.auto_remediate))],
      ["AI Provider", aiLabel],
      ["Slack Delivery", flags.slack_live ? "live_slack" : "disabled / console fallback"],
      ["DQN Mode", flags.dqn_mode || "disabled"],
      ["Circuit Breaker", breakerOpen ? "OPEN (blocked)" : "closed"],
    ];
    rows.forEach(function (pair) {
      const p = makeEl("div", "kv-row");
      p.appendChild(makeEl("strong", "", pair[0] + ": "));
      p.appendChild(makeEl("span", "mono", pair[1]));
      healthSummary.appendChild(p);
    });
    resetBreakerBtn.className = breakerOpen ? "btn-danger" : "btn-danger hidden";
  }

  async function submitDecision(item, choice) {
    try {
      const res = await apiFetch("/api/v1/approvals/" + encodeURIComponent(item.approval_id) + "/decision", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision: choice,
          incident_id: item.incident_id,
          decision_id: item.decision_id,
          requested_action: item.requested_action,
          target_host: item.target_host,
          comment: "Submitted via OpsWeft Operator Console"
        }),
      });
      showBanner("Approval " + item.approval_id + " -> " + (res.status || choice), false);
      await loadAll();
    } catch (err) {
      showBanner("Approval action failed: " + err.message, true);
    }
  }

  function renderApprovals(items) {
    approvalCountEl.textContent = String(items.length);
    clearEl(approvalsListEl);
    if (!items.length) {
      approvalsListEl.appendChild(makeEl("span", "muted", "No pending approvals."));
      return;
    }
    const table = makeEl("table");
    const thead = makeEl("thead");
    const hrow = makeEl("tr");
    ["Approval", "Incident", "Service / Host", "Action", "Reason", "Expires", "Actions"].forEach(function (h) {
      hrow.appendChild(makeEl("th", "", h));
    });
    thead.appendChild(hrow);
    table.appendChild(thead);

    const tbody = makeEl("tbody");
    items.forEach(function (item) {
      const tr = makeEl("tr");
      tr.appendChild(makeEl("td", "mono", item.approval_id));
      const incBtn = makeEl("button", "btn-secondary mono", item.incident_id);
      incBtn.type = "button";
      incBtn.addEventListener("click", function () { loadIncidentDetail(item.incident_id); });
      const tdInc = makeEl("td");
      tdInc.appendChild(incBtn);
      tr.appendChild(tdInc);
      tr.appendChild(makeEl("td", "", (item.service || "") + " / " + item.target_host));
      tr.appendChild(makeEl("td", "mono", item.requested_action));
      tr.appendChild(makeEl("td", "mono", item.decision_reason || "POLICY_GATE"));
      tr.appendChild(makeEl("td", "mono", item.expires_at + (item.is_expired ? " (EXPIRED)" : "")));

      const tdAct = makeEl("td", "action-group");
      const approveBtn = makeEl("button", "btn-primary", item.is_expired ? "Expired" : "Approve");
      approveBtn.type = "button";
      approveBtn.disabled = Boolean(item.is_expired);
      approveBtn.addEventListener("click", function () { submitDecision(item, "approve"); });
      const rejectBtn = makeEl("button", "btn-secondary", "Reject");
      rejectBtn.type = "button";
      rejectBtn.addEventListener("click", function () { submitDecision(item, "reject"); });
      tdAct.appendChild(approveBtn);
      tdAct.appendChild(rejectBtn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    approvalsListEl.appendChild(table);
  }

  function renderIncidents(items) {
    clearEl(incidentsListEl);
    if (!items.length) {
      incidentsListEl.appendChild(makeEl("span", "muted", "No incidents match this filter."));
      return;
    }
    items.forEach(function (inc) {
      const btn = makeEl("button", "inc-item" + (inc.incident_id === selectedIncidentId ? " selected" : ""));
      btn.type = "button";
      btn.addEventListener("click", function () { loadIncidentDetail(inc.incident_id); });

      const top = makeEl("div", "card-head");
      top.appendChild(makeEl("strong", "mono", inc.incident_id));
      top.appendChild(makeEl("span", "pill " + statusClass(inc.status), inc.status));
      btn.appendChild(top);

      btn.appendChild(makeEl("div", "", inc.alertname + " — " + inc.service + " (" + inc.instance + ")"));
      const meta = makeEl("div", "pill-wrap");
      meta.appendChild(makeEl("span", "pill " + statusClass(inc.severity), "Alert Severity: " + String(inc.severity).toUpperCase()));
      meta.appendChild(makeEl("span", "muted mono", inc.opened_at));
      btn.appendChild(meta);
      incidentsListEl.appendChild(btn);
    });
  }

  function appendBlock(parent, title) {
    const block = makeEl("div", "section-block");
    block.appendChild(makeEl("h3", "", title));
    parent.appendChild(block);
    return block;
  }

  function renderDetail(detail) {
    const inc = detail.incident;
    selectedIncidentId = inc.incident_id;
    selectedIdEl.textContent = inc.incident_id;
    clearEl(incidentDetailEl);

    const headBlock = makeEl("div", "pill-wrap");
    headBlock.appendChild(makeEl("span", "pill " + statusClass(inc.status), "State: " + inc.status));
    headBlock.appendChild(makeEl("span", "pill " + statusClass(inc.severity), "Alert Severity: " + String(inc.severity).toUpperCase()));
    incidentDetailEl.appendChild(headBlock);

    const tel = appendBlock(incidentDetailEl, "Telemetry Evidence");
    if (!detail.telemetry_snapshots.length) {
      tel.appendChild(makeEl("p", "muted", "No telemetry snapshot recorded yet."));
    } else {
      const snap = detail.telemetry_snapshots[detail.telemetry_snapshots.length - 1];
      let metricsMap = {};
      let logsObj = {};
      try { metricsMap = JSON.parse(snap.metrics_json || "{}"); } catch (_) { metricsMap = {}; }
      try { logsObj = JSON.parse(snap.logs_json || "{}"); } catch (_) { logsObj = {}; }
      tel.appendChild(makeEl("div", "kv-row mono", "Prometheus: " + snap.prom_status + " | Loki: " + snap.loki_status));
      if (snap.peak_error_rate !== null && snap.peak_error_rate !== undefined) {
        tel.appendChild(makeEl("div", "kv-row mono", "Peak error rate: " + snap.peak_error_rate));
      }
      if (snap.error_log_count !== null && snap.error_log_count !== undefined && snap.loki_status === "OK") {
        const topErr = logsObj.most_frequent_error ? " | top: " + logsObj.most_frequent_error : "";
        tel.appendChild(makeEl("div", "kv-row mono", "Error logs: " + snap.error_log_count + topErr));
      }
      const metricSummary = [];
      const missingSignals = [];
      Object.entries(metricsMap).forEach(function (kv) {
        const pt = kv[1] || {};
        if (pt.status === "OK" && pt.value !== null && pt.value !== undefined) {
          metricSummary.push(kv[0] + "=" + pt.value);
        } else {
          missingSignals.push("metric:" + kv[0] + ":" + (pt.status || "UNKNOWN"));
        }
      });
      if (logsObj.status && logsObj.status !== "OK") {
        missingSignals.push("logs:" + logsObj.status);
      }
      if (metricSummary.length) {
        tel.appendChild(makeEl("div", "kv-row mono", "Metrics: " + metricSummary.join(", ")));
      }
      if (missingSignals.length) {
        tel.appendChild(makeEl("div", "kv-row muted", "Unavailable/non-OK signals: " + missingSignals.join("; ")));
      }
    }

    const ai = appendBlock(incidentDetailEl, "Grounded AI Synthesis (Confidence != Severity)");
    if (!detail.diagnoses.length) {
      ai.appendChild(makeEl("p", "muted", "No diagnosis recorded yet."));
    } else {
      const d = detail.diagnoses[detail.diagnoses.length - 1];
      const tags = makeEl("div", "pill-wrap");
      tags.appendChild(makeEl("span", "pill accent", "Provider: " + (d.provider_status || d.status || "unknown") + " (" + d.model_name + ")"));
      tags.appendChild(makeEl("span", "pill " + (d.confidence === "low" ? "warn" : "ok"), "AI Confidence: " + String(d.confidence).toUpperCase()));
      tags.appendChild(makeEl("span", "pill", "Grounded: " + Boolean(d.evidence_grounded)));
      ai.appendChild(tags);
      ai.appendChild(makeEl("p", "", d.root_cause));
      let confEv = [];
      try { confEv = JSON.parse(d.confirmed_evidence_json || "[]"); } catch (_) { confEv = []; }
      if (Array.isArray(confEv) && confEv.length) {
        ai.appendChild(makeEl("div", "kv-row mono muted", "Confirmed evidence: " + confEv.join("; ")));
      }
    }

    const decBlock = appendBlock(incidentDetailEl, "Deterministic Policy Decision");
    if (!detail.decisions.length) {
      decBlock.appendChild(makeEl("p", "muted", "No decision recorded yet."));
    } else {
      const dec = detail.decisions[detail.decisions.length - 1];
      decBlock.appendChild(makeEl("div", "mono", dec.policy_action + " | " + dec.execution_mode + " | " + dec.reason + (dec.target_host ? " -> " + dec.target_host : "")));
    }

    const execBlock = appendBlock(incidentDetailEl, "Remediation & Recovery Verification");
    if (!detail.executions.length && !detail.verifications.length) {
      execBlock.appendChild(makeEl("p", "muted", "No executions or verification runs recorded."));
    } else {
      detail.executions.forEach(function (ex) {
        execBlock.appendChild(makeEl("div", "mono kv-row", "Exec " + ex.execution_id + ": " + ex.adapter + " / " + ex.status + " (dry_run=" + Boolean(ex.dry_run) + ", target=" + ex.target_host + ")"));
      });
      detail.verifications.forEach(function (vr) {
        execBlock.appendChild(makeEl("div", "mono kv-row", "Verify " + vr.verification_id + ": " + vr.outcome + " (passes=" + vr.consecutive_passes + ") — " + vr.reason));
      });
    }

    const audBlock = appendBlock(incidentDetailEl, "Hash-Chained Audit Trail (" + detail.audit_events.length + ")");
    detail.audit_events.slice(-8).forEach(function (ev) {
      audBlock.appendChild(makeEl("div", "mono kv-row", ev.created_at + " | " + ev.event_type + " (" + ev.actor + ") " + (ev.from_state || "-") + " -> " + (ev.to_state || "-")));
    });
  }

  async function loadIncidentDetail(incidentId) {
    try {
      const detail = await apiFetch("/api/v1/incidents/" + encodeURIComponent(incidentId));
      renderDetail(detail);
    } catch (err) {
      showBanner("Failed loading incident " + incidentId + ": " + err.message, true);
    }
  }

  async function loadAll() {
    if (!authToken) return;
    try {
      const statusQ = statusFilterEl.value ? "&status=" + encodeURIComponent(statusFilterEl.value) : "";
      const [overview, approvals, incidents] = await Promise.all([
        apiFetch("/api/v1/system/overview"),
        apiFetch("/api/v1/approvals?status=PENDING_APPROVAL&limit=50"),
        apiFetch("/api/v1/incidents?limit=50" + statusQ),
      ]);
      renderHealth(overview);
      renderPillMap(incidentCountsEl, overview.incident_counts);
      renderPillMap(queueCountsEl, overview.queue_counts);
      renderApprovals(approvals.items || []);
      renderIncidents(incidents.items || []);
      refreshBtn.disabled = false;
      showBanner("Connected to OpsWeft control plane (" + overview.version + ")", false);
      if (selectedIncidentId) {
        await loadIncidentDetail(selectedIncidentId);
      }
    } catch (err) {
      if (err && (err.status === 401 || err.status === 403)) {
        resetConsoleViews();
      }
      showBanner("Authentication or API query failed: " + err.message, true);
    }
  }

  authForm.addEventListener("submit", function (evt) {
    evt.preventDefault();
    authToken = tokenInput.value.trim();
    tokenInput.value = "";
    loadAll();
  });

  refreshBtn.addEventListener("click", loadAll);
  statusFilterEl.addEventListener("change", loadAll);
  resetBreakerBtn.addEventListener("click", async function () {
    try {
      await apiFetch("/api/v1/system/circuit-breaker/reset", { method: "POST" });
      showBanner("Circuit breaker reset recorded cleanly.", false);
      await loadAll();
    } catch (err) {
      showBanner("Circuit breaker reset failed: " + err.message, true);
    }
  });
})();
