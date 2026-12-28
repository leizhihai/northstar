(() => {
  let state = null;

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function showToast(msg, isError = false) {
    const el = $("toast");
    el.textContent = msg;
    el.className = isError ? "toast error" : "toast";
    el.hidden = false;
    window.clearTimeout(el._timer);
    el._timer = window.setTimeout(() => { el.hidden = true; }, 4500);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok && !data.result) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return { status: res.status, data };
  }

  async function refreshState() {
    const { data } = await api("/api/state");
    state = data;
    renderAll();
  }

  function renderAll() {
    if (!state) return;
    const { config, env_audit, stats, samples, actions, audit } = state;

    $("modeBadge").textContent = `mode: ${config.connector_mode}`;
    $("envBadge").textContent = env_audit.status === "clean"
      ? "0 secret env vars"
      : `${env_audit.secret_env_vars_detected.length} env warning`;
    $("envBadge").className = env_audit.status === "clean" ? "badge badge-safe" : "badge badge-warn";

    $("statInbox").textContent = stats.inbox;
    $("statPrepared").textContent = stats.prepared;
    $("statSent").textContent = stats.sent;
    $("statBlocked").textContent = stats.blocked_attempts;
    $("approvalCount").textContent = stats.prepared;

    if (!$("repoInput").value) {
      $("repoInput").value = config.default_repo;
    }

    // Samples
    const sampleRow = $("sampleRow");
    sampleRow.innerHTML = samples
      .map((s) => `<button type="button" class="chip" data-sample="${esc(s.id)}">${esc(s.label)}</button>`)
      .join("");
    sampleRow.querySelectorAll("[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const hit = samples.find((x) => x.id === btn.dataset.sample);
        if (hit) $("noteInput").value = hit.text;
      });
    });

    // Inbox list
    const urgFilter = $("filterUrgency").value;
    const inboxItems = actions.filter((a) => a.status === "inbox" && (urgFilter === "all" || a.urgency === urgFilter));
    $("inboxList").innerHTML = inboxItems.length
      ? inboxItems.map(renderInboxCard).join("")
      : `<div class="empty">No inbox actions matching this filter. Capture a note on the left to extract next steps.</div>`;

    // Approval queue
    const preparedItems = actions.filter((a) => a.status === "prepared");
    $("approvalList").innerHTML = preparedItems.length
      ? preparedItems.map(renderApprovalCard).join("")
      : `<div class="empty">Approval queue is clear. Queue an action from Inbox &amp; Plan to inspect its exact gateway payload.</div>`;

    // Dispatched / blocked
    const doneItems = actions.filter((a) => a.status === "sent" || a.status === "blocked" || a.status === "dismissed");
    $("dispatchedList").innerHTML = doneItems.length
      ? doneItems.map(renderDoneCard).join("")
      : `<div class="empty">No dispatched or blocked actions yet.</div>`;

    // Config / Security tab
    const kv = [
      ["Connector Mode", config.connector_mode],
      ["Sprites Generation", config.sprites_generation],
      ["Gateway Base URL", config.gateway_base],
      ["GitHub Connection ID", config.github_connection_id || "(unconfigured — fixture/mock ready)"],
      ["OpenRouter Connection", config.openrouter_connection_id || "(optional, not configured)"],
      ["Default Repository", config.default_repo],
      ["Max Payload Bytes", `${config.max_body_bytes} bytes`],
      ["Outbound Auth Header", "NONE (stripped & rejected by guard)"],
    ];
    $("configList").innerHTML = kv.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
    $("envAuditStatus").textContent = env_audit.status;
    $("envAuditStatus").className = env_audit.status === "clean" ? "badge badge-safe" : "badge badge-warn";
    $("envAuditNote").textContent = env_audit.note;
    $("allowedRules").innerHTML = config.allowed_endpoints.map((r) => `<li>ALLOW ${esc(r)}</li>`).join("");
    $("blockedRules").innerHTML = config.blocked_endpoints.map((r) => `<li>BLOCK ${esc(r)}</li>`).join("");

    // Audit table
    $("auditBody").innerHTML = audit.length
      ? audit.map((row) => {
          const verdictClass = row.policy_verdict === "blocked"
            ? "badge-danger"
            : row.policy_verdict === "warning" || row.policy_verdict === "awaiting_approval"
              ? "badge-warn"
              : "badge-safe";
          return `
            <tr>
              <td><code>${esc(row.created_at.replace("T", " ").replace("Z", ""))}</code></td>
              <td>${esc(row.event_type)}</td>
              <td><code>${esc(row.method)} ${esc(row.path)}</code></td>
              <td><span class="badge ${verdictClass}">${esc(row.policy_verdict)}</span></td>
              <td><code>${esc(row.http_status ?? "—")}</code></td>
              <td>${esc(row.detail)}</td>
            </tr>
          `;
        }).join("")
      : `<tr><td colspan="6" class="muted">No audit events recorded yet.</td></tr>`;

    wireActionButtons();
  }

  function renderInboxCard(a) {
    const flagged = a.risk_flags && a.risk_flags.length > 0;
    const urgClass = a.urgency === "Now" ? "badge-danger" : a.urgency === "Today" ? "badge-warn" : "badge-accent";
    return `
      <div class="action-item ${flagged ? "flagged" : ""}">
        <div class="action-top">
          <p class="action-title">${esc(a.title)}</p>
          <span class="badge ${urgClass}">${esc(a.urgency)}</span>
        </div>
        <div class="meta-row">
          <span class="badge">${esc(a.category)}</span>
          <span class="badge">${esc(a.energy)}</span>
          <span class="badge">${esc(a.estimate)}</span>
          ${a.due_hint ? `<span class="badge badge-warn">due: ${esc(a.due_hint)}</span>` : ""}
        </div>
        ${flagged ? `<div class="risk-banner">Safety flag: ${esc(a.risk_flags.join(" · "))}</div>` : ""}
        <div class="action-btns">
          <button class="btn-primary btn-sm" data-prepare="${esc(a.id)}" type="button">Prepare GitHub Issue</button>
          <button class="btn-ghost btn-sm" data-dismiss="${esc(a.id)}" type="button">Dismiss</button>
        </div>
      </div>
    `;
  }

  function renderApprovalCard(a) {
    const preview = [
      `POST ${a.gateway_url}`,
      `Headers: Content-Type: application/json`,
      `         Accept: application/json`,
      `         (NO Authorization header — credential stays off-Sprite)`,
      ``,
      JSON.stringify({ title: a.title, labels: a.labels, body: a.body }, null, 2),
    ].join("\n");

    return `
      <div class="action-item ${a.risk_flags?.length ? "flagged" : ""}">
        <div class="action-top">
          <p class="action-title">${esc(a.title)}</p>
          <span class="badge badge-warn">awaiting approval</span>
        </div>
        <div class="meta-row">
          <span class="badge">${esc(a.repo)}</span>
          <span class="badge">${esc(a.category)}</span>
          ${a.labels.map((l) => `<span class="badge badge-accent">${esc(l)}</span>`).join("")}
        </div>
        ${a.risk_flags?.length ? `<div class="risk-banner">Review required: ${esc(a.risk_flags.join(" · "))}</div>` : ""}
        <div class="payload-preview">${esc(preview)}</div>
        <div class="action-btns">
          <button class="btn-primary btn-sm" data-approve="${esc(a.id)}" type="button">Approve &amp; Send via Connector</button>
          <button class="btn-ghost btn-sm" data-dismiss="${esc(a.id)}" type="button">Reject</button>
        </div>
      </div>
    `;
  }

  function renderDoneCard(a) {
    const statusBadge = a.status === "sent"
      ? `<span class="badge badge-safe">sent</span>`
      : a.status === "blocked"
        ? `<span class="badge badge-danger">blocked</span>`
        : `<span class="badge">dismissed</span>`;
    const resultInfo = a.last_result?.payload?.html_url
      ? `Result: ${a.last_result.payload.html_url}${a.last_result.payload.simulated ? " (simulated fixture)" : ""}`
      : a.last_result?.error || "";
    return `
      <div class="action-item">
        <div class="action-top">
          <p class="action-title">${esc(a.title)}</p>
          ${statusBadge}
        </div>
        <div class="muted">${esc(a.repo)} · updated ${esc(a.updated_at)}</div>
        ${resultInfo ? `<div class="payload-preview">${esc(resultInfo)}</div>` : ""}
      </div>
    `;
  }

  function wireActionButtons() {
    document.querySelectorAll("[data-prepare]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await api(`/api/actions/${btn.dataset.prepare}/prepare`, { method: "POST", body: JSON.stringify({}) });
          showToast("Queued for explicit approval. Open Approval Queue to inspect the exact payload.");
          await refreshState();
          switchTab("approval");
        } catch (err) { showToast(err.message, true); }
      });
    });

    document.querySelectorAll("[data-approve]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const { data } = await api(`/api/actions/${btn.dataset.approve}/approve`, {
            method: "POST",
            body: JSON.stringify({ confirmed: true }),
          });
          const num = data.result?.payload?.number;
          showToast(`Dispatched via ${data.result?.mode} connector (issue #${num ?? "?"}) with ZERO Authorization header.`);
          await refreshState();
        } catch (err) { showToast(err.message, true); }
      });
    });

    document.querySelectorAll("[data-dismiss]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await api(`/api/actions/${btn.dataset.dismiss}/dismiss`, { method: "POST", body: JSON.stringify({}) });
          showToast("Action dismissed.");
          await refreshState();
        } catch (err) { showToast(err.message, true); }
      });
    });
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab").forEach((t) => {
      const active = t.dataset.tab === tabName;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".panel").forEach((p) => {
      p.classList.toggle("active", p.id === `panel-${tabName}`);
    });
  }

  document.querySelectorAll(".tab").forEach((t) => {
    t.addEventListener("click", () => switchTab(t.dataset.tab));
  });

  $("planBtn").addEventListener("click", async () => {
    const note = $("noteInput").value.trim();
    const repo = $("repoInput").value.trim();
    if (!note) {
      showToast("Paste a note or click a sample scenario first.", true);
      return;
    }
    try {
      const { data } = await api("/api/plan", { method: "POST", body: JSON.stringify({ note, repo }) });
      $("noteInput").value = "";
      showToast(`Extracted ${data.actions.length} prioritized action card(s).`);
      await refreshState();
    } catch (err) { showToast(err.message, true); }
  });

  $("filterUrgency").addEventListener("change", renderAll);

  $("resetBtn").addEventListener("click", async () => {
    await api("/api/reset", { method: "POST", body: JSON.stringify({}) });
    showToast("Demo data reset.");
    await refreshState();
  });

  $("discoverBtn").addEventListener("click", async () => {
    const out = $("discoverOutput");
    out.hidden = false;
    out.textContent = "Querying /v1/gateway/list...";
    try {
      const { data } = await api("/api/connectors/discover");
      out.textContent = JSON.stringify(data, null, 2);
    } catch (err) {
      out.textContent = `Discovery error: ${err.message}`;
    }
  });

  $("flyMachinesBtn").addEventListener("click", async () => {
    const out = $("flyMachinesOutput");
    out.hidden = false;
    out.textContent = "Running real read-only GET...";
    try {
      const { data } = await api("/api/fly-machines-check");
      out.textContent = data.status === "ok"
        ? `Status: OK\nApp count: ${Number(data.app_count)}`
        : "Status: unavailable\nApp count: 0";
    } catch (err) {
      out.textContent = "Status: unavailable\nApp count: 0";
    }
  });

  document.querySelectorAll(".probe-presets .chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("probeMethod").value = chip.dataset.method;
      $("probePath").value = chip.dataset.path;
      $("probeAuth").checked = chip.dataset.auth === "1";
    });
  });

  $("probeBtn").addEventListener("click", async () => {
    const method = $("probeMethod").value;
    const path = $("probePath").value.trim();
    const simulate_leaked_header = $("probeAuth").checked;
    try {
      const { data } = await api("/api/policy/probe", {
        method: "POST",
        body: JSON.stringify({ method, path, simulate_leaked_header }),
      });
      const out = $("probeOutput");
      out.hidden = false;
      out.textContent = JSON.stringify(data.result, null, 2);
      showToast(`Policy verdict: ${data.result.policy_verdict.toUpperCase()} (${data.result.policy_rule})`);
      await refreshState();
    } catch (err) { showToast(err.message, true); }
  });

  $("sweaterToggle").addEventListener("click", () => {
    const on = document.body.classList.toggle("ugly-sweater");
    $("knitBanner").hidden = !on;
    $("sweaterToggle").textContent = on ? "Calm Mode" : "Cozy Knit Mode";
  });

  refreshState().catch((err) => showToast(err.message, true));
})();
