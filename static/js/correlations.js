/* Cross-Source Event Correlation graph & inspector */

(() => {
  let cachedGroups = [];

  function selectGroup(groupId) {
    const grp = cachedGroups.find((g) => g.id === groupId);
    const labelEl = document.getElementById("selectedCorrLabel");
    const detailEl = document.getElementById("selectedCorrelationDetails");
    if (!grp) return;

    const e = window.ForensicUI.escapeHtml;
    labelEl.textContent = `${grp.correlation_uid} (${grp.applied_rule})`;
    const spanText = grp.time_span_seconds !== null ? `${grp.time_span_seconds}s` : "Not calculable (unreliable timestamps)";

    detailEl.innerHTML = `
      <div class="mb-2">
        <span class="badge-pill ${grp.timestamp_reliability === "RELIABLE" ? "badge-ok" : grp.timestamp_reliability === "PARTIAL_ASSUMPTION" ? "badge-medium" : "badge-critical"}">${e(grp.timestamp_reliability)}</span>
        <span class="small text-secondary ms-2">Window: ${Math.round(grp.time_window_seconds / 60)} min | Observed Span: ${e(spanText)}</span>
      </div>
      <p class="text-light mb-2">${e(grp.explanation)}</p>
      <div class="forensic-warning small mb-3">${e(grp.confidence_note)}</div>
      <h3 class="h6 text-info mb-2">Supporting Events (${grp.supporting_events.length})</h3>
      <div style="max-height: 240px; overflow-y: auto;">
        ${grp.supporting_events
          .map(
            (ev) => `
          <div class="p-2 mb-2 rounded border border-secondary-subtle" style="background: #0b1220;">
            <div class="d-flex justify-content-between">
              <a href="/events/${ev.id}" class="mono link-info fw-semibold">${e(ev.event_uid)}</a>
              <span class="mono small text-muted">${e(ev.normalized_timestamp_iso || ev.original_timestamp || "NO_TS")}</span>
            </div>
            <div class="small"><strong>${e(ev.source_filename)}</strong> &bull; ${e(ev.event_type)}</div>
            <div class="small text-secondary">${e(ev.event_description)}</div>
          </div>
        `
          )
          .join("")}
      </div>
    `;
  }

  function renderGraph(graph, groups) {
    const container = document.getElementById("correlationGraphContainer");
    if (!container) return;

    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    if (!nodes.length) {
      container.innerHTML = `<div class="p-5 text-center text-muted small">No cross-source correlation relationships to visualize.</div>`;
      return;
    }

    const srcNodes = nodes.filter((n) => n.group === "source");
    const idNodes = nodes.filter((n) => n.group === "identifier");

    const width = 620;
    const height = Math.max(300, Math.max(srcNodes.length, idNodes.length) * 62 + 60);

    const pos = {};
    srcNodes.forEach((n, idx) => {
      pos[n.id] = { x: 130, y: 45 + idx * 62 };
    });
    idNodes.forEach((n, idx) => {
      pos[n.id] = { x: 470, y: 45 + idx * 62 };
    });

    const e = window.ForensicUI.escapeHtml;
    const linesSvg = edges
      .map((edge) => {
        const p1 = pos[edge.from];
        const p2 = pos[edge.to];
        if (!p1 || !p2) return "";
        return `<line x1="${p1.x + 85}" y1="${p1.y}" x2="${p2.x - 105}" y2="${p2.y}" stroke="#38bdf8" stroke-opacity="0.45" stroke-width="1.5" />`;
      })
      .join("");

    const srcSvg = srcNodes
      .map((n) => {
        const p = pos[n.id];
        return `
          <g transform="translate(${p.x}, ${p.y})">
            <rect x="-105" y="-17" width="210" height="34" rx="6" fill="#172133" stroke="#3b82f6" stroke-width="1.2" />
            <text x="0" y="4" text-anchor="middle" fill="#f1f5f9" font-size="11" font-family="sans-serif">${e(n.label.slice(0, 28))}</text>
          </g>
        `;
      })
      .join("");

    const idSvg = idNodes
      .map((n) => {
        const p = pos[n.id];
        const grp = groups.find((g) => g.correlation_uid === n.correlation_uid);
        const stroke = n.reliability === "RELIABLE" ? "#34d399" : n.reliability === "PARTIAL_ASSUMPTION" ? "#fbbf24" : "#f87171";
        return `
          <g transform="translate(${p.x}, ${p.y})" style="cursor:pointer;" class="corr-graph-node" data-group-id="${grp ? grp.id : ""}">
            <rect x="-115" y="-18" width="230" height="36" rx="18" fill="#0f172a" stroke="${stroke}" stroke-width="1.5" />
            <text x="0" y="4" text-anchor="middle" fill="#e2e8f0" font-size="11" font-family="monospace">${e(n.label.slice(0, 30))}</text>
          </g>
        `;
      })
      .join("");

    container.innerHTML = `
      <svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img" aria-label="Cross-source correlation relationship graph">
        <text x="130" y="20" text-anchor="middle" fill="#94a3b8" font-size="11" font-weight="600">EVIDENCE SOURCES</text>
        <text x="470" y="20" text-anchor="middle" fill="#94a3b8" font-size="11" font-weight="600">SHARED IDENTIFIERS</text>
        ${linesSvg}
        ${srcSvg}
        ${idSvg}
      </svg>
    `;

    container.querySelectorAll(".corr-graph-node").forEach((nodeEl) => {
      nodeEl.addEventListener("click", () => {
        const gid = Number(nodeEl.dataset.groupId);
        if (gid) selectGroup(gid);
      });
    });
  }

  async function loadCorrelations() {
    const params = new URLSearchParams();
    params.set("demo_mode", window.ForensicUI.getDemoScope());
    const idFilter = document.getElementById("corrFilterId")?.value?.trim();
    const rule = document.getElementById("corrFilterRule")?.value;
    const rel = document.getElementById("corrFilterReliability")?.value;
    if (idFilter) params.set("identifier", idFilter);
    if (rule) params.set("rule", rule);
    if (rel) params.set("reliability", rel);

    const tbody = document.getElementById("correlationsTableBody");
    try {
      const res = await window.ForensicUI.apiJson(`/api/correlations?${params.toString()}`);
      const d = res.data;
      cachedGroups = d.groups || [];
      document.getElementById("corrTotalCount").textContent = d.total;

      renderGraph(d.graph || {}, cachedGroups);

      if (!cachedGroups.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="text-center text-muted py-4">No cross-source correlation groups found.</td></tr>`;
        return;
      }

      const e = window.ForensicUI.escapeHtml;
      tbody.innerHTML = cachedGroups
        .map(
          (g) => `
        <tr>
          <td class="mono small">${e(g.correlation_uid)}</td>
          <td class="mono small">${e(g.applied_rule)}</td>
          <td class="mono small"><strong>${e(g.primary_identifier_type)}</strong>: ${e(g.primary_identifier_value)}</td>
          <td class="small">${g.source_filenames.map((f) => `<div>${e(f)}</div>`).join("")}</td>
          <td class="mono small">${g.event_count} events<br>${g.time_span_seconds !== null ? `${g.time_span_seconds}s span` : "Unreliable TS"}</td>
          <td><span class="badge-pill ${g.timestamp_reliability === "RELIABLE" ? "badge-ok" : g.timestamp_reliability === "PARTIAL_ASSUMPTION" ? "badge-medium" : "badge-critical"}">${e(g.timestamp_reliability)}</span></td>
          <td class="small" style="max-width: 260px;">${e(g.explanation)}</td>
          <td><button type="button" class="btn btn-sm btn-outline-info py-0 px-2 btn-inspect-corr" data-id="${g.id}">Inspect</button></td>
        </tr>
      `
        )
        .join("");

      tbody.querySelectorAll(".btn-inspect-corr").forEach((btn) => {
        btn.addEventListener("click", () => selectGroup(Number(btn.dataset.id)));
      });

      selectGroup(cachedGroups[0].id);
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="text-danger text-center py-3">${window.ForensicUI.escapeHtml(err.message)}</td></tr>`;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadCorrelations();
    document.getElementById("btnFilterCorrelations").addEventListener("click", loadCorrelations);

    document.getElementById("btnRunCorrelation").addEventListener("click", async () => {
      const winMin = Number(document.getElementById("corrWindowMinutes").value || 15);
      try {
        const res = await window.ForensicUI.apiJson("/api/correlations/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ time_window_minutes: winMin }),
        });
        window.ForensicUI.showToast(`Correlation completed (${winMin}m window): ${res.group_count} group(s) found.`, "success");
        loadCorrelations();
      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      }
    });
  });

  window.addEventListener("forensic:scope-changed", loadCorrelations);
  window.addEventListener("forensic:data-updated", loadCorrelations);
})();
