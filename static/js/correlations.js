/* Cross-source correlation results and relationship map. */

(() => {
  let cachedGroups = [];

  const escapeHtml = (value) => window.ForensicUI.escapeHtml(value);

  function humanRule(rule) {
    const labels = {
      CORR_MULTI_ID_USER_AND_IP_SEQUENCE: "Username and IP address",
      CORR_SHARED_USERNAME: "Shared username",
      CORR_SHARED_IP_ADDRESS: "Shared IP address",
      CORR_SHARED_HOSTNAME: "Shared hostname",
      CORR_SHARED_HOST_PROCESS_ID: "Hostname and process ID",
    };
    return labels[rule] || "Shared identifier";
  }

  function confidence(reliability) {
    if (reliability === "RELIABLE") {
      return {
        className: "badge-ok",
        label: "Verified UTC time",
      };
    }
    if (reliability === "PARTIAL_ASSUMPTION") {
      return {
        className: "badge-medium",
        label: "Timezone assumed",
      };
    }
    return {
      className: "badge-critical",
      label: "Unreliable timestamp",
    };
  }

  function formatTimestamp(value) {
    if (!value) return "Time unavailable";
    return String(value).replace("T", " ").replace("Z", " UTC");
  }

  function matchingIdentifierLabel(type) {
    const labels = {
      username: "Username",
      ip_address: "IP address",
      hostname: "Hostname",
      process_id: "Host and process ID",
      "username+ip_address": "Username and IP address",
    };
    return labels[type] || type;
  }

  function renderGraph(graph, groups) {
    const container = document.getElementById("correlationGraphContainer");
    if (!container) return;

    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    if (!nodes.length) {
      container.innerHTML =
        '<div class="timeline-empty">No related evidence found for the selected filters.</div>';
      return;
    }

    const sourceNodes = nodes.filter((node) => node.group === "source");
    const identifierNodes = nodes.filter((node) => node.group === "identifier");
    const width = 620;
    const height = Math.max(
      300,
      Math.max(sourceNodes.length, identifierNodes.length) * 62 + 60
    );
    const positions = {};

    sourceNodes.forEach((node, index) => {
      positions[node.id] = { x: 130, y: 45 + index * 62 };
    });
    identifierNodes.forEach((node, index) => {
      positions[node.id] = { x: 470, y: 45 + index * 62 };
    });

    const lines = edges
      .map((edge) => {
        const source = positions[edge.from];
        const identifier = positions[edge.to];
        if (!source || !identifier) return "";
        return `<line x1="${source.x + 85}" y1="${source.y}" x2="${identifier.x - 105}" y2="${identifier.y}" stroke="#38bdf8" stroke-opacity="0.45" stroke-width="1.5" />`;
      })
      .join("");

    const sourceSvg = sourceNodes
      .map((node) => {
        const position = positions[node.id];
        return `
          <g transform="translate(${position.x}, ${position.y})">
            <rect x="-105" y="-17" width="210" height="34" rx="6" fill="#172133" stroke="#3b82f6" stroke-width="1.2" />
            <text x="0" y="4" text-anchor="middle" fill="#f1f5f9" font-size="11">${escapeHtml(node.label.slice(0, 28))}</text>
          </g>`;
      })
      .join("");

    const identifierSvg = identifierNodes
      .map((node) => {
        const position = positions[node.id];
        const group = groups.find(
          (item) => item.correlation_uid === node.correlation_uid
        );
        const stroke =
          node.reliability === "RELIABLE"
            ? "#34d399"
            : node.reliability === "PARTIAL_ASSUMPTION"
              ? "#fbbf24"
              : "#f87171";
        return `
          <g transform="translate(${position.x}, ${position.y})" class="corr-graph-node" data-group-id="${group ? group.id : ""}" style="cursor:pointer;">
            <rect x="-115" y="-18" width="230" height="36" rx="18" fill="#0f172a" stroke="${stroke}" stroke-width="1.5" />
            <text x="0" y="4" text-anchor="middle" fill="#e2e8f0" font-size="11">${escapeHtml(node.label.slice(0, 30))}</text>
          </g>`;
      })
      .join("");

    container.innerHTML = `
      <svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img" aria-label="Evidence sources and shared identifiers">
        <text x="130" y="20" text-anchor="middle" fill="#94a3b8" font-size="11" font-weight="600">RELATED EVIDENCE</text>
        <text x="470" y="20" text-anchor="middle" fill="#94a3b8" font-size="11" font-weight="600">SHARED IDENTIFIER</text>
        ${lines}
        ${sourceSvg}
        ${identifierSvg}
      </svg>`;

    container.querySelectorAll(".corr-graph-node").forEach((nodeElement) => {
      nodeElement.addEventListener("click", () => {
        selectGroup(Number(nodeElement.dataset.groupId));
      });
    });
  }

  function renderCorrelationCard(group) {
    const status = confidence(group.timestamp_reliability);
    const matching = Object.entries(group.matching_identifiers || {});
    const evidence = group.source_filenames || [];
    const events = group.supporting_events || [];

    return `
      <article class="correlation-card" id="correlation-${group.id}" data-correlation-id="${group.id}">
        <div class="correlation-card-heading">
          <div>
            <h3 class="correlation-card-title">${escapeHtml(group.primary_identifier_value)}</h3>
            <div class="small text-muted">${escapeHtml(humanRule(group.applied_rule))}</div>
          </div>
          <span class="badge-pill ${status.className}">${escapeHtml(status.label)}</span>
        </div>

        <div class="correlation-section-label">Related evidence</div>
        <div class="correlation-evidence-list">
          ${evidence
            .map(
              (filename) =>
                `<div class="correlation-evidence-item">${escapeHtml(filename)}</div>`
            )
            .join("")}
        </div>

        <div class="correlation-section-label">Shared identifier</div>
        <div class="correlation-evidence-item">
          ${matching
            .map(
              ([type, value]) =>
                `<div><strong>${escapeHtml(matchingIdentifierLabel(type))}:</strong> ${escapeHtml(value)}</div>`
            )
            .join("")}
        </div>

        <div class="correlation-section-label">Why these events are connected</div>
        <p class="mb-2">${escapeHtml(group.explanation)}</p>
        <p class="small text-muted mb-0">This is a possible relationship for investigation, not a confirmed finding.</p>

        <div class="correlation-section-label">Related events</div>
        <div class="correlation-event-list">
          ${events
            .map(
              (event) => `
                <div class="correlation-event-item">
                  <div class="d-flex justify-content-between gap-2 flex-wrap">
                    <strong>${escapeHtml(event.event_type)}</strong>
                    <span class="correlation-event-time">${escapeHtml(formatTimestamp(event.normalized_timestamp_iso || event.original_timestamp))}</span>
                  </div>
                  <div class="small text-secondary">${escapeHtml(event.event_description)}</div>
                  <div class="small text-muted">${escapeHtml(event.source_filename)}</div>
                  <a class="small link-info" href="/events/${event.id}">Open full event record</a>
                </div>`
            )
            .join("")}
        </div>

        <details class="correlation-technical">
          <summary>View technical details</summary>
          <dl class="correlation-technical-grid">
            <dt>Correlation ID</dt>
            <dd>${escapeHtml(group.correlation_uid)}</dd>
            <dt>Match type</dt>
            <dd>${escapeHtml(group.applied_rule)}</dd>
            <dt>Time window</dt>
            <dd>${Math.round(group.time_window_seconds / 60)} minutes</dd>
            <dt>Observed span</dt>
            <dd>${group.time_span_seconds !== null ? `${group.time_span_seconds} seconds` : "Not calculable"}</dd>
            <dt>Evidence IDs</dt>
            <dd>${escapeHtml((group.source_evidence_ids || []).join(", "))}</dd>
            <dt>Event IDs</dt>
            <dd>${escapeHtml(events.map((event) => event.id).join(", "))}</dd>
            <dt>Original timestamps</dt>
            <dd>${escapeHtml(events.map((event) => event.original_timestamp || "Missing").join(" | "))}</dd>
            <dt>Normalized timestamps</dt>
            <dd>${escapeHtml(events.map((event) => event.normalized_timestamp_iso || "Missing").join(" | "))}</dd>
            <dt>Confidence note</dt>
            <dd>${escapeHtml(group.confidence_note)}</dd>
          </dl>
        </details>
      </article>`;
  }

  function selectGroup(groupId) {
    if (!groupId) return;
    const card = document.getElementById(`correlation-${groupId}`);
    if (!card) return;
    card.scrollIntoView({ behavior: "smooth", block: "center" });
    card.classList.add("correlation-card-selected");
    window.setTimeout(() => card.classList.remove("correlation-card-selected"), 1200);
  }

  async function loadCorrelations() {
    const params = new URLSearchParams();
    params.set("demo_mode", window.ForensicUI.getDemoScope());
    const identifier = document.getElementById("corrFilterId")?.value?.trim();
    const rule = document.getElementById("corrFilterRule")?.value;
    const reliability = document.getElementById("corrFilterReliability")?.value;
    if (identifier) params.set("identifier", identifier);
    if (rule) params.set("rule", rule);
    if (reliability) params.set("reliability", reliability);

    const list = document.getElementById("correlationsList");
    try {
      const response = await window.ForensicUI.apiJson(
        `/api/correlations?${params.toString()}`
      );
      const data = response.data;
      cachedGroups = data.groups || [];
      document.getElementById("corrTotalCount").textContent =
        `${data.total} result${data.total === 1 ? "" : "s"}`;

      renderGraph(data.graph || {}, cachedGroups);

      if (!cachedGroups.length) {
        list.innerHTML =
          '<div class="timeline-empty">No possible relationships match the selected filters.</div>';
        return;
      }

      list.innerHTML = cachedGroups.map(renderCorrelationCard).join("");
    } catch (error) {
      list.innerHTML =
        `<div class="forensic-warning">${escapeHtml(error.message)}</div>`;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadCorrelations();
    document
      .getElementById("btnFilterCorrelations")
      .addEventListener("click", loadCorrelations);

    document
      .getElementById("btnRunCorrelation")
      .addEventListener("click", async () => {
        const windowMinutes = Number(
          document.getElementById("corrWindowMinutes").value || 15
        );
        try {
          const response = await window.ForensicUI.apiJson(
            "/api/correlations/run",
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ time_window_minutes: windowMinutes }),
            }
          );
          window.ForensicUI.showToast(
            `Correlation rebuilt (${windowMinutes}m window): ${response.group_count} possible relationship(s).`,
            "success"
          );
          loadCorrelations();
        } catch (error) {
          window.ForensicUI.showToast(error.message, "error");
        }
      });
  });

  window.addEventListener("forensic:scope-changed", loadCorrelations);
  window.addEventListener("forensic:data-updated", loadCorrelations);
})();
