/* Unified Chronological Timeline visualization + tabular filtering */

(() => {
  let currentPage = 1;
  let totalPages = 1;
  let visTimeline = null;
  let cachedEvents = [];

  function getFilterParams(page = 1) {
    const params = new URLSearchParams();
    params.set("demo_mode", window.ForensicUI.getDemoScope());
    params.set("page", String(page));
    params.set("per_page", "50");

    const map = {
      search: "fltSearch",
      start_time: "fltStart",
      end_time: "fltEnd",
      source_type: "fltSource",
      operating_system: "fltOs",
      severity: "fltSeverity",
      event_type: "fltEventType",
      username: "fltUsername",
      ip_address: "fltIp",
      hostname: "fltHost",
      evidence_id: "fltEvidence",
      sort_order: "fltOrder",
    };

    for (const [paramKey, elId] of Object.entries(map)) {
      const val = document.getElementById(elId)?.value?.trim();
      if (val) params.set(paramKey, val);
    }
    return params;
  }

  function openEventInspector(ev) {
    const e = window.ForensicUI.escapeHtml;
    const html = `
      <div class="mb-2">
        <span class="mono fw-semibold text-info">${e(ev.event_uid)}</span>
        ${window.ForensicUI.severityBadge(ev.severity)}
        ${window.ForensicUI.timestampStatusBadge(ev.timestamp_status)}
      </div>
      <dl class="row small mb-3">
        <dt class="col-sm-4 text-muted">Source Evidence</dt>
        <dd class="col-sm-8">${e(ev.source_filename)} (${e(ev.source_type)} / ${e(ev.operating_system)})</dd>
        <dt class="col-sm-4 text-muted">Original Timestamp</dt>
        <dd class="col-sm-8 mono">${e(ev.original_timestamp || "(empty)")}</dd>
        <dt class="col-sm-4 text-muted">Original Timezone</dt>
        <dd class="col-sm-8">${e(ev.original_timezone || "Unknown")}</dd>
        <dt class="col-sm-4 text-muted">Normalized UTC</dt>
        <dd class="col-sm-8 mono text-info">${e(ev.normalized_timestamp_iso || "Unparseable / Missing")}</dd>
        ${ev.timestamp_assumption ? `<dt class="col-sm-4 text-muted">Assumption</dt><dd class="col-sm-8 text-warning">${e(ev.timestamp_assumption)}</dd>` : ""}
        ${ev.timestamp_error ? `<dt class="col-sm-4 text-muted">Parse Error</dt><dd class="col-sm-8 text-danger">${e(ev.timestamp_error)}</dd>` : ""}
        <dt class="col-sm-4 text-muted">Username / IP / Host</dt>
        <dd class="col-sm-8 mono">${e(ev.username || "-")} | ${e(ev.ip_address || "-")} | ${e(ev.hostname || "-")}</dd>
        <dt class="col-sm-4 text-muted">Process / PID</dt>
        <dd class="col-sm-8 mono">${e(ev.process_name || "-")} (PID: ${e(ev.process_id || "-")})</dd>
        <dt class="col-sm-4 text-muted">Description</dt>
        <dd class="col-sm-8">${e(ev.event_description)}</dd>
      </dl>
      <div class="small text-muted mb-1">Raw Source Record</div>
      <div class="code-block mb-3">${e(ev.raw_record || "N/A")}</div>
      <a href="/events/${ev.id}" class="btn btn-sm btn-primary">Open Full Event Details Page</a>
    `;
    window.ForensicUI.openDialog(`Event Inspector: ${ev.event_uid}`, html);
  }

  function renderVisTimeline(visualItems) {
    const container = document.getElementById("visTimelineContainer");
    if (!container) return;

    if (!visualItems.length) {
      if (visTimeline) {
        visTimeline.destroy();
        visTimeline = null;
      }
      container.innerHTML = `<div class="p-4 text-center text-muted small">No timestamped events match the current filters for visual plotting.</div>`;
      return;
    }

    if (typeof vis === "undefined" || !vis.Timeline) {
      container.innerHTML = `<div class="p-3 small text-muted">Interactive timeline library unavailable; see detailed event table below.</div>`;
      return;
    }

    container.innerHTML = "";
    const groupsMap = new Map();
    visualItems.forEach((it) => {
      if (!groupsMap.has(it.group)) {
        groupsMap.set(it.group, { id: it.group, content: it.group });
      }
    });

    const itemsDs = new vis.DataSet(
      visualItems.map((it) => {
        const sevCls =
          it.severity === "CRITICAL"
            ? "tl-critical"
            : it.severity === "HIGH"
            ? "tl-high"
            : it.severity === "MEDIUM"
            ? "tl-medium"
            : "tl-info";
        const tzCls = it.timezone_known ? "" : " tl-naive";
        return {
          id: it.id,
          group: it.group,
          content: it.content,
          start: it.start,
          title: it.title,
          className: sevCls + tzCls,
        };
      })
    );
    const groupsDs = new vis.DataSet(Array.from(groupsMap.values()));

    if (visTimeline) visTimeline.destroy();
    visTimeline = new vis.Timeline(container, itemsDs, groupsDs, {
      stack: true,
      maxHeight: "340px",
      zoomMin: 1000 * 60,
      tooltip: { followMouse: true },
    });

    visTimeline.on("select", (props) => {
      if (props.items && props.items.length) {
        const ev = cachedEvents.find((x) => x.id === props.items[0]);
        if (ev) openEventInspector(ev);
      }
    });
  }

  async function loadTimeline(page = 1) {
    currentPage = page;
    const params = getFilterParams(page);
    const tbody = document.getElementById("timelineTableBody");
    try {
      const res = await window.ForensicUI.apiJson(`/api/timeline?${params.toString()}`);
      const d = res.data;
      cachedEvents = d.events || [];
      totalPages = d.pagination.total_pages || 1;

      document.getElementById("timelineResultSummary").textContent =
        `Showing ${cachedEvents.length} of ${d.pagination.total} matching event(s)`;
      document.getElementById("timelinePageLabel").textContent =
        `Page ${d.pagination.page} of ${totalPages}`;
      document.getElementById("btnPrevPage").disabled = d.pagination.page <= 1;
      document.getElementById("btnNextPage").disabled = d.pagination.page >= totalPages;

      renderVisTimeline(d.visual_items || []);

      if (!cachedEvents.length) {
        tbody.innerHTML = `<tr><td colspan="9" class="text-center text-muted py-4">No events match the selected filters.</td></tr>`;
        return;
      }

      const e = window.ForensicUI.escapeHtml;
      tbody.innerHTML = cachedEvents
        .map(
          (ev) => `
        <tr>
          <td class="mono small">${ev.normalized_timestamp_iso ? e(ev.normalized_timestamp_iso) : '<span class="text-danger">UNPARSEABLE</span>'}</td>
          <td class="mono small">
            <div>${e(ev.original_timestamp || "-")}</div>
            <div class="text-muted">${e(ev.original_timezone || "Unknown TZ")}</div>
          </td>
          <td>${window.ForensicUI.timestampStatusBadge(ev.timestamp_status)}</td>
          <td class="small">
            <div class="fw-semibold">${e(ev.source_filename)}</div>
            <div class="text-muted">${e(ev.source_type)} (${e(ev.operating_system)})</div>
          </td>
          <td class="mono small">${e(ev.event_type)}</td>
          <td>
            ${window.ForensicUI.severityBadge(ev.severity)}
            ${ev.anomaly_count > 0 ? `<div class="mt-1"><span class="badge-pill badge-high">${ev.anomaly_count} Anomaly</span></div>` : ""}
          </td>
          <td class="mono small">
            User: ${e(ev.username || "-")}<br>
            IP: ${e(ev.ip_address || "-")} | Host: ${e(ev.hostname || "-")}<br>
            PID: ${e(ev.process_id || "-")}
          </td>
          <td class="small" style="max-width: 280px;">${e(ev.event_description)}</td>
          <td>
            <button type="button" class="btn btn-sm btn-outline-info py-0 px-2 btn-inspect-ev" data-id="${ev.id}">Inspect</button>
          </td>
        </tr>
      `
        )
        .join("");

      tbody.querySelectorAll(".btn-inspect-ev").forEach((btn) => {
        btn.addEventListener("click", () => {
          const ev = cachedEvents.find((x) => x.id === Number(btn.dataset.id));
          if (ev) openEventInspector(ev);
        });
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="9" class="text-center text-danger py-3">${window.ForensicUI.escapeHtml(err.message)}</td></tr>`;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get("evidence_id")) {
      const sel = document.getElementById("fltEvidence");
      if (sel) sel.value = urlParams.get("evidence_id");
    }

    loadTimeline(1);

    document.getElementById("timelineFilterForm").addEventListener("submit", (e) => {
      e.preventDefault();
      loadTimeline(1);
    });

    document.getElementById("btnResetTimelineFilters").addEventListener("click", () => {
      document.getElementById("timelineFilterForm").reset();
      loadTimeline(1);
    });

    document.getElementById("btnPrevPage").addEventListener("click", () => {
      if (currentPage > 1) loadTimeline(currentPage - 1);
    });
    document.getElementById("btnNextPage").addEventListener("click", () => {
      if (currentPage < totalPages) loadTimeline(currentPage + 1);
    });

    document.getElementById("btnExportFilteredCsv").addEventListener("click", async () => {
      const params = getFilterParams(1);
      const filters = {};
      for (const [k, v] of params.entries()) filters[k] = v;
      try {
        const res = await window.ForensicUI.apiJson("/api/reports/csv", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            export_type: "filtered_timeline",
            include_demo: window.ForensicUI.getDemoScope() !== "uploaded",
            filters,
          }),
        });
        window.ForensicUI.showToast(`Filtered CSV export generated (${res.report.report_uid}). Starting download...`, "success");
        window.location.href = `/api/reports/${res.report.id}/download`;
      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      }
    });
  });

  window.addEventListener("forensic:scope-changed", () => loadTimeline(1));
  window.addEventListener("forensic:data-updated", () => loadTimeline(1));
})();
