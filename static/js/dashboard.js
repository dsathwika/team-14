/* Investigation Dashboard charts and live DB stats */

(() => {
  let timelineChart = null;
  let sourceChart = null;
  let severityChart = null;

  function renderChart(existing, canvasId, config) {
    if (existing) existing.destroy();
    const ctx = document.getElementById(canvasId);
    if (!ctx || typeof Chart === "undefined") return null;
    return new Chart(ctx, config);
  }

  async function loadDashboard() {
    const scope = window.ForensicUI.getDemoScope();
    try {
      const res = await window.ForensicUI.apiJson(`/api/dashboard?demo_mode=${encodeURIComponent(scope)}`);
      const d = res.data;
      const c = d.counts;

      document.getElementById("kpiEvidenceCount").textContent = c.total_evidence_files;
      document.getElementById("kpiEventsCount").textContent = c.total_extracted_events;
      document.getElementById("kpiProcessedCount").textContent = c.total_processed_records;
      document.getElementById("kpiRejectedCount").textContent = c.total_rejected_records;
      document.getElementById("kpiAnomaliesCount").textContent = c.total_anomalies;
      document.getElementById("kpiCorrelationsCount").textContent = c.total_correlation_groups;

      const tlLabels = Object.keys(d.timeline_overview || {});
      const tlVals = Object.values(d.timeline_overview || {});
      timelineChart = renderChart(timelineChart, "chartTimelineOverview", {
        type: "bar",
        data: {
          labels: tlLabels.length ? tlLabels : ["No timed events"],
          datasets: [
            {
              label: "Events per UTC Hour",
              data: tlVals.length ? tlVals : [0],
              backgroundColor: "rgba(56, 189, 248, 0.55)",
              borderColor: "#38bdf8",
              borderWidth: 1,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { labels: { color: "#cbd5e1" } } },
          scales: {
            x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
            y: { beginAtZero: true, ticks: { color: "#94a3b8", precision: 0 }, grid: { color: "#1e293b" } },
          },
        },
      });

      const srcLabels = Object.keys(d.source_distribution || {});
      const srcVals = Object.values(d.source_distribution || {});
      sourceChart = renderChart(sourceChart, "chartSourceDist", {
        type: "doughnut",
        data: {
          labels: srcLabels.length ? srcLabels : ["No data"],
          datasets: [
            {
              data: srcVals.length ? srcVals : [1],
              backgroundColor: ["#38bdf8", "#3b82f6", "#a78bfa", "#34d399", "#fbbf24"],
              borderColor: "#111827",
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1", boxWidth: 12 } } },
        },
      });

      const sevLabels = Object.keys(d.severity_distribution || {});
      const sevVals = Object.values(d.severity_distribution || {});
      const sevColors = sevLabels.map((s) =>
        s === "CRITICAL" ? "#f87171" : s === "HIGH" ? "#fb923c" : s === "MEDIUM" ? "#fbbf24" : s === "LOW" ? "#60a5fa" : "#64748b"
      );
      severityChart = renderChart(severityChart, "chartSeverityDist", {
        type: "doughnut",
        data: {
          labels: sevLabels.length ? sevLabels : ["No data"],
          datasets: [
            {
              data: sevVals.length ? sevVals : [1],
              backgroundColor: sevLabels.length ? sevColors : ["#334155"],
              borderColor: "#111827",
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1", boxWidth: 12 } } },
        },
      });

      const evBody = document.getElementById("dashboardEvidenceBody");
      if (!d.evidence_items.length) {
        evBody.innerHTML = `<tr><td colspan="6" class="text-center text-muted py-4">No evidence ingested yet. Upload files or click <strong>Load Demo Sample Data</strong>.</td></tr>`;
      } else {
        evBody.innerHTML = d.evidence_items
          .map(
            (e) => `
          <tr>
            <td class="mono"><a href="/evidence/${e.id}" class="link-info">${window.ForensicUI.escapeHtml(e.evidence_uid)}</a> ${e.is_demo ? '<span class="badge-pill badge-demo">DEMO</span>' : ""}</td>
            <td>${window.ForensicUI.escapeHtml(e.filename)}</td>
            <td>${window.ForensicUI.escapeHtml(e.source_type)} / ${window.ForensicUI.escapeHtml(e.operating_system)}</td>
            <td>${window.ForensicUI.escapeHtml(e.processing_status)}</td>
            <td><span class="text-success">${e.processed_records}</span> / <span class="text-warning">${e.rejected_records}</span></td>
            <td><span class="badge-pill ${e.integrity_status === "VERIFIED" ? "badge-ok" : "badge-critical"}">${window.ForensicUI.escapeHtml(e.integrity_status)}</span></td>
          </tr>
        `
          )
          .join("");
      }

      const actBody = document.getElementById("dashboardActivityBody");
      if (!d.recent_activity.length) {
        actBody.innerHTML = `<tr><td colspan="3" class="text-center text-muted py-4">No audit activity recorded yet.</td></tr>`;
      } else {
        actBody.innerHTML = d.recent_activity
          .map(
            (a) => `
          <tr>
            <td class="mono small">${window.ForensicUI.escapeHtml(a.created_at)}</td>
            <td class="mono small">${window.ForensicUI.escapeHtml(a.action)}</td>
            <td class="small">${window.ForensicUI.escapeHtml(a.details)}</td>
          </tr>
        `
          )
          .join("");
      }
    } catch (err) {
      window.ForensicUI.showToast(err.message, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", loadDashboard);
  window.addEventListener("forensic:scope-changed", loadDashboard);
  window.addEventListener("forensic:data-updated", loadDashboard);
})();
