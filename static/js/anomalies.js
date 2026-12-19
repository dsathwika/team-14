/* Timestamp Anomaly Analysis page logic */

(() => {
  let catChart = null;
  let sevChart = null;
  let cachedAnomalies = [];

  async function loadAnomalies() {
    const params = new URLSearchParams();
    params.set("demo_mode", window.ForensicUI.getDemoScope());
    const evId = document.getElementById("fltAnmEvidence")?.value;
    const cat = document.getElementById("fltAnmCategory")?.value;
    const sev = document.getElementById("fltAnmSeverity")?.value;
    const st = document.getElementById("fltAnmStatus")?.value;
    if (evId) params.set("evidence_id", evId);
    if (cat) params.set("category", cat);
    if (sev) params.set("severity", sev);
    if (st) params.set("verification_status", st);

    const tbody = document.getElementById("anomaliesTableBody");
    try {
      const res = await window.ForensicUI.apiJson(`/api/anomalies?${params.toString()}`);
      const d = res.data;
      cachedAnomalies = d.anomalies || [];

      document.getElementById("anmTotalCount").textContent = d.total;

      if (typeof Chart !== "undefined") {
        if (catChart) catChart.destroy();
        catChart = new Chart(document.getElementById("chartAnomalyCategory"), {
          type: "bar",
          data: {
            labels: Object.keys(d.by_category || {}),
            datasets: [{ label: "Count", data: Object.values(d.by_category || {}), backgroundColor: "#fbbf24" }],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
              x: { ticks: { color: "#94a3b8", font: { size: 10 } } },
              y: { beginAtZero: true, ticks: { color: "#94a3b8", precision: 0 } },
            },
          },
        });

        if (sevChart) sevChart.destroy();
        sevChart = new Chart(document.getElementById("chartAnomalySeverity"), {
          type: "doughnut",
          data: {
            labels: Object.keys(d.by_severity || {}),
            datasets: [
              {
                data: Object.values(d.by_severity || {}),
                backgroundColor: ["#f87171", "#fb923c", "#fbbf24", "#60a5fa"],
                borderColor: "#111827",
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1", boxWidth: 10 } } },
          },
        });
      }

      if (!cachedAnomalies.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="text-center text-muted py-4">No timestamp anomaly indicators match the selected filters.</td></tr>`;
        return;
      }

      const e = window.ForensicUI.escapeHtml;
      tbody.innerHTML = cachedAnomalies
        .map(
          (a) => `
        <tr>
          <td class="mono small">
            <div>${e(a.anomaly_uid)}</div>
            <div class="text-muted">${e(a.verification_status)}</div>
          </td>
          <td class="small">
            <div class="fw-semibold">${e(a.anomaly_category)}</div>
            <div class="mono text-muted" style="font-size:0.75rem;">${e(a.detection_rule)}</div>
          </td>
          <td>${window.ForensicUI.severityBadge(a.severity)}</td>
          <td class="small">
            <div>${e(a.source_filename || "-")}</div>
            ${a.event_id ? `<a href="/events/${a.event_id}" class="mono link-info">${e(a.event_uid)}</a>` : "-"}
          </td>
          <td class="mono small">
            <div>Obs: ${e(a.observed_timestamp || "-")}</div>
            <div>Cmp: ${e(a.comparison_timestamp || "-")}</div>
            ${a.time_difference_seconds !== null ? `<div class="text-warning">Diff: ${a.time_difference_seconds}s</div>` : ""}
          </td>
          <td class="small" style="max-width: 340px;">
            <div>${e(a.explanation)}</div>
            <div class="text-info mt-1"><strong>Verify:</strong> ${e(a.recommended_verification)}</div>
          </td>
          <td>
            <button type="button" class="btn btn-sm btn-outline-info py-0 px-2 btn-review-anm" data-id="${a.id}">Review</button>
          </td>
        </tr>
      `
        )
        .join("");

      tbody.querySelectorAll(".btn-review-anm").forEach((btn) => {
        btn.addEventListener("click", () => openReviewDialog(Number(btn.dataset.id)));
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-danger text-center py-3">${window.ForensicUI.escapeHtml(err.message)}</td></tr>`;
    }
  }

  function openReviewDialog(anomalyId) {
    const a = cachedAnomalies.find((x) => x.id === anomalyId);
    if (!a) return;
    const e = window.ForensicUI.escapeHtml;
    const html = `
      <div class="small mb-3">
        <strong>${e(a.anomaly_uid)} &mdash; ${e(a.anomaly_category)}</strong>
        <p class="mt-2 mb-1">${e(a.explanation)}</p>
        <div class="text-info">Recommended verification: ${e(a.recommended_verification)}</div>
      </div>
      <form id="anmReviewForm">
        <div class="mb-2">
          <label for="anmReviewStatus" class="form-label">Verification Status</label>
          <select id="anmReviewStatus" class="form-select form-select-sm">
            ${["UNVERIFIED", "CONFIRMED", "EXPLAINED", "FALSE_POSITIVE"]
              .map((st) => `<option value="${st}" ${a.verification_status === st ? "selected" : ""}>${st}</option>`)
              .join("")}
          </select>
        </div>
        <div class="mb-3">
          <label for="anmReviewNotes" class="form-label">Investigator Notes</label>
          <textarea id="anmReviewNotes" class="form-control form-control-sm" rows="3">${e(a.investigator_notes || "")}</textarea>
        </div>
        <button type="submit" class="btn btn-sm btn-primary">Save Verification Assessment</button>
      </form>
    `;
    window.ForensicUI.openDialog(`Review Anomaly ${a.anomaly_uid}`, html);

    document.getElementById("anmReviewForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await window.ForensicUI.apiJson(`/api/anomalies/${a.id}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            verification_status: document.getElementById("anmReviewStatus").value,
            investigator_notes: document.getElementById("anmReviewNotes").value,
          }),
        });
        document.getElementById("globalDetailDialog").close();
        window.ForensicUI.showToast(`Updated anomaly ${a.anomaly_uid}.`, "success");
        loadAnomalies();
      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadAnomalies();

    document.getElementById("btnFilterAnomalies").addEventListener("click", loadAnomalies);
    document.getElementById("btnRunAnomalyEngine").addEventListener("click", async () => {
      const threshold = Number(document.getElementById("anmClockThreshold").value || 120);
      try {
        const res = await window.ForensicUI.apiJson("/api/anomalies/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ clock_discrepancy_threshold_seconds: threshold }),
        });
        window.ForensicUI.showToast(`Anomaly scan finished: ${res.detected_count} indicator(s) recorded.`, "success");
        loadAnomalies();
      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      }
    });
  });

  window.addEventListener("forensic:scope-changed", loadAnomalies);
  window.addEventListener("forensic:data-updated", loadAnomalies);
})();
