/* Investigation Reports & CSV Export page logic */

(() => {
  async function loadReports() {
    const tbody = document.getElementById("reportsTableBody");
    try {
      const res = await window.ForensicUI.apiJson("/api/reports");
      const items = res.reports || [];
      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="text-center text-muted py-4">No reports generated yet. Use the forms above to generate a PDF or CSV export.</td></tr>`;
        return;
      }

      const e = window.ForensicUI.escapeHtml;
      tbody.innerHTML = items
        .map(
          (r) => `
        <tr>
          <td class="mono small">${e(r.report_uid)}</td>
          <td>${e(r.title)}</td>
          <td><span class="badge-pill badge-info">${e(r.report_format)}</span> <span class="small text-muted">${e(r.report_scope)}</span></td>
          <td>${e(r.investigator_name)}</td>
          <td class="mono small" style="max-width: 190px; word-break: break-all;">${e(r.sha256_hash)}</td>
          <td class="mono small">${e(r.created_at)}</td>
          <td><a href="/api/reports/${r.id}/download" class="btn btn-sm btn-outline-primary py-0 px-2">Download (${r.file_size} B)</a></td>
        </tr>
      `
        )
        .join("");
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-danger text-center py-3">${window.ForensicUI.escapeHtml(err.message)}</td></tr>`;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadReports();

    document.getElementById("pdfReportForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btnGenPdf");
      btn.disabled = true;
      btn.textContent = "Generating PDF...";
      try {
        const res = await window.ForensicUI.apiJson("/api/reports/pdf", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            title: document.getElementById("pdfTitle").value,
            investigator_name: document.getElementById("pdfInvestigator").value,
            investigator_notes: document.getElementById("pdfNotes").value,
            include_demo: document.getElementById("pdfIncludeDemo").checked,
          }),
        });
        window.ForensicUI.showToast(`PDF Report ${res.report.report_uid} generated successfully.`, "success");
        loadReports();
      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Generate PDF Report";
      }
    });

    document.getElementById("csvExportForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btnGenCsv");
      btn.disabled = true;
      btn.textContent = "Exporting CSV...";
      try {
        const res = await window.ForensicUI.apiJson("/api/reports/csv", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            export_type: document.getElementById("csvExportType").value,
            investigator_name: document.getElementById("csvInvestigator").value,
            include_demo: document.getElementById("csvIncludeDemo").checked,
          }),
        });
        window.ForensicUI.showToast(`CSV Export ${res.report.report_uid} generated.`, "success");
        loadReports();
      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Export CSV File";
      }
    });
  });
})();
