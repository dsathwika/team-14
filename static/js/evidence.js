/* Evidence Management page logic */

(() => {
  async function loadEvidenceList() {
    const scope = window.ForensicUI.getDemoScope();
    const tbody = document.getElementById("evidenceTableBody");
    try {
      const res = await window.ForensicUI.apiJson(`/api/evidence?demo_mode=${encodeURIComponent(scope)}`);
      const items = res.evidence || [];
      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="text-center text-muted py-4">No evidence files found in this scope. Upload files or load the synthetic demonstration dataset.</td></tr>`;
        return;
      }

      tbody.innerHTML = items
        .map(
          (e) => `
        <tr>
          <td class="mono">
            <a href="/evidence/${e.id}" class="link-info">${window.ForensicUI.escapeHtml(e.evidence_uid)}</a>
            ${e.is_demo ? '<div><span class="badge-pill badge-demo mt-1">DEMO SAMPLE</span></div>' : ""}
          </td>
          <td>
            <div class="fw-semibold">${window.ForensicUI.escapeHtml(e.original_filename)}</div>
            <div class="small text-muted mono">${window.ForensicUI.escapeHtml(e.upload_date)}</div>
          </td>
          <td>${window.ForensicUI.escapeHtml(e.source_type)}<br><span class="small text-muted">${window.ForensicUI.escapeHtml(e.operating_system)}</span></td>
          <td class="mono">${e.file_size} B</td>
          <td class="mono small" style="max-width: 210px; word-break: break-all;">${window.ForensicUI.escapeHtml(e.sha256_hash)}</td>
          <td>
            <span class="badge-pill ${e.integrity_status === "VERIFIED" ? "badge-ok" : "badge-critical"}">${window.ForensicUI.escapeHtml(e.integrity_status)}</span>
          </td>
          <td>
            <span class="text-success fw-semibold">${e.processed_records}</span> OK<br>
            <span class="text-warning">${e.rejected_records}</span> Rejected
          </td>
          <td>
            <div class="d-flex flex-column gap-1">
              <a href="/evidence/${e.id}" class="btn btn-xs btn-outline-info btn-sm py-0 px-2">Details</a>
              <button type="button" class="btn btn-sm py-0 px-2 btn-outline-success btn-verify-ev" data-id="${e.id}">Verify SHA-256</button>
              <button type="button" class="btn btn-sm py-0 px-2 btn-outline-danger btn-delete-ev" data-id="${e.id}" data-uid="${window.ForensicUI.escapeHtml(e.evidence_uid)}">Delete</button>
            </div>
          </td>
        </tr>
      `
        )
        .join("");

      tbody.querySelectorAll(".btn-verify-ev").forEach((btn) => {
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          try {
            const res = await window.ForensicUI.apiJson(`/api/evidence/${btn.dataset.id}/verify`, { method: "POST" });
            const v = res.verification;
            window.ForensicUI.showToast(v.message, v.verified ? "success" : "error");
            loadEvidenceList();
          } catch (err) {
            window.ForensicUI.showToast(err.message, "error");
          } finally {
            btn.disabled = false;
          }
        });
      });

      tbody.querySelectorAll(".btn-delete-ev").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!confirm(`Delete evidence ${btn.dataset.uid} and all extracted events/findings?`)) return;
          btn.disabled = true;
          try {
            await window.ForensicUI.apiJson(`/api/evidence/${btn.dataset.id}`, { method: "DELETE" });
            window.ForensicUI.showToast(`Removed evidence ${btn.dataset.uid}.`, "info");
            loadEvidenceList();
          } catch (err) {
            window.ForensicUI.showToast(err.message, "error");
          } finally {
            btn.disabled = false;
          }
        });
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="text-danger text-center py-3">${window.ForensicUI.escapeHtml(err.message)}</td></tr>`;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadEvidenceList();

    document.getElementById("btnLoadDemoEvidence")?.addEventListener("click", async () => {
      try {
        const res = await window.ForensicUI.apiJson("/api/demo/load", { method: "POST" });
        const s = res.summary;
        window.ForensicUI.showToast(`Loaded ${s.loaded_count} sample file(s), skipped ${s.skipped_count} already present.`, "success");
        loadEvidenceList();
      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      }
    });

    document.getElementById("btnClearDemoEvidence")?.addEventListener("click", async () => {
      if (!confirm("Remove demonstration sample records while keeping your uploaded evidence?")) return;
      try {
        const res = await window.ForensicUI.apiJson("/api/demo/clear", { method: "POST" });
        window.ForensicUI.showToast(`Cleared ${res.removed_count} demonstration evidence file(s).`, "info");
        loadEvidenceList();
      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      }
    });
  });

  window.addEventListener("forensic:scope-changed", loadEvidenceList);
  window.addEventListener("forensic:data-updated", loadEvidenceList);
})();
