
/* Evidence Management page logic
   Uses delegated click handling so Delete and Verify continue
   working after the evidence table is refreshed.
*/

(() => {
  "use strict";

  let initialized = false;
  const selectedEvidenceIds = new Set();

  const $ = (selector, root = document) =>
    root.querySelector(selector);

  function updateSelectionState() {
    const count = $("#selectedEvidenceCount");
    const selectAll = $("#selectAllEvidence");
    const deleteButton = $("#btnDeleteSelectedEvidence");
    const checkboxes = Array.from(
      document.querySelectorAll(".evidence-select")
    );

    if (count) {
      count.textContent = `${selectedEvidenceIds.size} selected`;
    }

    if (deleteButton) {
      deleteButton.disabled = selectedEvidenceIds.size === 0;
    }

    checkboxes.forEach((checkbox) => {
      const selected = selectedEvidenceIds.has(checkbox.dataset.id);
      checkbox.checked = selected;
      checkbox.closest("tr")?.classList.toggle(
        "is-selected",
        selected
      );
    });

    if (selectAll) {
      const selectedCount = checkboxes.filter(
        (checkbox) => checkbox.checked
      ).length;
      selectAll.checked =
        checkboxes.length > 0 && selectedCount === checkboxes.length;
      selectAll.indeterminate =
        selectedCount > 0 && selectedCount < checkboxes.length;
    }
  }

  async function loadEvidenceList() {
    const tbody = $("#evidenceTableBody");
    if (!tbody) return;

    selectedEvidenceIds.clear();
    updateSelectionState();

    try {
      const scope = window.ForensicUI.getDemoScope();
      const res = await window.ForensicUI.apiJson(
        `/api/evidence?demo_mode=${encodeURIComponent(scope)}`
      );

      const items = res.evidence || [];

      if (!items.length) {
        tbody.innerHTML = `
          <tr>
            <td colspan="9" class="text-center text-muted py-4">
              No evidence files found in this scope.
              Upload files or load the synthetic demonstration dataset.
            </td>
          </tr>`;
        return;
      }

      tbody.innerHTML = items.map((e) => `
        <tr>
          <td class="evidence-select-column">
            <input type="checkbox"
                   class="evidence-select"
                   data-id="${e.id}"
                   aria-label="Select evidence ${window.ForensicUI.escapeHtml(e.evidence_uid)}">
          </td>

          <td class="mono">
            <a href="/evidence/${e.id}" class="link-info">
              ${window.ForensicUI.escapeHtml(e.evidence_uid)}
            </a>
            ${e.is_demo
              ? '<div><span class="badge-pill badge-demo mt-1">DEMO SAMPLE</span></div>'
              : ""}
          </td>

          <td>
            <div class="fw-semibold">
              ${window.ForensicUI.escapeHtml(e.original_filename)}
            </div>
            <div class="small text-muted mono">
              ${window.ForensicUI.escapeHtml(e.upload_date)}
            </div>
          </td>

          <td>
            ${window.ForensicUI.escapeHtml(e.source_type)}
            <br>
            <span class="small text-muted">
              ${window.ForensicUI.escapeHtml(e.operating_system)}
            </span>
          </td>

          <td class="mono">${e.file_size} B</td>

          <td class="mono small"
              style="max-width:210px;word-break:break-all">
            ${window.ForensicUI.escapeHtml(e.sha256_hash)}
          </td>

          <td>
            <span class="badge-pill ${
              e.integrity_status === "VERIFIED"
                ? "badge-ok"
                : "badge-critical"
            }">
              ${window.ForensicUI.escapeHtml(e.integrity_status)}
            </span>
          </td>

          <td>
            <span class="text-success fw-semibold">
              ${e.processed_records}
            </span> OK
            <br>
            <span class="text-warning">
              ${e.rejected_records}
            </span> Rejected
          </td>

          <td>
            <div class="d-flex flex-column gap-1">
              <a href="/evidence/${e.id}"
                 class="btn btn-xs btn-outline-info btn-sm py-0 px-2">
                Details
              </a>

              <button type="button"
                      class="btn btn-sm py-0 px-2 btn-outline-success btn-verify-ev"
                      data-id="${e.id}">
                Verify SHA-256
              </button>

              <button type="button"
                      class="btn btn-sm py-0 px-2 btn-outline-danger btn-delete-ev"
                      data-id="${e.id}"
                      data-uid="${window.ForensicUI.escapeHtml(e.evidence_uid)}">
                Delete
              </button>
            </div>
          </td>
        </tr>
      `).join("");

      updateSelectionState();

    } catch (err) {
      console.error("Failed to load evidence:", err);

      tbody.innerHTML = `
        <tr>
          <td colspan="9" class="text-danger text-center py-3">
            ${window.ForensicUI.escapeHtml(err.message)}
          </td>
        </tr>`;
    }
  }

  async function deleteEvidence(button) {
    const id = button.dataset.id;
    const uid = button.dataset.uid || id;

    if (!id || !/^\d+$/.test(id)) {
      window.ForensicUI.showToast("Invalid evidence ID.", "error");
      return;
    }

    if (!confirm(
      `Delete evidence ${uid} and all extracted events/findings?`
    )) return;

    button.disabled = true;

    try {
      const result = await window.ForensicUI.apiJson(
        `/api/evidence/${id}`,
        { method: "DELETE" }
      );

      window.ForensicUI.showToast(
        result.message || `Removed evidence ${uid}.`,
        "success"
      );

      await loadEvidenceList();

      window.dispatchEvent(
        new CustomEvent("forensic:data-updated")
      );

    } catch (err) {
      console.error("Evidence deletion failed:", err);
      window.ForensicUI.showToast(err.message, "error");
      button.disabled = false;
    }
  }

  async function deleteSelectedEvidence(button) {
    const evidenceIds = Array.from(selectedEvidenceIds)
      .map((value) => Number(value))
      .filter((value) => Number.isInteger(value) && value > 0);

    if (!evidenceIds.length) return;

    if (!confirm(
      `Delete ${evidenceIds.length} selected evidence record(s) and all extracted events/findings?`
    )) return;

    button.disabled = true;

    try {
      const result = await window.ForensicUI.apiJson(
        "/api/evidence/bulk",
        {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ evidence_ids: evidenceIds }),
        }
      );

      window.ForensicUI.showToast(
        result.message || `Deleted ${evidenceIds.length} evidence record(s).`,
        result.status === "partial" ? "warning" : "success"
      );

      await loadEvidenceList();

      window.dispatchEvent(
        new CustomEvent("forensic:data-updated")
      );

    } catch (err) {
      console.error("Bulk evidence deletion failed:", err);
      window.ForensicUI.showToast(err.message, "error");
      updateSelectionState();
    }
  }

  async function verifyEvidence(button) {
    const id = button.dataset.id;
    if (!id) return;

    button.disabled = true;

    try {
      const result = await window.ForensicUI.apiJson(
        `/api/evidence/${id}/verify`,
        { method: "POST" }
      );

      const verification = result.verification;

      window.ForensicUI.showToast(
        verification.message,
        verification.verified ? "success" : "error"
      );

      await loadEvidenceList();

    } catch (err) {
      console.error("Evidence verification failed:", err);
      window.ForensicUI.showToast(err.message, "error");
    } finally {
      button.disabled = false;
    }
  }

  function initializeEvidencePage() {
    if (initialized) return;
    initialized = true;

    const tbody = $("#evidenceTableBody");
    if (!tbody) return;

    // One permanent handler for all current and future table rows.
    tbody.addEventListener("click", async (event) => {
      const deleteButton = event.target.closest(".btn-delete-ev");
      if (deleteButton && tbody.contains(deleteButton)) {
        await deleteEvidence(deleteButton);
        return;
      }

      const verifyButton = event.target.closest(".btn-verify-ev");
      if (verifyButton && tbody.contains(verifyButton)) {
        await verifyEvidence(verifyButton);
      }
    });

    tbody.addEventListener("change", (event) => {
      const checkbox = event.target.closest(".evidence-select");
      if (!checkbox || !tbody.contains(checkbox)) return;

      if (checkbox.checked) {
        selectedEvidenceIds.add(checkbox.dataset.id);
      } else {
        selectedEvidenceIds.delete(checkbox.dataset.id);
      }

      updateSelectionState();
    });

    $("#selectAllEvidence")?.addEventListener("change", (event) => {
      const checkboxes = Array.from(
        document.querySelectorAll(".evidence-select")
      );

      selectedEvidenceIds.clear();
      if (event.currentTarget.checked) {
        checkboxes.forEach((checkbox) => {
          selectedEvidenceIds.add(checkbox.dataset.id);
        });
      }

      updateSelectionState();
    });

    $("#btnDeleteSelectedEvidence")?.addEventListener(
      "click",
      async (event) => {
        await deleteSelectedEvidence(event.currentTarget);
      }
    );

    $("#btnLoadDemoEvidence")?.addEventListener("click", async (event) => {
      const button = event.currentTarget;
      button.disabled = true;

      try {
        const result = await window.ForensicUI.apiJson(
          "/api/demo/load",
          { method: "POST" }
        );

        const summary = result.summary;

        window.ForensicUI.showToast(
          `Loaded ${summary.loaded_count} sample file(s), skipped ${summary.skipped_count} already present.`,
          "success"
        );

        await loadEvidenceList();

      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      } finally {
        button.disabled = false;
      }
    });

    $("#btnClearDemoEvidence")?.addEventListener("click", async (event) => {
      if (!confirm(
        "Remove demonstration sample records while keeping your uploaded evidence?"
      )) return;

      const button = event.currentTarget;
      button.disabled = true;

      try {
        const result = await window.ForensicUI.apiJson(
          "/api/demo/clear",
          { method: "POST" }
        );

        window.ForensicUI.showToast(
          `Cleared ${result.removed_count} demonstration evidence file(s).`,
          "info"
        );

        await loadEvidenceList();

      } catch (err) {
        window.ForensicUI.showToast(err.message, "error");
      } finally {
        button.disabled = false;
      }
    });

    loadEvidenceList();
  }

  // Works whether this script runs before or after DOMContentLoaded.
  if (document.readyState === "loading") {
    document.addEventListener(
      "DOMContentLoaded",
      initializeEvidencePage,
      { once: true }
    );
  } else {
    initializeEvidencePage();
  }

  window.addEventListener("forensic:scope-changed", loadEvidenceList);
  window.addEventListener("forensic:data-updated", loadEvidenceList);

})();
