/* Evidence Upload dropzone and ingestion workflow */

(() => {
  document.addEventListener("DOMContentLoaded", () => {
    const dropzone = document.getElementById("uploadDropzone");
    const fileInput = document.getElementById("evidenceFileInput");
    const preview = document.getElementById("selectedFilesPreview");
    const form = document.getElementById("uploadEvidenceForm");
    const btn = document.getElementById("btnStartUpload");
    const resultsPanel = document.getElementById("uploadResultsPanel");

    let selectedFiles = [];

    function renderSelected() {
      if (!selectedFiles.length) {
        preview.innerHTML = "";
        return;
      }
      preview.innerHTML =
        `<div class="fw-semibold mb-1">Selected files (${selectedFiles.length}):</div>` +
        selectedFiles
          .map((f) => `<div class="mono">&bull; ${window.ForensicUI.escapeHtml(f.name)} (${f.size} bytes)</div>`)
          .join("");
    }

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });

    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      selectedFiles = Array.from(e.dataTransfer.files || []);
      renderSelected();
    });

    fileInput.addEventListener("change", () => {
      selectedFiles = Array.from(fileInput.files || []);
      renderSelected();
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!selectedFiles.length) {
        window.ForensicUI.showToast("Please select at least one evidence file to upload.", "warning");
        return;
      }

      const fd = new FormData();
      for (const f of selectedFiles) {
        fd.append("files", f);
      }
      fd.append("include_metadata_events", document.getElementById("includeMetadataEvents").checked ? "true" : "false");

      btn.disabled = true;
      btn.textContent = "Hashing & Parsing...";
      resultsPanel.classList.add("d-none");

      try {
        const resp = await fetch("/api/evidence/upload", { method: "POST", body: fd });
        const data = await resp.json();

        let html = `<div class="alert alert-${resp.ok ? "success" : "danger"} small">${window.ForensicUI.escapeHtml(data.message || "Upload finished.")}</div>`;
        if (data.uploaded && data.uploaded.length) {
          html += `<h3 class="h6 mt-3">Processed Evidence Items</h3><ul class="list-group list-group-flush mb-3">`;
          for (const item of data.uploaded) {
            html += `<li class="list-group-item bg-transparent text-light border-secondary-subtle px-0 small">
              <strong><a href="/evidence/${item.id}" class="link-info mono">${window.ForensicUI.escapeHtml(item.evidence_uid)}</a></strong>
              &mdash; ${window.ForensicUI.escapeHtml(item.original_filename)}
              (<span class="text-success">${item.processed_records} OK</span>, <span class="text-warning">${item.rejected_records} rejected</span>)
              <div class="mono text-muted" style="font-size:0.75rem;">SHA-256: ${window.ForensicUI.escapeHtml(item.sha256_hash)}</div>
              ${item.metadata?.processing_counts?.duration_seconds !== undefined
                ? `<div class="text-muted" style="font-size:0.75rem;">Processing: ${item.metadata.processing_counts.duration_seconds}s; ${item.metadata.processing_counts.records_discovered || 0} discovered; ${item.metadata.processing_counts.records_stored || 0} stored.</div>`
                : ""}
            </li>`;
          }
          html += `</ul>`;
        }
        if (data.errors && data.errors.length) {
          html += `<h3 class="h6 text-danger">Rejected Files</h3><ul class="small text-warning">`;
          for (const err of data.errors) {
            html += `<li><strong>${window.ForensicUI.escapeHtml(err.filename)}</strong>: ${window.ForensicUI.escapeHtml(err.error)}</li>`;
          }
          html += `</ul>`;
        }

        resultsPanel.innerHTML = html;
        resultsPanel.classList.remove("d-none");
        if (data.uploaded && data.uploaded.length) {
          selectedFiles = [];
          fileInput.value = "";
          renderSelected();
          window.ForensicUI.showToast(data.message, data.errors?.length ? "warning" : "success");
        } else {
          window.ForensicUI.showToast(data.message || "Upload failed.", "error");
        }
      } catch (err) {
        window.ForensicUI.showToast("Failed to upload evidence files: " + err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Ingest, Hash & Analyze Evidence";
      }
    });
  });
})();
