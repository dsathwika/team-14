
/* Shared frontend utilities for the Digital Forensic Timeline Reconstruction System */

window.ForensicUI = (() => {
  const SCOPE_KEY = "df_timeline_demo_scope";

  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, type = "info") {
    const container = document.getElementById("globalToastContainer");
    if (!container) return;

    const alertType =
      type === "error" ? "danger" :
      type === "success" ? "success" :
      type === "warning" ? "warning" : "info";

    const wrapper = document.createElement("div");
    wrapper.className =
      `alert alert-${alertType} alert-dismissible fade show py-2 px-3 mb-2 small`;
    wrapper.role = "alert";

    wrapper.innerHTML = `
      <span>${escapeHtml(message)}</span>
      <button type="button"
        class="btn-close btn-sm"
        data-bs-dismiss="alert"
        aria-label="Dismiss"></button>
    `;

    container.appendChild(wrapper);

    setTimeout(() => {
      wrapper.remove();
    }, 6500);
  }

  function severityBadge(sev) {
    const s = (sev || "INFO").toUpperCase();

    const map = {
      CRITICAL: { cls: "badge-critical", icon: "!" },
      HIGH: { cls: "badge-high", icon: "▲" },
      MEDIUM: { cls: "badge-medium", icon: "◆" },
      LOW: { cls: "badge-low", icon: "●" },
      INFO: { cls: "badge-info", icon: "i" },
      UNKNOWN: { cls: "badge-info", icon: "?" }
    };

    const cfg = map[s] || map.INFO;

    return `
      <span class="badge-pill ${cfg.cls}">
        <span aria-hidden="true">${cfg.icon}</span>
        ${escapeHtml(s)}
      </span>
    `;
  }

  function timestampStatusBadge(status) {
    const map = {
      NORMALIZED: {
        cls: "badge-ok",
        label: "UTC Verified"
      },
      ASSUMED_UTC_FROM_NAIVE: {
        cls: "badge-medium",
        label: "TZ Unknown (Assumed UTC)"
      },
      INVALID: {
        cls: "badge-critical",
        label: "Invalid Timestamp"
      },
      MISSING: {
        cls: "badge-high",
        label: "Missing Timestamp"
      }
    };

    const cfg = map[status] || {
      cls: "badge-info",
      label: status || "Unknown"
    };

    return `
      <span class="badge-pill ${cfg.cls}">
        ${escapeHtml(cfg.label)}
      </span>
    `;
  }

  function getDemoScope() {
    return localStorage.getItem(SCOPE_KEY) || "all";
  }

  function setDemoScope(val) {
    localStorage.setItem(SCOPE_KEY, val);
  }

  function openDialog(title, htmlContent) {
    const dialog = document.getElementById("globalDetailDialog");
    const titleEl = document.getElementById("globalDialogTitle");
    const bodyEl = document.getElementById("globalDialogBody");

    if (!dialog || !titleEl || !bodyEl) return;

    titleEl.textContent = title;
    bodyEl.innerHTML = htmlContent;
    dialog.returnValue = "";
    dialog.showModal();
  }

  function initDialogs() {
    const dialog = document.getElementById("globalDetailDialog");
    const closeBtn = document.getElementById("globalDialogCloseBtn");

    if (dialog && closeBtn) {
      closeBtn.addEventListener("click", () => {
        dialog.close("close");
      });

      dialog.addEventListener("close", () => {
        dialog.returnValue = "";
      });

      if (!("closedBy" in HTMLDialogElement.prototype)) {
        const outside = (e) => {
          const r = dialog.getBoundingClientRect();

          return (
            e.clientX < r.left ||
            e.clientX > r.right ||
            e.clientY < r.top ||
            e.clientY > r.bottom
          );
        };

        let pressedOutside = false;

        dialog.addEventListener("pointerdown", (e) => {
          pressedOutside = outside(e);
        });

        dialog.addEventListener("pointerup", (e) => {
          if (pressedOutside && outside(e)) {
            dialog.close();
          }
        });
      }
    }
  }

  async function apiJson(url, options = {}) {
    const resp = await fetch(url, options);
    const data = await resp.json().catch(() => ({}));

    // HTTP 207 means the operation completed with partial results.
    // The caller must inspect the returned status and cleanup errors.
    if (!resp.ok && resp.status !== 207) {
      throw new Error(
        data.message || `Request failed with status ${resp.status}`
      );
    }

    return data;
  }

  document.addEventListener("DOMContentLoaded", () => {
    initDialogs();

    const scopeSelect = document.getElementById("globalDemoMode");

    if (scopeSelect) {
      scopeSelect.value = getDemoScope();

      scopeSelect.addEventListener("change", () => {
        setDemoScope(scopeSelect.value);

        window.dispatchEvent(
          new CustomEvent("forensic:scope-changed", {
            detail: { scope: scopeSelect.value }
          })
        );
      });
    }

    const demoBtn = document.getElementById("btnQuickLoadDemo");

    if (demoBtn) {
      demoBtn.addEventListener("click", async () => {
        demoBtn.disabled = true;

        const orig = demoBtn.textContent;
        demoBtn.textContent = "Loading Demo...";

        try {
          const res = await apiJson("/api/demo/load", {
            method: "POST"
          });

          const s = res.summary;

          if (s.loaded_count > 0) {
            showToast(
              `Loaded ${s.loaded_count} synthetic sample file(s): ${s.loaded_files.join(", ")}.`,
              "success"
            );
          } else {
            showToast(
              `Demo sample files already loaded (${s.skipped_count} skipped).`,
              "info"
            );
          }

          window.dispatchEvent(
            new CustomEvent("forensic:data-updated")
          );
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          demoBtn.disabled = false;
          demoBtn.textContent = orig;
        }
      });
    }
  });

  return {
    escapeHtml,
    showToast,
    severityBadge,
    timestampStatusBadge,
    getDemoScope,
    openDialog,
    apiJson
  };
})();
