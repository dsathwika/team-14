/* Beginner-Friendly Investigation Dashboard */

(() => {

  let timelineChart = null;
  let sourceChart = null;
  let severityChart = null;


  // Safely display text received from the backend.
  function escapeHtml(value) {
    return window.ForensicUI.escapeHtml(String(value ?? ""));
  }


  // Convert internal source names into readable labels.
  function formatSource(source) {

    const sources = {
      "windows_evtx": "Windows Logs",
      "linux_auth": "Linux Logs",
      "csv_event_log": "CSV Event Logs",
      "csv_edr_telemetry": "Network Monitoring Logs",
      "csv_firewall_audit": "Firewall Logs",
      "file_metadata": "File Information",
      "generic": "General Log File"
    };

    return sources[source] || humanize(source);
  }


  // Convert technical words into readable text.
  function humanize(value) {

    return String(value || "Unknown")
      .replace(/[_-]+/g, " ")
      .toLowerCase()
      .replace(/\b\w/g, char => char.toUpperCase());

  }


  // Make processing statuses easier to understand.
  function formatStatus(status) {

    const statuses = {
      "COMPLETED": "Completed",
      "COMPLETED_WITH_ERRORS": "Completed with Warnings",
      "PROCESSING": "Processing",
      "FAILED": "Failed",
      "PENDING": "Waiting"
    };

    return statuses[status] || humanize(status);
  }


  // Make integrity status understandable.
  function formatIntegrity(status) {

    const statuses = {
      "VERIFIED": "Verified",
      "UNVERIFIED": "Not Verified",
      "FAILED": "Verification Failed",
      "PENDING": "Not Checked"
    };

    return statuses[status] || humanize(status);
  }


  // Convert technical investigation actions into readable messages.
  function formatAction(action) {

    const actions = {

      "EVIDENCE_INGESTED":
        "Evidence File Added",

      "ANOMALY_REVIEWED":
        "Unusual Activity Reviewed",

      "CSV_EXPORT_GENERATED":
        "Investigation Data Exported",

      "INVESTIGATOR_SESSION_STARTED":
        "Investigation Session Started",

      "REPORT_GENERATED":
        "Investigation Report Created",

      "EVIDENCE_DELETED":
        "Evidence File Deleted",

      "EVIDENCE_VERIFIED":
        "Evidence Integrity Checked"

    };

    return actions[action] || humanize(action);
  }


  // Display a simple explanation of recent activity.
  function formatActivityDescription(action) {

    const descriptions = {

      "EVIDENCE_INGESTED":
        "A new evidence file was added and sent for processing.",

      "ANOMALY_REVIEWED":
        "An unusual date or time entry was reviewed.",

      "CSV_EXPORT_GENERATED":
        "Investigation data was exported as a CSV file.",

      "INVESTIGATOR_SESSION_STARTED":
        "An investigator opened a new application session.",

      "REPORT_GENERATED":
        "An investigation report was created.",

      "EVIDENCE_DELETED":
        "An evidence file was deleted.",

      "EVIDENCE_VERIFIED":
        "The digital fingerprint of an evidence file was checked."

    };

    return descriptions[action] ||
      "An action was recorded in the investigation history.";
  }


  // Create or refresh charts.
  function renderChart(existing, canvasId, config) {

    if (existing) {
      existing.destroy();
    }

    const canvas = document.getElementById(canvasId);

    if (!canvas || typeof Chart === "undefined") {
      return null;
    }

    return new Chart(canvas, config);
  }


  // Load dashboard information from the backend.
  async function loadDashboard() {

    try {

      const scope = window.ForensicUI.getDemoScope();

      const response = await window.ForensicUI.apiJson(
        `/api/dashboard?demo_mode=${encodeURIComponent(scope)}`
      );

      const d = response.data;
      const c = d.counts;


      // ---------------------------------
      // 1. INVESTIGATION STATISTICS
      // ---------------------------------

      document.getElementById("kpiEvidenceCount").textContent =
        c.total_evidence_files;

      document.getElementById("kpiEventsCount").textContent =
        c.total_extracted_events;

      document.getElementById("kpiProcessedCount").textContent =
        c.total_processed_records;

      document.getElementById("kpiRejectedCount").textContent =
        c.total_rejected_records;

      document.getElementById("kpiAnomaliesCount").textContent =
        c.total_anomalies;

      document.getElementById("kpiCorrelationsCount").textContent =
        c.total_correlation_groups;


      // ---------------------------------
      // 2. ACTIVITY TIMELINE CHART
      // ---------------------------------

      const timelineLabels =
        Object.keys(d.timeline_overview || {});

      const timelineValues =
        Object.values(d.timeline_overview || {});

      timelineChart = renderChart(
        timelineChart,
        "chartTimelineOverview",
        {

          type: "bar",

          data: {

            labels: timelineLabels.length
              ? timelineLabels
              : ["No activities found"],

            datasets: [{

              label: "Activities Found",

              data: timelineValues.length
                ? timelineValues
                : [0],

              backgroundColor: "rgba(56, 189, 248, 0.55)",

              borderColor: "#38bdf8",

              borderWidth: 1

            }]

          },

          options: {

            responsive: true,

            maintainAspectRatio: false,

            plugins: {

              legend: {
                labels: {
                  color: "#cbd5e1"
                }
              }

            },

            scales: {

              x: {
                ticks: {
                  color: "#94a3b8"
                },
                grid: {
                  color: "#1e293b"
                }
              },

              y: {
                beginAtZero: true,
                ticks: {
                  color: "#94a3b8",
                  precision: 0
                },
                grid: {
                  color: "#1e293b"
                }
              }

            }

          }

        }
      );


      // ---------------------------------
      // 3. EVIDENCE SOURCE CHART
      // ---------------------------------

      const originalSourceLabels =
        Object.keys(d.source_distribution || {});

      const sourceValues =
        Object.values(d.source_distribution || {});

      const readableSourceLabels =
        originalSourceLabels.map(formatSource);

      sourceChart = renderChart(
        sourceChart,
        "chartSourceDist",
        {

          type: "doughnut",

          data: {

            labels: readableSourceLabels.length
              ? readableSourceLabels
              : ["No data available"],

            datasets: [{

              data: sourceValues.length
                ? sourceValues
                : [1],

              backgroundColor: [
                "#38bdf8",
                "#3b82f6",
                "#a78bfa",
                "#34d399",
                "#fbbf24"
              ],

              borderColor: "#111827"

            }]

          },

          options: {

            responsive: true,

            maintainAspectRatio: false,

            plugins: {

              legend: {

                position: "bottom",

                labels: {
                  color: "#cbd5e1",
                  boxWidth: 12
                }

              }

            }

          }

        }
      );


      // ---------------------------------
      // 4. ACTIVITY PRIORITY CHART
      // ---------------------------------

      const severityLabels =
        Object.keys(d.severity_distribution || {});

      const severityValues =
        Object.values(d.severity_distribution || {});

      const severityColors = severityLabels.map(level => {

        const colors = {

          "CRITICAL": "#f87171",
          "HIGH": "#fb923c",
          "MEDIUM": "#fbbf24",
          "LOW": "#60a5fa",
          "INFO": "#64748b"

        };

        return colors[level] || "#64748b";

      });


      const readableSeverityLabels =
        severityLabels.map(level => {

          const labels = {

            "CRITICAL": "Critical Priority",
            "HIGH": "High Priority",
            "MEDIUM": "Medium Priority",
            "LOW": "Low Priority",
            "INFO": "Informational"

          };

          return labels[level] || humanize(level);

        });


      severityChart = renderChart(
        severityChart,
        "chartSeverityDist",
        {

          type: "doughnut",

          data: {

            labels: readableSeverityLabels.length
              ? readableSeverityLabels
              : ["No data available"],

            datasets: [{

              data: severityValues.length
                ? severityValues
                : [1],

              backgroundColor: severityLabels.length
                ? severityColors
                : ["#334155"],

              borderColor: "#111827"

            }]

          },

          options: {

            responsive: true,

            maintainAspectRatio: false,

            plugins: {

              legend: {

                position: "bottom",

                labels: {
                  color: "#cbd5e1",
                  boxWidth: 12
                }

              }

            }

          }

        }
      );


      // ---------------------------------
      // 5. COLLECTED EVIDENCE TABLE
      // ---------------------------------

      const evidenceBody =
        document.getElementById("dashboardEvidenceBody");

      if (!d.evidence_items || !d.evidence_items.length) {

        evidenceBody.innerHTML = `
          <tr>
            <td colspan="5" class="text-center text-muted py-4">
              No files have been added yet.
              Upload evidence or try the sample investigation.
            </td>
          </tr>
        `;

      } else {

        evidenceBody.innerHTML = d.evidence_items.map(e => {

          const filename = escapeHtml(e.filename);

          const source = escapeHtml(formatSource(e.source_type));

          const status = escapeHtml(
            formatStatus(e.processing_status)
          );

          const integrity = escapeHtml(
            formatIntegrity(e.integrity_status)
          );

          const integrityClass =
            e.integrity_status === "VERIFIED"
              ? "badge-ok"
              : "badge-info";

          const demoBadge = e.is_demo
            ? '<span class="badge-pill badge-demo">SAMPLE</span>'
            : "";

          const warningCount = Number(e.rejected_records) || 0;

          return `

            <tr>

              <td>
                <a href="/evidence/${encodeURIComponent(e.id)}"
                   class="link-info">
                  ${filename}
                </a>
                ${demoBadge}
              </td>

              <td>${source}</td>

              <td>${status}</td>

              <td>
                <span class="text-success">
                  ${Number(e.processed_records) || 0}
                </span>
                <br>
                <small class="text-muted">
                  ${warningCount} needing attention
                </small>
              </td>

              <td>
                <span class="badge-pill ${integrityClass}">
                  ${integrity}
                </span>
              </td>

            </tr>

          `;

        }).join("");

      }


      // ---------------------------------
      // 6. RECENT INVESTIGATION ACTIVITY
      // ---------------------------------

      const activityBody =
        document.getElementById("dashboardActivityBody");

      if (!d.recent_activity || !d.recent_activity.length) {

        activityBody.innerHTML = `
          <tr>
            <td colspan="3" class="text-center text-muted py-4">
              No investigation activity recorded yet.
            </td>
          </tr>
        `;

      } else {

        activityBody.innerHTML = d.recent_activity.map(a => {

          const readableAction = escapeHtml(
            formatAction(a.action)
          );

          const description = escapeHtml(
            formatActivityDescription(a.action)
          );

          const timestamp = escapeHtml(a.created_at);

          const originalAction = escapeHtml(a.action);

          const originalDetails = escapeHtml(a.details);

          return `

            <tr>

              <td class="small mono">
                ${timestamp}
              </td>

              <td>
                <strong>${readableAction}</strong>
              </td>

              <td class="small">

                ${description}

                <details class="mt-2">

                  <summary class="text-info"
                           style="cursor:pointer;">
                    Technical details
                  </summary>

                  <div class="mt-2">

                    <small class="text-muted">
                      Original action:
                    </small>

                    <div class="mono small mb-2">
                      ${originalAction}
                    </div>

                    <small class="text-muted">
                      Recorded information:
                    </small>

                    <div class="code-block mt-1">
                      ${originalDetails}
                    </div>

                  </div>

                </details>

              </td>

            </tr>

          `;

        }).join("");

      }

    } catch (error) {

      window.ForensicUI.showToast(
        error.message,
        "error"
      );

    }

  }


  // ---------------------------------
  // INITIALIZATION
  // ---------------------------------

  document.addEventListener(
    "DOMContentLoaded",
    loadDashboard
  );

  window.addEventListener(
    "forensic:scope-changed",
    loadDashboard
  );

  window.addEventListener(
    "forensic:data-updated",
    loadDashboard
  );

})();