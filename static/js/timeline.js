
/* ============================================================
   FORENSIC TIMELINE
   Plain-language investigator view
   Compatible with the existing timeline API and page.
   Original forensic records remain unchanged.
   ============================================================ */

(() => {
    "use strict";

    const API_URL = "/api/timeline";
    const PER_PAGE = 50;

    let currentPage = 1;
    let totalPages = 1;
    let currentEvents = [];
    let requestController = null;

    const $ = id => document.getElementById(id);

    const getElement = (...ids) => {
        for (const id of ids) {
            const element = $(id);
            if (element) return element;
        }
        return null;
    };

    const value = (...values) => {
        for (const item of values) {
            if (item !== undefined && item !== null && item !== "") {
                return item;
            }
        }
        return "";
    };

    const escapeHTML = input => String(input ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");

    function getField(event, ...names) {
        return value(...names.map(name => event[name]));
    }

    function getType(event) {
        return String(getField(
            event, "event_type", "event_category", "type"
        ) || "GENERAL_EVENT").toUpperCase();
    }

    function getCategory(event) {
        return String(getField(
            event, "event_category", "event_type"
        ) || "GENERAL_EVENT").toUpperCase();
    }

    function getCategoryLabel(event) {
        return getField(event, "category_label") ||
            getCategory(event).replaceAll("_", " ").toLowerCase();
    }

    function getRelevance(event) {
        return getField(event, "investigation_relevance") || "UNKNOWN";
    }

    function getRelevanceLabel(event) {
        return getField(event, "relevance_label") ||
            getRelevance(event).replaceAll("_", " ").toLowerCase();
    }

    function getWhyItMatters(event) {
        return getField(event, "why_it_matters") ||
            "Interpretation unavailable from the available metadata.";
    }

    function getKeyDetails(event) {
        const details = event.key_details;
        return details && typeof details === "object" ? details : {};
    }

    function getProvider(event) {
        return getField(event, "provider") || "";
    }

    function getChannel(event) {
        return getField(event, "channel") || "";
    }

    function getEventId(event) {
        return getField(event, "event_id") || "";
    }

    function getOriginalMessage(event) {
        return getField(
            event,
            "original_message",
            "message",
            "raw_message"
        ) || "";
    }

    function getDescription(event) {
        return String(getField(
            event,
            "event_description",
            "description",
            "message",
            "event_message"
        ) || "No description available.");
    }

    function getUser(event) {
        return getField(event, "username", "user", "account_name") || "-";
    }

    function getIP(event) {
        return getField(event, "ip_address", "source_ip", "ip") || "-";
    }

    function getHost(event) {
        return getField(event, "hostname", "host", "computer_name") || "-";
    }

    function getSource(event) {
        return getField(
            event, "source_filename", "original_filename", "filename"
        ) || "Unknown evidence";
    }

    function getTime(event) {
        return getField(
            event,
            "normalized_timestamp",
            "normalized_timestamp_iso",
            "timestamp"
        );
    }

    function getFriendlyTitle(event) {
        const presentationTitle = getField(event, "event_title");
        if (presentationTitle) return presentationTitle;

        const type = getType(event);
        const raw = getDescription(event).toLowerCase();

        const labels = [
            [/LINUX_AUTH_FAILURE|AUTH_FAILURE|FAILED_LOGIN/, "Failed login attempt"],
            [/LINUX_AUTH_SUCCESS|AUTH_SUCCESS|SUCCESSFUL_LOGIN/, "Successful login"],
            [/LINUX_PRIVILEGE_ESCALATION|PRIVILEGE_ESCALATION/, "Administrator privileges used"],
            [/EDR_SCRIPT_EXECUTION|SCRIPT_EXECUTION/, "Command or script executed"],
            [/FILESYSTEM_MAC_MODIFIED|FILE_MODIFIED/, "File modified"],
            [/FILESYSTEM_MAC_ACCESSED|FILE_ACCESSED/, "File access recorded"],
            [/FILESYSTEM_MAC_CREATED|FILE_CREATED/, "File creation recorded"],
            [/PROCESS_CREATION|PROCESS_START/, "Program started"],
            [/PROCESS_TERMINATION|PROCESS_END/, "Program stopped"],
            [/ACCOUNT_CREATED|USER_CREATED/, "User account created"],
            [/ACCOUNT_DELETED|USER_DELETED/, "User account deleted"],
            [/ACCOUNT_DISABLED/, "User account disabled"],
            [/ACCOUNT_ENABLED/, "User account enabled"],
            [/PASSWORD_CHANGE|PASSWORD_CHANGED/, "Account password changed"],
            [/NETWORK_CONNECTION|NETWORK_CONNECT/, "Network connection recorded"],
            [/FIREWALL/, "Firewall activity recorded"],
            [/USB|REMOVABLE_MEDIA/, "Removable device activity"],
            [/REGISTRY/, "System configuration changed"],
            [/SERVICE_INSTALL|SERVICE_CREATED/, "System service installed"],
            [/SERVICE_START/, "System service started"],
            [/SERVICE_STOP/, "System service stopped"],
            [/LINUX_SYSTEM_LOG/, "System activity recorded"],
            [/AUTH_SESSION_CHECK/, "User session activity checked"],
            [/CSV_EVENT/, "Imported security event"]
        ];

        for (const [pattern, label] of labels) {
            if (pattern.test(type)) return label;
        }

        if (/failed password|authentication failure/.test(raw)) {
            return "Failed login attempt";
        }

        if (/accepted password|accepted publickey/.test(raw)) {
            return "Successful login";
        }

        if (/sudo|user=root/.test(raw)) {
            return "Administrator privileges used";
        }

        if (/modified/.test(raw)) return "File modified";
        if (/created/.test(raw)) return "File created";
        if (/deleted/.test(raw)) return "File deleted";

        return "Event recorded; interpretation unavailable";
    }

    function getFriendlyDescription(event) {
        if (getField(event, "event_title")) {
            return getDescription(event);
        }

        const type = getType(event);
        const raw = getDescription(event);
        const lower = raw.toLowerCase();

        const user = getUser(event);
        const ip = getIP(event);
        const host = getHost(event);

        if (/LINUX_PRIVILEGE_ESCALATION|PRIVILEGE_ESCALATION/.test(type) ||
            lower.includes("sudo") || lower.includes("user=root")) {

            const command = raw.match(/COMMAND=([^;]+)/i)?.[1]?.trim() || "";

            if (command && /\b(tar|gzip|zip)\b/i.test(command)) {
                return `${user} used administrator privileges to create or manage a compressed archive involving system data.`;
            }

            return `${user} used administrator privileges to execute a command on this device. The exact command is available in the original evidence.`;
        }

        if (/LINUX_AUTH_FAILURE|AUTH_FAILURE|FAILED_LOGIN/.test(type) ||
            lower.includes("failed password")) {
            return `A login attempt for ${user} was unsuccessful${ip !== "-" ? ` from IP address ${ip}` : ""}.`;
        }

        if (/LINUX_AUTH_SUCCESS|AUTH_SUCCESS|SUCCESSFUL_LOGIN/.test(type) ||
            lower.includes("accepted password") ||
            lower.includes("accepted publickey")) {
            return `${user} successfully signed in${ip !== "-" ? ` from IP address ${ip}` : ""}.`;
        }

        if (/EDR_SCRIPT_EXECUTION|SCRIPT_EXECUTION/.test(type)) {
            return `A command or script was executed on ${host}. The monitoring record flagged this activity for investigation.`;
        }

        if (/FILESYSTEM_MAC_MODIFIED|FILE_MODIFIED/.test(type)) {
            return "The file's recorded modification time was captured from filesystem metadata.";
        }

        if (/FILESYSTEM_MAC_ACCESSED|FILE_ACCESSED/.test(type)) {
            return "The file's recorded access time was captured. This metadata alone does not establish who opened the file.";
        }

        if (/FILESYSTEM_MAC_CREATED|FILE_CREATED/.test(type)) {
            return "The file's recorded creation time was captured from filesystem metadata.";
        }

        if (/AUTH_SESSION_CHECK/.test(type)) {
            return "A user session audit was recorded. The original record did not specify a timezone.";
        }

        if (/LINUX_SYSTEM_LOG/.test(type)) {
            if (lower.includes("started")) {
                return "A system service or scheduled activity was started.";
            }
            if (lower.includes("stopped")) {
                return "A system service or scheduled activity was stopped.";
            }
            if (lower.includes("failed")) {
                return "A system operation failed. Review the original record for details.";
            }
        }

        if (/CSV_EVENT/.test(type)) {
            return "An event was imported from a CSV evidence file. Its original information is available in the event details.";
        }

        return raw.replace(/^\[[^\]]+\]\s*/, "").trim() ||
            "Event recorded; interpretation unavailable.";
    }

    function getTimestampExplanation(event) {
        const status = String(getField(
            event, "timestamp_status", "timezone_status"
        )).toLowerCase();

        if (status.includes("unknown") || status.includes("assumed")) {
            return "The original record did not specify a timezone. UTC was assumed to arrange the event in the timeline.";
        }

        if (status.includes("anomal")) {
            return "This timestamp was flagged for review because it may be inconsistent.";
        }

        return "The timestamp includes timezone information that was verified during normalization.";
    }

    function getAnomalyCount(event) {
        const count = Number(getField(event, "anomaly_count") || 0);
        return Number.isFinite(count) ? count : 0;
    }

    function getTimestampStatus(event) {
        const status = String(getField(
            event, "timestamp_status", "timezone_status"
        )).toLowerCase();

        if (status.includes("unknown") || status.includes("assumed")) {
            return "assumed";
        }

        if (status.includes("anomal")) return "review";

        return "verified";
    }

    function parseUTCDate(input) {
        if (!input) return null;

        let candidate = String(input).trim();
        if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/.test(candidate)) {
            candidate = candidate.replace(" ", "T") + "Z";
        }

        const date = new Date(candidate);
        return Number.isNaN(date.getTime()) ? null : date;
    }

    function formatTime(input) {
        const date = parseUTCDate(input);
        if (!date) return "Time unavailable";

        const iso = date.toISOString();
        const [day, clock] = iso.split("T");
        return `${day} · ${clock.slice(0, 8)} UTC`;
    }

    function getDay(event) {
        const time = getTime(event);
        if (!time) return "Date unavailable";

        const date = parseUTCDate(time);
        return date ? date.toISOString().slice(0, 10) : "Date unavailable";
    }

    function severityClass(event) {
        const severity = String(
            getField(event, "severity") || "INFO"
        ).toUpperCase();

        if (severity === "CRITICAL") return "critical";
        if (severity === "HIGH") return "high";
        if (severity === "MEDIUM") return "medium";
        if (severity === "LOW") return "low";

        return "info";
    }

    function timestampBadge(event) {
        const status = getTimestampStatus(event);

        if (status === "assumed") {
            return '<span class="timeline-status timeline-status-warning">Timezone assumed</span>';
        }

        if (status === "review") {
            return '<span class="timeline-status timeline-status-warning">Timestamp needs review</span>';
        }

        return '<span class="timeline-status timeline-status-ok">Timezone verified</span>';
    }

    function keyDetailEntries(event) {
        const details = getKeyDetails(event);
        const entries = [];

        const add = (label, value) => {
            if (value !== undefined && value !== null && value !== "") {
                entries.push({ label, value: String(value) });
            }
        };

        add("User", details.user);
        add("Process", details.process);
        if (details.process_id) {
            const process = entries.find((entry) => entry.label === "Process");
            if (process) process.value += ` (PID ${details.process_id})`;
            else add("Process ID", details.process_id);
        }
        add("IP address", details.ip_address);
        add("Hostname", details.hostname);
        add("Application", details.application);
        add("Device", details.device);
        add("Source", details.source || getSource(event));

        return entries;
    }

    function compareRelatedEvents(event) {
        const evidence = $("fltEvidence");
        const provider = $("fltProvider");
        const eventId = $("fltEventId");
        const category = $("fltCategory");
        const relevance = $("fltRelevance");

        if (evidence && event.evidence_id) evidence.value = String(event.evidence_id);
        if (provider) provider.value = getProvider(event);
        if (eventId) eventId.value = getEventId(event);
        if (category) category.value = getCategory(event);
        if (relevance) relevance.value = getRelevance(event);

        currentPage = 1;
        loadTimeline();
        document.getElementById("timelineEventsHeading")?.scrollIntoView({
            behavior: "smooth",
            block: "start",
        });
    }

    function renderEvent(event) {
        const id = value(event.id, event.event_uid);
        const anomalies = getAnomalyCount(event);

        const normalizedTime = value(
            event.normalized_timestamp,
            event.normalized_timestamp_iso,
            "Not available"
        );
        const originalTime = value(
            event.original_timestamp,
            "Not available"
        );
        const rawRecord = value(
            event.raw_record,
            event.additional_metadata,
            event.raw_data,
            ""
        );
        const originalMessage = getOriginalMessage(event);
        const rawMetadata = value(
            event.additional_metadata,
            event.raw_data,
            ""
        );
        const detailEntries = keyDetailEntries(event);
        const categoryLabel = getCategoryLabel(event);
        const relevanceLabel = getRelevanceLabel(event);

        return `
            <article class="timeline-entry">
                <div class="timeline-marker" aria-hidden="true"></div>
                <div class="timeline-entry-card">
                    <div class="timeline-entry-heading">
                        <div>
                            <div class="timeline-entry-time">${formatTime(getTime(event))}</div>
                            <h3 class="timeline-entry-title">${escapeHTML(getFriendlyTitle(event))}</h3>
                        </div>
                        <span class="severity-pill severity-${severityClass(event)}">
                            ${escapeHTML(getField(event, "severity") || "INFO")}
                        </span>
                    </div>

                    <div class="timeline-intelligence">
                        <section class="timeline-intelligence-section">
                            <h4>What happened?</h4>
                            <p>${escapeHTML(getFriendlyDescription(event))}</p>
                        </section>

                        <section class="timeline-intelligence-section">
                            <h4>Why does it matter?</h4>
                            <p>${escapeHTML(getWhyItMatters(event))}</p>
                        </section>

                        <div class="timeline-intelligence-grid">
                            <section class="timeline-intelligence-section">
                                <h4>Event classification</h4>
                                <span class="timeline-classification">
                                    ${escapeHTML(categoryLabel)}
                                </span>
                            </section>

                            <section class="timeline-intelligence-section">
                                <h4>Investigation relevance</h4>
                                <span class="timeline-relevance">
                                    ${escapeHTML(relevanceLabel)}
                                </span>
                            </section>
                        </div>

                        ${detailEntries.length ? `
                            <section class="timeline-intelligence-section">
                                <h4>Key details</h4>
                                <dl class="timeline-key-details">
                                    ${detailEntries.map((entry) => `
                                        <dt>${escapeHTML(entry.label)}</dt>
                                        <dd>${escapeHTML(entry.value)}</dd>
                                    `).join("")}
                                </dl>
                            </section>` : ""}
                    </div>

                    <div class="timeline-entry-status">
                        ${timestampBadge(event)}
                        ${anomalies > 0
                            ? `<span class="timeline-status timeline-status-warning">${anomalies} timestamp warning(s)</span>`
                            : ""}
                    </div>

                    ${anomalies > 0 ? `
                        <p class="timeline-review-note">
                            <strong>Why review this time?</strong>
                            ${escapeHTML(getTimestampExplanation(event))}
                        </p>
                    ` : ""}

                    <div class="timeline-card-actions">
                        <button type="button" class="btn btn-sm btn-outline-info"
                                data-compare-related="${escapeHTML(id)}">
                            Compare related events from this source
                        </button>
                    </div>

                    <details class="timeline-technical">
                        <summary>View original event details</summary>
                        <dl class="timeline-technical-grid">
                            <dt>Original timestamp</dt>
                            <dd>${escapeHTML(originalTime)}</dd>
                            <dt>Normalized UTC timestamp</dt>
                            <dd>${escapeHTML(normalizedTime)}</dd>
                            <dt>Event ID</dt>
                            <dd>${escapeHTML(getEventId(event) || id)}</dd>
                            ${getProvider(event) ? `
                                <dt>Provider</dt>
                                <dd>${escapeHTML(getProvider(event))}</dd>` : ""}
                            ${getChannel(event) ? `
                                <dt>Channel</dt>
                                <dd>${escapeHTML(getChannel(event))}</dd>` : ""}
                            ${originalMessage ? `
                                <dt>Original message</dt>
                                <dd><pre>${escapeHTML(originalMessage)}</pre></dd>` : ""}
                            <dt>Original source filename</dt>
                            <dd>${escapeHTML(getSource(event))}</dd>
                            ${rawMetadata ? `
                                <dt>Available raw metadata</dt>
                                <dd><pre>${escapeHTML(
                                    typeof rawMetadata === "object"
                                        ? JSON.stringify(rawMetadata, null, 2)
                                        : rawMetadata
                                )}</pre></dd>` : ""}
                            <dt>Raw record</dt>
                            <dd><pre>${escapeHTML(
                                typeof rawRecord === "object"
                                    ? JSON.stringify(rawRecord, null, 2)
                                    : rawRecord
                            )}</pre></dd>
                        </dl>
                        ${event.id ? `
                            <a class="btn btn-sm btn-outline-info"
                               href="/events/${encodeURIComponent(event.id)}">
                                Open full event record
                            </a>` : ""}
                    </details>
                </div>
            </article>
        `;
    }

    function renderTimeline(events) {
        const container = getElement("timelineFeed", "visTimelineContainer");
        if (!container) {
            console.error("Timeline container was not found.");
            return;
        }

        if (!events.length) {
            container.innerHTML = `
                <div class="alert alert-light border">
                    No events match the selected filters.
                    Try changing your search or date range.
                </div>`;
            return;
        }

        let html = "";
        let previousDay = null;

        for (const event of events) {
            const day = getDay(event);

            if (day !== previousDay) {
                html += `
                    <div class="timeline-day-heading">
                        <span>${escapeHTML(day)}</span>
                    </div>`;
                previousDay = day;
            }

            html += renderEvent(event);
        }

        container.innerHTML = html;

        container.querySelectorAll("[data-compare-related]").forEach((button) => {
            button.addEventListener("click", () => {
                const event = currentEvents.find((item) =>
                    String(value(item.id, item.event_uid)) ===
                    String(button.dataset.compareRelated)
                );
                if (event) compareRelatedEvents(event);
            });
        });

    }

    function openEventDetails(event) {
        $("forensicEventInspector")?.remove();

        const raw = getDescription(event);
        const rawRecord = value(
            event.raw_record,
            event.additional_metadata,
            event.raw_data,
            raw
        );

        const originalTime = value(
            event.original_timestamp,
            event.timestamp,
            "Not available"
        );

        const normalizedTime = value(
            event.normalized_timestamp_iso,
            event.normalized_timestamp,
            "Not available"
        );

        const modal = document.createElement("div");
        modal.id = "forensicEventInspector";
        modal.className = "modal fade";
        modal.tabIndex = -1;

        modal.innerHTML = `
            <div class="modal-dialog modal-lg modal-dialog-scrollable">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">Original Event Details</h5>
                        <button type="button" class="btn-close"
                            data-bs-dismiss="modal"></button>
                    </div>

                    <div class="modal-body">
                        <h6>Plain-language explanation</h6>
                        <p>${escapeHTML(getFriendlyDescription(event))}</p>

                        <hr>
                        <h6>Event information</h6>
                        <dl class="row">
                            <dt class="col-sm-4">Event type</dt>
                            <dd class="col-sm-8">${escapeHTML(getType(event))}</dd>

                            <dt class="col-sm-4">Severity</dt>
                            <dd class="col-sm-8">${escapeHTML(getField(event, "severity") || "INFO")}</dd>

                            <dt class="col-sm-4">User</dt>
                            <dd class="col-sm-8">${escapeHTML(getUser(event))}</dd>

                            <dt class="col-sm-4">IP address</dt>
                            <dd class="col-sm-8">${escapeHTML(getIP(event))}</dd>

                            <dt class="col-sm-4">Device</dt>
                            <dd class="col-sm-8">${escapeHTML(getHost(event))}</dd>

                            <dt class="col-sm-4">Evidence file</dt>
                            <dd class="col-sm-8">${escapeHTML(getSource(event))}</dd>
                        </dl>

                        <hr>
                        <h6>Timestamp information</h6>
                        <dl class="row">
                            <dt class="col-sm-4">Original timestamp</dt>
                            <dd class="col-sm-8">${escapeHTML(originalTime)}</dd>

                            <dt class="col-sm-4">Normalized timestamp</dt>
                            <dd class="col-sm-8">${escapeHTML(normalizedTime)}</dd>

                            <dt class="col-sm-4">Explanation</dt>
                            <dd class="col-sm-8">${escapeHTML(getTimestampExplanation(event))}</dd>
                        </dl>

                        <hr>
                        <h6>Original event description</h6>
                        <pre class="bg-light border rounded p-3 text-wrap">${escapeHTML(raw)}</pre>

                        <h6>Original forensic record</h6>
                        <pre class="bg-light border rounded p-3 text-wrap">${escapeHTML(
                            typeof rawRecord === "object"
                                ? JSON.stringify(rawRecord, null, 2)
                                : rawRecord
                        )}</pre>

                        ${event.id ? `
                            <a class="btn btn-sm btn-outline-secondary"
                               href="/events/${encodeURIComponent(event.id)}"
                               target="_blank">
                                Open full event record
                            </a>` : ""}
                    </div>

                    <div class="modal-footer">
                        <button class="btn btn-secondary"
                            data-bs-dismiss="modal">Close</button>
                    </div>
                </div>
            </div>`;

        document.body.appendChild(modal);

        if (window.bootstrap?.Modal) {
            const instance = new bootstrap.Modal(modal);
            instance.show();

            modal.addEventListener("hidden.bs.modal", () => modal.remove(), {
                once: true
            });
        } else {
            modal.classList.add("show");
            modal.style.display = "block";
        }
    }

    function getFilters() {
        const params = new URLSearchParams();

        const fields = {
            search: ["fltSearch", "filterSearch"],
            start_time: ["fltStart", "filterStartDate"],
            end_time: ["fltEnd", "filterEndDate"],
            source_type: ["fltSource", "filterSource"],
            operating_system: ["fltOs", "filterOS"],
            severity: ["fltSeverity", "filterSeverity"],
            event_type: ["fltEventType", "filterEventType"],
            username: ["fltUsername", "filterUsername"],
            ip_address: ["fltIp", "filterIP"],
            hostname: ["fltHost", "filterHostname"],
            evidence_id: ["fltEvidence", "filterEvidence"],
            event_category: ["fltCategory", "filterCategory"],
            provider: ["fltProvider", "filterProvider"],
            event_id: ["fltEventId", "filterEventId"],
            investigation_relevance: ["fltRelevance", "filterRelevance"]
        };

        for (const [parameter, ids] of Object.entries(fields)) {
            const element = getElement(...ids);
            if (element?.value) {
                params.set(parameter, element.value.trim());
            }
        }

        const order = getElement("fltOrder", "filterOrder");
        if (order?.value) params.set("sort_order", order.value);

        params.set("page", String(currentPage));
        params.set("per_page", String(PER_PAGE));

        return params;
    }

    function appendScope(params) {
        try {
            const scope = window.ForensicUI?.getDemoScope?.();

            if (typeof scope === "string" && scope) {
                const extra = new URLSearchParams(
                    scope.startsWith("?") ? scope.slice(1) : scope
                );
                extra.forEach((v, k) => params.set(k, v));
            } else if (scope && typeof scope === "object") {
                Object.entries(scope).forEach(([key, val]) => {
                    if (val !== undefined && val !== null) {
                        params.set(key, String(val));
                    }
                });
            }
        } catch (error) {
            console.warn("Timeline scope could not be read:", error);
        }

        return params;
    }

    async function loadTimeline() {
        const container = getElement("timelineFeed", "visTimelineContainer");
        if (!container) return;

        requestController?.abort();
        requestController = new AbortController();

        container.innerHTML =
            '<div class="text-muted py-4">Loading investigation events...</div>';

        try {
            const params = appendScope(getFilters());

            const response = await fetch(`${API_URL}?${params.toString()}`, {
                headers: { Accept: "application/json" },
                signal: requestController.signal
            });

            if (!response.ok) {
                throw new Error(`Timeline request failed: ${response.status}`);
            }

            const result = await response.json();

            // Actual backend response:
            // { status: "ok", data: { events, pagination } }
            const payload = result.data || result;

            if (result.status && result.status !== "ok") {
                throw new Error(result.message || "The timeline API returned an error.");
            }

            currentEvents = Array.isArray(payload.events)
                ? payload.events
                : [];

            const pagination = payload.pagination || {};

            currentPage = Number(pagination.page || currentPage);
            totalPages = Number(pagination.total_pages || 1);

            renderTimeline(currentEvents);

            const summary = $("timelineResultSummary");
            if (summary) {
                summary.textContent =
                    `${Number(pagination.total ?? currentEvents.length)} matching event(s)`;
            }

            const pageLabel = $("timelinePageLabel");
            if (pageLabel) {
                pageLabel.textContent = `Page ${currentPage} of ${totalPages}`;
            }

            const previous = $("btnPrevPage");
            const next = $("btnNextPage");

            if (previous) previous.disabled = currentPage <= 1;
            if (next) next.disabled = currentPage >= totalPages;

        } catch (error) {
            if (error.name === "AbortError") return;

            console.error("Timeline loading error:", error);

            container.innerHTML = `
                <div class="alert alert-danger">
                    The investigation timeline could not be loaded.
                    Please check the application connection.
                </div>`;
        }
    }

    function resetFilters() {
        const ids = [
            "fltSearch", "fltStart", "fltEnd", "fltSource",
            "fltOs", "fltSeverity", "fltEventType", "fltUsername",
            "fltIp", "fltHost", "fltEvidence",
            "fltCategory", "fltProvider", "fltEventId", "fltRelevance",
            "filterSearch", "filterStartDate", "filterEndDate",
            "filterSource", "filterOS", "filterSeverity",
            "filterEventType", "filterUsername", "filterIP",
            "filterHostname", "filterEvidence",
            "filterCategory", "filterProvider", "filterEventId",
            "filterRelevance"
        ];

        ids.forEach(id => {
            const element = $(id);
            if (element) element.value = "";
        });

        const order = getElement("fltOrder", "filterOrder");
        if (order) order.value = "asc";

        currentPage = 1;
        loadTimeline();
    }

    async function exportCSV() {
        const params = appendScope(getFilters());
        params.delete("page");
        params.delete("per_page");

        try {
            const response = await fetch(
                `/api/timeline/export/csv?${params.toString()}`
            );

            if (!response.ok) {
                throw new Error("CSV export failed.");
            }

            const blob = await response.blob();
            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");

            link.href = url;
            link.download = "forensic_timeline.csv";
            document.body.appendChild(link);
            link.click();
            link.remove();

            URL.revokeObjectURL(url);
        } catch (error) {
            console.error("Timeline export error:", error);
            alert("Unable to export the timeline.");
        }
    }

    function initialize() {
        const form = $("timelineFilterForm");

        form?.addEventListener("submit", event => {
            event.preventDefault();
            currentPage = 1;
            loadTimeline();
        });

        $("btnResetTimelineFilters")?.addEventListener("click", resetFilters);
        $("btnApplyFilters")?.addEventListener("click", () => {
            currentPage = 1;
            loadTimeline();
        });

        $("btnResetFilters")?.addEventListener("click", resetFilters);

        $("btnPrevPage")?.addEventListener("click", () => {
            if (currentPage > 1) {
                currentPage--;
                loadTimeline();
            }
        });

        $("btnNextPage")?.addEventListener("click", () => {
            if (currentPage < totalPages) {
                currentPage++;
                loadTimeline();
            }
        });

        $("btnExportFilteredCsv")?.addEventListener("click", exportCSV);

        document.addEventListener("forensic:scope-changed", () => {
            currentPage = 1;
            loadTimeline();
        });

        document.addEventListener("forensic:data-updated", () => {
            currentPage = 1;
            loadTimeline();
        });

        loadTimeline();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initialize);
    } else {
        initialize();
    }
})();
