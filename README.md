# Digital Forensic Timeline Reconstruction System

> *"From scattered digital evidence to a unified, intelligence-driven investigation timeline."*

## Introduction

The **Digital Forensic Timeline Reconstruction System** is an offline, Python-based digital forensics workstation built with Flask, PostgreSQL/SQLAlchemy, Pandas, `python-evtx`, ReportLab, Chart.js, and `vis-timeline`. It enables forensic investigators, cybersecurity analysts, and students to ingest heterogeneous digital evidence, preserve cryptographic chain-of-custody hashes, normalize timestamps to UTC without silently masking missing timezones, inspect a unified chronological timeline, detect rule-based timestamp anomaly indicators, correlate related cross-source events, and export structured PDF and CSV investigation reports.

## Problem Statement

Digital forensic investigations require analyzing evidence collected across Windows, Linux, and network/endpoint telemetry sources whose timestamps arrive in disparate formats and timezones. Manual correlation is error-prone and makes it difficult to spot timestamp anomalies or cross-source activity links. This system centralizes ingestion, extraction, normalization, anomaly analysis, correlation, and reporting into one traceable workflow.

## Objectives

1. Preserve original uploaded evidence intact with immediate SHA-256 hashing and isolated working copies.
2. Parse Windows Event Logs (`.evtx`), Linux syslog/auth logs (`.log`, `.txt`), CSV event logs (`.csv`), and filesystem metadata.
3. Convert extracted records into a unified Common Event Data Model while preserving original timestamps and timezone provenance.
4. Reconstruct a searchable, filterable, visual and tabular chronological timeline in UTC.
5. Detect explainable, rule-based timestamp anomaly indicators (`INVALID_TIMESTAMP`, `FUTURE_TIMESTAMP`, `CHRONOLOGICAL_INCONSISTENCY`, `POTENTIAL_CLOCK_DISCREPANCY`, `MISSING_TIMEZONE`).
6. Correlate potentially related events across different evidence sources using shared identifiers and configurable time windows without claiming causation.
7. Generate verifiable PDF reports (ReportLab) and CSV exports (Pandas).

## Main Features

- **Evidence Management & Integrity**: Multi-file upload, extension/size validation, path traversal defense, SHA-256 calculation & re-verification, and explicit `ProcessingLogs` tracking rejected records.
- **Format-Aware Parsers**: Binary EVTX (`python-evtx`), Linux syslog/auth regex parser, Pandas CSV column mapper, and OS-aware filesystem MAC metadata extractor.
- **Strict Timestamp Normalization Engine**: Supports ISO 8601, RFC 2822, Apache CLF, Unix epoch, timezone abbreviations/IANA names, and yearless BSD syslog; explicitly flags timezone-naive records as `ASSUMED_UTC_FROM_NAIVE`.
- **Unified Chronological Timeline**: Interactive `vis-timeline` visualization + paginated/filterable data table + dedicated Event Details view + native accessible quick-inspector modal.
- **Timestamp Anomaly Analysis**: 5 deterministic detection rules, category/severity charts, and investigator verification workflow (`UNVERIFIED`, `CONFIRMED`, `EXPLAINED`, `FALSE_POSITIVE`).
- **Cross-Source Correlation**: Identifier-driven clustering across distinct evidence files with interactive SVG relationship graph and reliability grading (`RELIABLE`, `PARTIAL_ASSUMPTION`, `UNRELIABLE`).
- **Investigation Dashboard & Reporting**: Real-time PostgreSQL metrics via Chart.js, PDF executive/technical reports, and CSV dataset exports.

## Technology Stack

- **Backend**: Python 3, Flask (Blueprints), SQLAlchemy, PostgreSQL
- **Data & Forensics**: Pandas, `python-evtx`, `python-dateutil`, `hashlib`, `pathlib`, `os`, `datetime`
- **Frontend**: HTML5, CSS3, Bootstrap 5, JavaScript, Chart.js, `vis-timeline` (vendored locally for 100% offline execution)
- **Reporting & Testing**: ReportLab, Pandas, `pytest`

## Project Structure

```text
digital_forensic_timeline/
├── app.py
├── config.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── database/
│   ├── __init__.py
│   ├── db.py
│   └── models.py
├── parsers/
│   ├── __init__.py
│   ├── evtx_parser.py
│   ├── linux_log_parser.py
│   ├── csv_parser.py
│   └── metadata_extractor.py
├── core/
│   ├── __init__.py
│   ├── anomaly_detector.py
│   ├── correlation_engine.py
│   ├── event_normalizer.py
│   ├── evidence_integrity.py
│   ├── timeline_engine.py
│   └── timestamp_engine.py
├── services/
│   ├── __init__.py
│   ├── event_service.py
│   ├── evidence_service.py
│   └── report_service.py
├── routes/
│   ├── __init__.py
│   ├── anomalies.py
│   ├── correlations.py
│   ├── dashboard.py
│   ├── evidence.py
│   ├── reports.py
│   └── timeline.py
├── reports/
│   ├── __init__.py
│   └── report_generator.py
├── templates/
├── static/
│   ├── css/
│   ├── js/
│   └── vendor/
├── samples/
│   ├── generate_samples.py
│   ├── windows/win_security_demo.evtx
│   ├── linux/linux_auth_demo.log
│   └── csv/firewall_proxy_demo.csv
├── uploads/
├── processed/
├── generated_reports/
├── tests/
└── documentation/
```

## Installation Instructions

```powershell
cd digital_forensic_timeline
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Configure `DATABASE_URL` in `.env` with the PostgreSQL connection string. To migrate
the existing SQLite evidence database into PostgreSQL:

```powershell
.\.venv\Scripts\python.exe migrate_data.py
```

The migration preserves existing PostgreSQL records and adds the SQLite evidence
records, events, processing logs, anomalies, correlations, and audit records.

## Execution Instructions

```powershell
.\.venv\Scripts\python.exe app.py
```

Open your browser to: `http://127.0.0.1:5000`

## Sample Data Instructions

Three synthetic demonstration files are pre-generated in `samples/`:
- `samples/windows/win_security_demo.evtx` (6 synthetic Windows Security EVTX records)
- `samples/linux/linux_auth_demo.log` (8 Linux auth/syslog lines including `+05:30` offset, yearless BSD syslog, backward clock jump, malformed timestamp, plus 1 corrupted unstructured line)
- `samples/csv/firewall_proxy_demo.csv` (5 CSV telemetry records including `-05:00` offset, missing timezone, clock skew relative to EVTX, future 2027 timestamp, and invalid date)

To load them inside the web application:
1. Click **Load Demo Sample Data** in the top navigation bar (or on the Evidence Management page).
2. Use the **Data Scope** selector (`All Evidence`, `Uploaded Evidence Only`, `Demo Evidence Only`) to keep demonstration records clearly separated from real uploads.

## Screenshots

- `[Screenshot Placeholder: Main Investigation Dashboard with KPI cards and Chart.js visualizations]`
- `[Screenshot Placeholder: Unified Chronological Timeline with vis-timeline and multi-source event table]`
- `[Screenshot Placeholder: Timestamp Anomaly Analysis Dashboard]`
- `[Screenshot Placeholder: Cross-Source Correlation Graph and Supporting Evidence]`

## Known Limitations

1. **Yearless BSD Syslog Timestamps**: Traditional BSD syslog lines (`Dec 15 08:14:20`) omit both year and timezone; the engine assigns a provisional reference year and explicitly flags `ASSUMED_UTC_FROM_NAIVE`.
2. **Filesystem Creation Timestamps**: Reliable file creation time (`st_birthtime`) depends on the host OS and filesystem; Linux/POSIX `st_ctime` reflects inode metadata change time and is handled transparently.
3. **Rule-Based Indicators Only**: Anomaly detection and cross-source correlation surface rule-based investigative indicators and never assert tampering or causation autonomously.
4. **Local Single-User Workstation**: Designed for offline forensic lab analysis with SQLite rather than multi-tenant cloud deployment.
