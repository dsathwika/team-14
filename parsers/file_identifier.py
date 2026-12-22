"""Identify evidence file formats using signatures and content validation."""

from pathlib import Path
import csv
import io
import json
import zipfile
import xml.etree.ElementTree as ET


FILE_SIGNATURES = {
    b"\x7fELF": "ELF executable",
    b"MZ": "Windows executable",
    b"%PDF-": "PDF document",
    b"\x89PNG\r\n\x1a\n": "PNG image",
    b"\xff\xd8\xff": "JPEG image",
    b"SQLite format 3\x00": "SQLite database",
    b"GIF87a": "GIF image",
    b"GIF89a": "GIF image",
    b"ElfFile\x00": "Windows Event Log",
}

EXTENSION_FORMATS = {
    ".evtx": "Windows Event Log",
    ".csv": "CSV file",
    ".log": "Log file",
    ".txt": "Text file",
    ".json": "JSON file",
    ".xml": "XML file",
    ".pdf": "PDF document",
    ".db": "Database file",
    ".sqlite": "SQLite database",
    ".pcap": "PCAP network capture",
    ".pcapng": "PCAPNG network capture",
    ".zip": "ZIP archive",
    ".png": "PNG image",
    ".jpg": "JPEG image",
    ".jpeg": "JPEG image",
}


def _is_probably_binary(content):
    """Check whether sampled content contains binary indicators."""

    if not content:
        return False

    if b"\x00" in content:
        return True

    control_bytes = sum(
        1 for byte in content
        if byte < 32 and byte not in (9, 10, 12, 13)
    )

    return control_bytes / len(content) > 0.10


def _detect_json(path):
    """Validate JSON using the complete file rather than a short sample."""

    try:
        with path.open("r", encoding="utf-8-sig") as file:
            json.load(file)
        return True

    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False


def _detect_xml(path):
    """Validate XML content, including documents without declarations."""

    try:
        for _, element in ET.iterparse(path, events=("start",)):
            return True

        return False

    except (OSError, ET.ParseError, UnicodeDecodeError):
        return False


def _detect_text_format(path):
    """Identify structured text formats using content validation."""

    try:
        with path.open("rb") as file:
            content = file.read(8192)

        if _is_probably_binary(content):
            return None

        text = content.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None

    stripped = text.strip()

    if not stripped:
        return None

    # JSON validation uses the entire file.
    if stripped.startswith(("{", "[")) and _detect_json(path):
        return "JSON file"

    # XML validation supports documents without XML declarations.
    if stripped.startswith("<") and _detect_xml(path):
        return "XML file"

    # CSV identification using consistent columns.
    try:
        dialect = csv.Sniffer().sniff(text, delimiters=",;\t|")
        rows = list(csv.reader(io.StringIO(text), dialect))

        if len(rows) >= 2:
            column_count = len(rows[0])

            if column_count >= 2 and all(
                len(row) == column_count for row in rows[1:]
            ):
                return "CSV file"

    except csv.Error:
        pass

    # Common Linux log patterns.
    first_line = stripped.splitlines()[0]
    lower_line = first_line.lower()

    if (
        first_line.startswith((
            "Jan ", "Feb ", "Mar ", "Apr ", "May ", "Jun ",
            "Jul ", "Aug ", "Sep ", "Oct ", "Nov ", "Dec "
        ))
        or "sshd[" in lower_line
        or "systemd[" in lower_line
        or "kernel:" in lower_line
    ):
        return "Log file"

    return "Text file"


def identify_file(file_path):
    """Identify a file without deciding whether a parser is available."""

    path = Path(file_path)

    result = {
        "filename": path.name,
        "extension": path.suffix.lower(),
        "detected_format": "Unknown file type",
        "identification_method": "Unable to identify",
        "identified": False,
        "parser_available": False,
        "is_supported": False,
        "notes": "",
    }

    if not path.is_file():
        result["notes"] = "The specified file does not exist."
        return result

    try:
        with path.open("rb") as file:
            header = file.read(32)

    except OSError as error:
        result["notes"] = f"Could not read file: {error}"
        return result

    # 1. Known binary signatures.
    for signature, detected_format in FILE_SIGNATURES.items():
        if header.startswith(signature):
            result["detected_format"] = detected_format
            result["identification_method"] = "File signature"
            break

    # 2. Network capture signatures.
    if header.startswith((
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
    )):
        result["detected_format"] = "PCAP network capture"
        result["identification_method"] = "File signature"

    if header.startswith(b"\x0a\x0d\x0d\x0a"):
        result["detected_format"] = "PCAPNG network capture"
        result["identification_method"] = "File signature"

    # 3. ZIP-based formats.
    if header.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()

                if any(name.startswith("word/") for name in names):
                    detected = "Word document"
                elif any(name.startswith("xl/") for name in names):
                    detected = "Excel workbook"
                elif any(name.startswith("ppt/") for name in names):
                    detected = "PowerPoint presentation"
                else:
                    detected = "ZIP archive"

                result["detected_format"] = detected
                result["identification_method"] = "File signature"

        except (OSError, zipfile.BadZipFile):
            result["detected_format"] = "Invalid ZIP archive"
            result["identification_method"] = "File signature"
            result["notes"] = (
                "ZIP signature found, but archive validation failed."
            )

    # 4. Content analysis.
    if result["identification_method"] == "Unable to identify":
        detected = _detect_text_format(path)

        if detected:
            result["detected_format"] = detected
            result["identification_method"] = "Content analysis"

    # 5. Extension fallback.
    if result["identification_method"] == "Unable to identify":
        detected = EXTENSION_FORMATS.get(path.suffix.lower())

        if detected:
            result["detected_format"] = detected
            result["identification_method"] = "File extension"
            result["notes"] = (
                "Format inferred from extension; content not verified."
            )

    result["identified"] = result["detected_format"] not in (
        "Unknown file type",
        "Invalid ZIP archive",
    )

    if not result["notes"]:
        result["notes"] = (
            "File format identified."
            if result["identified"]
            else "File format could not be identified."
        )

    return result