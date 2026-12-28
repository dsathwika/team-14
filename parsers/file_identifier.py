
"""Identify evidence file formats using signatures and content validation."""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

from parsers.parser_registry import is_parser_available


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


ISO_LOG_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+"
    r"[A-Za-z0-9._-]+\s+"
    r"[A-Za-z0-9_./-]+(?:\[\d+\])?:"
)

BSD_LOG_PATTERN = re.compile(
    r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+"
    r"[A-Za-z0-9._-]+\s+"
    r"[A-Za-z0-9_./-]+(?:\[\d+\])?:"
)

MALFORMED_LOG_PATTERN = re.compile(
    r"^[A-Za-z0-9_:+./-]{6,40}\s+"
    r"[A-Za-z0-9._-]+\s+"
    r"[A-Za-z0-9_./-]+(?:\[\d+\])?:"
)


def _is_probably_binary(content: bytes) -> bool:
    """Check whether sampled content contains binary indicators."""

    if not content:
        return False

    if b"\x00" in content:
        return True

    control_bytes = sum(
        1
        for byte in content
        if byte < 32 and byte not in (9, 10, 12, 13)
    )

    return control_bytes / len(content) > 0.10


def _detect_json(path: Path) -> bool:
    """Validate JSON using the complete file."""

    try:
        with path.open("r", encoding="utf-8-sig") as file:
            json.load(file)
        return True

    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ):
        return False


def _detect_xml(path: Path) -> bool:
    """Validate XML content."""

    try:
        for _, _element in ET.iterparse(
            path,
            events=("start",),
        ):
            return True

        return False

    except (
        OSError,
        ET.ParseError,
        UnicodeDecodeError,
    ):
        return False


def _looks_like_linux_log(text: str) -> bool:
    """Recognize timestamped Linux log records across multiple lines."""

    matches = 0

    for raw_line in text.splitlines():
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        if (
            ISO_LOG_PATTERN.match(line)
            or BSD_LOG_PATTERN.match(line)
            or MALFORMED_LOG_PATTERN.match(line)
        ):
            matches += 1

            if matches >= 1:
                return True

    return False


def _detect_text_format(path: Path) -> str | None:
    """Identify structured text formats through content validation."""

    try:
        with path.open("rb") as file:
            content = file.read(65536)

        if _is_probably_binary(content):
            return None

        text = content.decode("utf-8-sig")

    except (OSError, UnicodeDecodeError):
        return None

    stripped = text.strip()

    if not stripped:
        return None

    if stripped.startswith(("{", "[")) and _detect_json(path):
        return "JSON file"

    if stripped.startswith("<") and _detect_xml(path):
        return "XML file"

    try:
        dialect = csv.Sniffer().sniff(
            text,
            delimiters=",;\t|",
        )

        rows = list(
            csv.reader(
                io.StringIO(text),
                dialect,
            )
        )

        if len(rows) >= 2:
            column_count = len(rows[0])

            if (
                column_count >= 2
                and all(
                    len(row) == column_count
                    for row in rows[1:]
                )
            ):
                return "CSV file"

    except csv.Error:
        pass

    if _looks_like_linux_log(text):
        return "Log file"

    return None


def identify_file(file_path: str | Path) -> dict:
    """Identify a file using signatures and validated content."""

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

    for signature, detected_format in FILE_SIGNATURES.items():
        if header.startswith(signature):
            result["detected_format"] = detected_format
            result["identification_method"] = "File signature"
            break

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

    if result["identification_method"] == "Unable to identify":
        detected = _detect_text_format(path)

        if detected:
            result["detected_format"] = detected
            result["identification_method"] = "Content analysis"

    result["identified"] = result["detected_format"] not in (
        "Unknown file type",
        "Invalid ZIP archive",
    )

    result["parser_available"] = is_parser_available(
        result["detected_format"]
    )

    result["is_supported"] = (
        result["identified"]
        and result["parser_available"]
    )

    if not result["notes"]:
        if result["is_supported"]:
            result["notes"] = (
                "File format identified and a content parser is available."
            )
        elif result["identified"]:
            result["notes"] = (
                "File format identified, but content extraction "
                "is not supported."
            )
        else:
            result["notes"] = (
                "File format could not be identified from its content."
            )

    return result
