
"""Central, extensible registry for evidence content parsers."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from parsers.csv_parser import parse_csv_evidence
from parsers.evtx_parser import parse_evtx_evidence
from parsers.linux_log_parser import parse_linux_log_evidence


ParserFunction = Callable[[str | Path], tuple[list[Any], list[Any]]]


# Central registry of available content parsers.
PARSER_REGISTRY: dict[str, ParserFunction] = {}


def register_parser(
    detected_format: str,
    parser: ParserFunction,
    *,
    replace: bool = False,
) -> None:
    """Register a parser for an identified evidence format."""

    if not isinstance(detected_format, str) or not detected_format.strip():
        raise ValueError("A valid detected format name is required.")

    if not callable(parser):
        raise TypeError("Parser must be a callable function.")

    format_name = detected_format.strip()

    if format_name in PARSER_REGISTRY and not replace:
        raise ValueError(
            f"A parser is already registered for '{format_name}'."
        )

    PARSER_REGISTRY[format_name] = parser


def get_parser(detected_format: str | None):
    """Return the parser registered for a detected format."""

    if not detected_format:
        return None

    format_name = detected_format.strip().casefold()

    for registered_format, parser in PARSER_REGISTRY.items():
        if registered_format.casefold() == format_name:
            return parser

    return None


def is_parser_available(detected_format: str | None) -> bool:
    """Check whether a content parser exists for a detected format."""

    return get_parser(detected_format) is not None


def get_supported_formats() -> tuple[str, ...]:
    """Return all formats with registered content parsers."""

    return tuple(PARSER_REGISTRY.keys())


def parse_evidence_file(file_path, detected_format):
    """Select and execute the appropriate content parser.

    Returns:
        A tuple containing parsed events and rejected records.

    Unsupported formats return two empty lists.
    Parser exceptions are allowed to propagate to the evidence service.
    """

    parser = get_parser(detected_format)

    if parser is None:
        return [], []

    return parser(file_path)


# Register the existing parsers.
register_parser("Windows Event Log", parse_evtx_evidence)
register_parser("CSV file", parse_csv_evidence)
register_parser("Log file", parse_linux_log_evidence)
register_parser("Text file", parse_linux_log_evidence)
