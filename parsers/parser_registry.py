
"""Central, extensible registry for evidence content parsers."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from parsers.csv_parser import iter_csv_evidence, parse_csv_evidence
from parsers.evtx_parser import iter_evtx_evidence, parse_evtx_evidence
from parsers.linux_log_parser import (
    iter_linux_log_evidence,
    parse_linux_log_evidence,
)


ParserFunction = Callable[
    [str | Path],
    tuple[list[Any], list[Any]],
]

StreamParserFunction = Callable[
    [str | Path],
    Any,
]


PARSER_REGISTRY: dict[str, ParserFunction] = {}
PARSER_STREAM_REGISTRY: dict[str, StreamParserFunction] = {}


def register_parser(
    detected_format: str,
    parser: ParserFunction,
    *,
    stream_parser: StreamParserFunction | None = None,
    replace: bool = False,
) -> None:
    """Register a parser for an identified evidence format."""

    if (
        not isinstance(detected_format, str)
        or not detected_format.strip()
    ):
        raise ValueError(
            "A valid detected format name is required."
        )

    if not callable(parser):
        raise TypeError(
            "Parser must be a callable function."
        )

    if stream_parser is not None and not callable(stream_parser):
        raise TypeError(
            "Stream parser must be a callable function."
        )

    format_name = detected_format.strip()

    if format_name in PARSER_REGISTRY and not replace:
        raise ValueError(
            f"A parser is already registered for '{format_name}'."
        )

    PARSER_REGISTRY[format_name] = parser

    if stream_parser is not None:
        PARSER_STREAM_REGISTRY[format_name] = stream_parser
    elif replace:
        PARSER_STREAM_REGISTRY.pop(format_name, None)


def get_parser(detected_format: str | None):
    """Return the parser registered for a detected format."""

    if not detected_format:
        return None

    format_name = detected_format.strip().casefold()

    for registered_format, parser in PARSER_REGISTRY.items():
        if registered_format.casefold() == format_name:
            return parser

    return None


def get_stream_parser(detected_format: str | None):
    """Return a streaming parser when one is registered."""

    if not detected_format:
        return None

    format_name = detected_format.strip().casefold()

    for registered_format, parser in PARSER_STREAM_REGISTRY.items():
        if registered_format.casefold() == format_name:
            return parser

    return None


def is_parser_available(detected_format: str | None) -> bool:
    """Check whether a content parser exists."""

    return get_parser(detected_format) is not None


def get_supported_formats() -> tuple[str, ...]:
    """Return all formats with registered content parsers."""

    return tuple(PARSER_REGISTRY.keys())


def parse_evidence_file(
    file_path: str | Path,
    detected_format: str | None,
) -> tuple[list[Any], list[Any]]:
    """Execute a registered parser and return events and rejections."""

    parser = get_parser(detected_format)

    if parser is None:
        return [], []

    return parser(file_path)


def iter_evidence_file(
    file_path: str | Path,
    detected_format: str | None,
):
    """Yield event/rejection pairs incrementally when supported."""

    stream_parser = get_stream_parser(detected_format)

    if stream_parser is not None:
        yield from stream_parser(file_path)
        return

    parsed, rejected = parse_evidence_file(
        file_path,
        detected_format,
    )

    for event in parsed:
        yield event, None

    for rejection in rejected:
        yield None, rejection


register_parser(
    "Windows Event Log",
    parse_evtx_evidence,
    stream_parser=iter_evtx_evidence,
)

register_parser(
    "CSV file",
    parse_csv_evidence,
    stream_parser=iter_csv_evidence,
)

register_parser(
    "Log file",
    parse_linux_log_evidence,
    stream_parser=iter_linux_log_evidence,
)

register_parser(
    "Text file",
    parse_linux_log_evidence,
    stream_parser=iter_linux_log_evidence,
)
