"""Payload parsers: JSON (array / wrapper object / single object), NDJSON and CSV.

Parsers never raise for individual bad records; they return a ParsedRecord carrying the error
so ingestion can partially accept. Only a payload that cannot be read at all raises.
"""

import csv
import io
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.core.exceptions import ValidationFailedError

WRAPPER_KEYS = ("events", "logs", "records")


@dataclass
class ParsedRecord:
    index: int
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


def decode_text(body: bytes) -> str:
    try:
        return body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return body.decode("latin-1")


def _records_from_value(value: Any) -> List[ParsedRecord]:
    if isinstance(value, dict):
        for key in WRAPPER_KEYS:
            if isinstance(value.get(key), list):
                value = value[key]
                break
        else:
            return [ParsedRecord(0, value)]
    if not isinstance(value, list):
        raise ValidationFailedError("JSON payload must be an object, an array, or {\"events\": [...]}")
    return [
        ParsedRecord(i, item) if isinstance(item, dict) else ParsedRecord(i, error="record must be a JSON object")
        for i, item in enumerate(value)
    ]


def parse_ndjson(text: str) -> List[ParsedRecord]:
    records: List[ParsedRecord] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        index = len(records)
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            records.append(ParsedRecord(index, error=f"line {line_no}: invalid JSON ({exc.msg})"))
            continue
        if isinstance(value, dict):
            records.append(ParsedRecord(index, value))
        else:
            records.append(ParsedRecord(index, error=f"line {line_no}: record must be a JSON object"))
    return records


def parse_json_body(body: bytes, ndjson: bool = False) -> List[ParsedRecord]:
    text = decode_text(body)
    if not text.strip():
        raise ValidationFailedError("empty payload")
    if ndjson:
        return parse_ndjson(text)
    try:
        return _records_from_value(json.loads(text))
    except json.JSONDecodeError as exc:
        if len([ln for ln in text.splitlines() if ln.strip()]) > 1:  # looks like NDJSON without the header
            return parse_ndjson(text)
        raise ValidationFailedError(f"invalid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})")


def _sniff_delimiter(sample: str) -> str:
    try:
        return csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
    except csv.Error:
        return ","


def parse_csv_text(text: str, delimiter: Optional[str] = None) -> List[ParsedRecord]:
    text = text.lstrip("\ufeff")  # Excel-style byte-order mark
    if not text.strip():
        raise ValidationFailedError("empty CSV payload")
    first_line = text.lstrip().splitlines()[0]
    delim = delimiter or _sniff_delimiter(first_line)
    reader = csv.reader(io.StringIO(text), delimiter=delim)
    try:
        header = [h.strip() for h in next(reader)]
    except StopIteration:
        raise ValidationFailedError("CSV has no header row")
    while header and not header[-1]:
        header.pop()
    if not header or any(not h for h in header):
        raise ValidationFailedError("CSV header has empty column names")
    duplicates = sorted({h for h in header if header.count(h) > 1})
    if duplicates:
        raise ValidationFailedError(f"CSV header has duplicate columns: {duplicates}")

    records: List[ParsedRecord] = []
    for row in reader:
        if not any(cell.strip() for cell in row):
            continue
        index = len(records)
        line_no = reader.line_num
        cells = row[: len(header)] if len(row) > len(header) and not any(c.strip() for c in row[len(header):]) else row
        if len(cells) != len(header):
            records.append(
                ParsedRecord(index, error=f"line {line_no}: expected {len(header)} fields, got {len(cells)}")
            )
            continue
        records.append(ParsedRecord(index, {h: c.strip() for h, c in zip(header, cells) if c.strip() != ""}))
    return records
