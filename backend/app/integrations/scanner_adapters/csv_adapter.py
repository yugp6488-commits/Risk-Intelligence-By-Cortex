"""CSV scanner export adapter."""

from __future__ import annotations

import csv
import io
from typing import Any

from app.integrations.scanner_adapters.base import ScannerAdapter


class CSVScannerAdapter(ScannerAdapter):
    source_format = "csv"

    def parse(self, raw_data: str | bytes | list[dict[str, Any]]) -> list[dict[str, Any]]:
        if isinstance(raw_data, list):
            return raw_data
        text = raw_data.decode("utf-8-sig") if isinstance(raw_data, bytes) else raw_data
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            raise ValueError("CSV payload is missing a header row.")
        rows: list[dict[str, Any]] = []
        for row in reader:
            cleaned = {
                str(k).strip(): (v.strip() if isinstance(v, str) else v)
                for k, v in row.items()
                if k is not None
            }
            if any(v not in (None, "") for v in cleaned.values()):
                rows.append(cleaned)
        return rows
