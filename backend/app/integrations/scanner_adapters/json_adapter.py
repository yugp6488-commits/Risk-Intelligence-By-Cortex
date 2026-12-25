"""JSON scanner export adapter."""

from __future__ import annotations

import json
from typing import Any

from app.integrations.scanner_adapters.base import ScannerAdapter


class JSONScannerAdapter(ScannerAdapter):
    source_format = "json"

    def parse(self, raw_data: str | bytes | list[dict[str, Any]]) -> list[dict[str, Any]]:
        if isinstance(raw_data, list):
            return [r for r in raw_data if isinstance(r, dict)]
        text = raw_data.decode("utf-8-sig") if isinstance(raw_data, bytes) else raw_data
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            for key in ("findings", "vulnerabilities", "results", "records"):
                if isinstance(parsed.get(key), list):
                    parsed = parsed[key]
                    break
            else:
                parsed = [parsed]
        if not isinstance(parsed, list):
            raise ValueError("JSON scanner payload must be a list or an envelope with records.")
        rows: list[dict[str, Any]] = []
        for item in parsed:
            if not isinstance(item, dict):
                raise ValueError("Each JSON scanner finding record must be an object.")
            rows.append(item)
        return rows
