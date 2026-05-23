"""JSON report generator."""

from __future__ import annotations

import json
from pathlib import Path

from scanner.models import ScanResult


class JsonReport:
    def render(self, result: ScanResult) -> str:
        return json.dumps(result.to_dict(), indent=2, sort_keys=False)

    def write(self, result: ScanResult, path: str | Path) -> Path:
        out = Path(path)
        out.write_text(self.render(result))
        return out
