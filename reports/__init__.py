"""Report generators for HealthSecure scan results."""

from .html_report import HtmlReport
from .json_report import JsonReport

__all__ = ["JsonReport", "HtmlReport"]
