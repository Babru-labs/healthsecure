"""Report generators for HealthSecure scan results."""

from .json_report import JsonReport
from .html_report import HtmlReport

__all__ = ["JsonReport", "HtmlReport"]
