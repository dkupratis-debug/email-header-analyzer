"""Analyze raw email headers for authentication, routing, and spoofing signals."""

from email_header_analyzer.analyzer import AnalysisResult, analyze_headers, analyze_message

__all__ = ["AnalysisResult", "analyze_headers", "analyze_message"]
__version__ = "1.0.0"
