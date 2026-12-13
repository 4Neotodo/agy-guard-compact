"""Shared lightweight helpers for agy-guard-compact.

Do not eagerly import heavy modules (such as logging, pathlib, urllib, or sqlite3)
here so the PreToolUse guardrail hot path remains fast.
"""
