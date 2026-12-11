"""Lacuna — forensic engine for incomplete, contradictory evidence."""
from .engine import (LABELS, analyze, apply_self_attack, definitely_before,
                     ingest_lines, provenance_chain, self_attack, verify_chain)
__version__ = "0.1.0"
__all__ = ["analyze", "ingest_lines", "provenance_chain", "verify_chain",
           "definitely_before", "self_attack", "apply_self_attack", "LABELS"]
