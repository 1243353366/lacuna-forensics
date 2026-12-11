"""Lacuna — forensic engine for incomplete, contradictory evidence."""
from .engine import (LABELS, analyze, apply_self_attack, definitely_before,
                     ingest_lines, provenance_chain, self_attack, verify_chain)
from .ai_breadcrumbs import (analyze_ai_breadcrumbs,
                            compare_ai_breadcrumb_baselines)
from .recon import (analyze_recon, analyze_recon_snapshot,
                    collect_live_observations, normalize_scope,
                    verify_recon_chain)
from .github import (analyze_github_snapshot, baseline_comparison,
                     clear_learning_store, fetch_github_snapshot,
                     load_learning_store, normalize_snapshot,
                     update_learning_store)
__version__ = "0.1.0"
__all__ = ["analyze", "ingest_lines", "provenance_chain", "verify_chain",
           "definitely_before", "self_attack", "apply_self_attack", "LABELS",
           "analyze_github_snapshot", "fetch_github_snapshot",
           "normalize_snapshot", "load_learning_store",
           "update_learning_store", "clear_learning_store",
           "baseline_comparison", "analyze_ai_breadcrumbs",
           "compare_ai_breadcrumb_baselines", "analyze_recon",
           "analyze_recon_snapshot", "collect_live_observations",
           "normalize_scope", "verify_recon_chain"]
