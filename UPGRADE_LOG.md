# Dependency Upgrade Log

**Date:** 2026-11-20
**Project:** ultimate_bug_scanner
**Language:** Python
**Manifest:** pyproject.toml / uv.lock

---

## Summary

| Metric | Count |
|--------|-------|
| **Total dependencies** | 5 |
| **Updated** | 1 |
| **Skipped (Already latest)** | 4 |
| **Failed (rolled back)** | 0 |
| **Requires attention** | 0 |

---

## Updated

### rpds-py: 2026.6.3 → 2026.9.1
- **Constraint:** transitive dependency of `jsonschema>=4.23` (`referencing`)
- **Breaking:** None
- **Tests:** ✓ Passed (`test_release_candidate.py` 31/31 + `test_cli_contract.py`)

---

## Skipped (Already on Latest Stable)

### jsonschema: 4.26.0
- **Constraint:** `>=4.23`
- **Status:** Already latest stable version (4.26.0)
- **Sub-dependencies:**
  - `attrs`: 26.1.0 (latest stable)
  - `jsonschema-specifications`: 2025.9.1 (latest stable)
  - `referencing`: 0.37.0 (latest stable)

---

## Tests & Verification

- **Command:** `uv lock --upgrade`
  - Result: `Resolved 6 packages in 113ms. Updated rpds-py v2026.6.3 -> v2026.9.1.`
- **Test Suite:** `uv run python3 test-suite/quality/test_release_candidate.py` + `uv run python3 test-suite/shareable/test_cli_contract.py`
  - Result: Passed

---

## Post-Upgrade Checklist

- [x] All dependencies checked against registry
- [x] All tests passing
- [x] No deprecation warnings or breaking changes
- [x] Manifest and lockfile verified
