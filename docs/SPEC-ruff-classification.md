# Ruff classification reliability

Problem: the owner's always-near-you scan labels S108 temporary paths as critical
hardcoded secrets, and treats S603 subprocess review warnings as high blockers.
User: developers using the default high-severity ship gate.
Evidence: src/adapters/registry.ts groups S108 with S105–S107, and S603/S607
with shell execution rules. Ruff documents S108 as temporary paths and explicitly
documents false positives for S603.

Scope: retain all findings; classify S108, S603 and S607 as medium security
warnings. Preserve critical secret warnings and high shell/SQL warnings. Use
anchored exact code matching so future codes cannot inherit an unrelated class.

Plan: regression test at the Ruff adapter output boundary, fix mapping, run full
lint/tests/build, scan this repository and always-near-you, inspect release state.
Acceptance: S108 has python-s108 class, S603/S607 are medium; S105–107 remain
critical, S602/S608 remain high. Real scans retain coverage gaps and genuine blockers.
Sources: https://docs.astral.sh/ruff/rules/hardcoded-temp-file/ and
https://docs.astral.sh/ruff/rules/subprocess-without-shell-equals-true/.
