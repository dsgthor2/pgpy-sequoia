# Downstream Test Suites (Gate B-G2)

Per `BUILD_PLAN.md` Section 3, third-party downstream suites (`apprise`, `gemato`, `edx-enterprise`)
must only be cloned and executed at pinned commits in an isolated throwaway container or venv
**after explicit user approval**.

Run `python tests/downstream/run_downstream.py --help` after reviewing and approving execution.
