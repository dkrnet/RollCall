# Contributing to RollCall

RollCall is an early-stage, Python-based RHEL 8/9 user-session reporting project. Contributions should preserve the documented cybersecurity and availability requirements.

## Before starting

Read `README.md`, `requirements.md`, `requirements-dev.md`, `regression_testing_requirements.md`, `AGENTS.md`, and `development_roadmap.md`. Treat the requirements as authoritative and flag unresolved design choices before implementing them as facts.

## Workflow

1. Create a focused **development branch** from `main`; do not push ordinary changes directly to `main`.
2. Discuss or document significant design decisions, especially OS session coverage, host authentication, ordering, database persistence, and administrative removal policy.
3. Implement in **Python**, respecting the supported RHEL 8/9 runtime baseline and dependency policy.
4. Add or update automated regression tests for functional changes. In particular test late snapshots, duplicate events, complete-vs-incomplete inventories, stale `closing` sessions, and authorization boundaries.
5. Keep functional requirements, development constraints, regression documentation, and README synchronized.
6. Run the applicable tests and static/syntax checks and summarize actual results in the pull request.
7. Open a pull request against `main` with the purpose, affected requirements, verification performed, and any remaining risks.

## Safety

Never use a production session database, host list, live identities, PAM configuration or privileged OS services in routine development tests. Do not submit actual user session records, host credentials, authentication secrets, private keys, or other sensitive deployment details.

Security issues should be reported privately as described in [SECURITY.md](SECURITY.md), not filed publicly with exploit instructions.

## Testing

The default test runner in the activated development virtual environment is:

```bash
python -m pytest -q
```

The source and regression-test range is Python 3.9–3.12; deployment targets are Red Hat-maintained Python 3.12 on RHEL 8.10 and Python 3.9 on RHEL 9. Follow the isolated development setup in README.md and run `python -m pytest -q` after installing the `test` extra. CI tests all four supported language versions. Tests marked `host_integration` are excluded by default and require explicit authorization and an isolated test host. Do not claim successful test execution unless it actually occurred.

## License

Contributions are accepted under the repository's existing [LICENSE](LICENSE).
