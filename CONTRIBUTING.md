# Contributing

Contributions welcome — especially new detections with tests.

1. Fork, branch, and keep the zero-dependency rule for the Python core.
2. Every detection needs positive + negative unit tests and a MITRE mapping.
3. KQL/Sigma rules need header metadata (severity, tables, false positives).
4. Never commit real tenant data, IDs or secrets; synthetic data only.
5. Run `python3 -m unittest discover -s tests` before opening a PR.
