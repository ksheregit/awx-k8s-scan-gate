# Scan gate evidence (2026-12-18)
- Vulnerable pins (flask 1.0, requests 2.19.0, pyyaml 5.3): FAIL, 9 findings, exit 1; ansible-playbook stopped at task 1, cluster untouched
- pyyaml 5.4: scanner error, exit 2 (no prebuilt package on Python 3.10, source build failed)
- Fixed pins (flask 3.1.3, requests 2.33.0, pyyaml 6.0.2): PASS, exit 0
- Limitation: pip-audit runs with --no-deps, so transitive dependencies are not scanned
