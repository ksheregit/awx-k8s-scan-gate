# AI Code Review Record: scan.py, deploy.yml, k8s/bad-deployment.yaml

| | |
|---|---|
| Date | 2026-12-18 |
| Tools | Kiro CLI V3 (terminal) and Kiro IDE chat (VS Code, Supervised mode) |
| Method | Report-only prompts (no edits). Every finding checked against the real files and real command output. |
| Rule | The AI suggests. The code and the cluster decide. |

## 1. Facts verified by running commands

| Check | Result | What it settles |
|---|---|---|
| `cat -n scan.py` | `import pandas` on line 5, `subprocess.run(` on 10, hardcoded call on 35, `to_csv` on 40 | CLI line numbers were exact. IDE cited 4, 34 and 37 (off by 1 to 3). |
| `cat -n deploy.yml` | `run_scan` condition on line 14, resources on 43 to 47, `until` on 71 | IDE cited 9 to 10, 42 to 43 and 57 to 65 (off by about 5 to 14). |
| `pip-audit` on the vulnerable pins | return code **1** | Vulnerabilities found. |
| `pip-audit` on a non-existent package | return code **1** | Scanner errors return **1** too. The return code cannot tell the two cases apart. The empty-stdout check in `scan.py` is what separates them. |
| Running pod resources | `requests.memory: 128Mi`, `requests.cpu: 75m`, `limits.memory: 128Mi` | The memory request is not missing. Kubernetes copies the limit into the request. |
| `kubectl exec deploy/blackbox-exporter -- id` | `uid=0(root)` | The exporter runs as **root**. The "no securityContext" finding is real. |
| `kubectl apply --dry-run=server -f k8s/bad-deployment.yaml` | `created (server dry run)` | This cluster admits a privileged, root, `nginx:latest` pod. It has no PodSecurity enforcement on `default`. Only admission was tested, not runtime. |
| AWX job on 2026-12-18 | Scan skipped, deploy changed, wait retried once and passed | The wait task does not fail silently. The scan cannot run inside the AWX execution environment. |
| Exporter with `container_command: []` | Pod `1/1 Running`, probes answer | An empty command list does not break the image ENTRYPOINT. |

## 2. Findings: decisions

### scan.py

| Finding | Source | Decision |
|---|---|---|
| No timeout on `pip-audit` | IDE | **Accept.** Add `timeout=` and treat `TimeoutExpired` as exit 2. |
| Unhandled `JSONDecodeError` exits 1 (looks like "vulnerabilities") | CLI | **Accept.** Catch it and exit 2. |
| `KeyError` if the JSON schema changes | CLI, IDE | **Accept the problem. Use the IDE's fix:** validate and exit 2. |
| `to_csv` can fail on a read-only folder | CLI, IDE | Accept, low. |
| pandas is heavy for this job | CLI, IDE | Optional. The `csv` module would do. |
| `--no-deps` skips transitive dependencies | CLI, IDE | Accept as a known limit. Trivy image scan covers more. |
| Path traversal or "shell injection" via `path` (rated HIGH) | CLI, IDE | **Reject.** The path is hardcoded, there is no user input, and `shell=False` is used. |
| Check `returncode` and mirror 0, 1 vs 2 | IDE | **Reject.** pip-audit returns 1 for both vulnerabilities and errors (verified). |
| Hardcoded `requirements.txt` | CLI, IDE | Low. A missing file already gives exit 2. |

### deploy.yml

| Finding | Decision |
|---|---|
| CRITICAL: `run_scan` can bypass the scan | **Partly accept.** It is a real design gap, but intentional: the scan cannot run in the AWX execution environment. The suggested fix (remove the `when`) would make every AWX deploy fail. Better: a CI gate before launch, or an execution environment that includes `pip-audit`. |
| HIGH: `image` can be overridden | Partly accept. Pin by digest. A `startswith('prom/')` allowlist is weak and would block Lab F scenario 1, which overrides the image on purpose. |
| HIGH: no `securityContext` | **Accept.** The pod runs as uid 0 (verified). Test non-root settings before adopting them. |
| HIGH: memory request missing | **Reject.** The pod has an effective 128Mi request (verified). |
| HIGH: wait task "fails silently" | **Reject.** The retry and success were visible in the job output. Pod-event diagnostics would be a nice extra. |
| MEDIUM: `command: []` breaks ENTRYPOINT | **Reject.** Refuted by the running pod. |
| MEDIUM: namespace hardcoded | Accept, low. The RBAC is bound to `default`. |
| MEDIUM: explicit `failed_when`, Service `type`; LOW: `become` | Noise. |

### k8s/bad-deployment.yaml

| Finding | Decision |
|---|---|
| Privileged, root, `nginx:latest`, no limits, no probes | **Accept.** These are the deliberate flaws. |
| Predicted CrashLoopBackOff because of `runAsUser: 0` | **Reject as reasoned.** nginx normally runs as root. Admission passes on this cluster. Runtime behaviour was not tested, and the file is never applied. |
| Predicted rejection by PodSecurity | Does not apply to this cluster (dry run passed). |

## 3. Suggestions rejected, with evidence (interview material)

1. **`.get("dependencies", [])` as the schema fix** would turn a changed schema into an empty table and then PASS. A gate must fail closed, so the fix is to validate and exit 2.
2. **"Check pip-audit's return code (0 and 1 vs 2)"**: both vulnerabilities and a broken input return 1. The stdout check is the real discriminator.
3. **"Remove `when: run_scan`"** would break every AWX deploy, because the scan cannot run in that environment.
4. **"`command: []` overrides the ENTRYPOINT"**: the exporter runs with exactly that default.
5. **"Memory request missing"**: the pod shows `requests.memory: 128Mi`.
6. **"Crash on `runAsUser: 0`"**: the cluster admits the pod, and nginx normally runs as root.

## 4. What the AI missed (found by checking)

- Stale `report.csv` stays on disk after a PASS run.
- `pip-audit -r` can execute package build code while resolving (the PyYAML 5.4 build failure was an example). Scan untrusted packages in a throwaway environment.
- The exporter has no readiness probe, so the wait task only proves the container started.
- `collections/requirements.yml` does not pin `kubernetes.core`, which is behind the ansible-core 2.15.12 warning in the AWX job.

## 5. Fixes still to make (not done)

| # | Fix | File |
|---|---|---|
| 1 | Add `timeout=` and exit 2 on `TimeoutExpired` | scan.py |
| 2 | Catch `JSONDecodeError` and validate the schema, exit 2 | scan.py |
| 3 | Remove stale `report.csv` at the start, handle write errors | scan.py |
| 4 | Add a readiness probe | deploy.yml |
| 5 | Add a `securityContext` and test non-root (HTTP, TCP and DNS probes first) | deploy.yml |
| 6 | Pin `kubernetes.core` to a version | collections/requirements.yml |
| 7 | Pin the exporter image by digest | deploy.yml |

## 6. Takeaway

AI review is fast and finds real design problems, but it was wrong roughly a third of the time on this code, and two of its suggested fixes would have weakened the system. Trivy gives deterministic answers from a vulnerability and misconfiguration database. CI enforces the result. Use each for what it is good at, and keep a human checking the evidence.
