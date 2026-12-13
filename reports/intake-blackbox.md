# Intake review: prometheus/blackbox_exporter

- Date: 2026-12-14
- Source scanned: v0.30.0 (commit 8559c2e)
<!-- SOURCE: "git describe --tags --abbrev=0" printed v0.30.0, "git rev-parse --short HEAD" printed 8559c2e -->
- Image scanned: prom/blackbox-exporter:v0.30.0 (confirmed with --version; built 2026-12-05 with go1.27.4)
<!-- CHANGED: was ":latest (version: <from --version>)". SOURCE: "docker run ... --version" printed
     "blackbox_exporter, version 0.30.0 ... build date 20261205 ... go version go1.27.4".
     The pinned tag v0.30.0 also matches the source version we scanned. -->
- Tools: Trivy (vulnerabilities, licenses, SBOM, Dockerfile checks), ScanCode (project license)

## Project's own license
Apache-2.0 (ScanCode, from the LICENSE file). Permissive.
<!-- SOURCE: scancode output, grep showed "license_expression": "apache-2.0" -->

## Vulnerabilities
- Source (go.mod), HIGH/CRITICAL: 0
<!-- SOURCE: "trivy fs --scanners vuln --severity HIGH,CRITICAL ." showed go.mod = 0 -->
- Source, all severities: 2, both UNKNOWN severity (published 2026-12-10, not yet scored),
  golang.org/x/net v0.63.0, fixed in 0.64.0. Both are denial-of-service (CPU exhaustion):
  - CVE-2026-97044: converting a very long invalid Unicode hostname to ASCII does not
    limit label size, so it can consume excessive CPU.
    Relevance: possible if untrusted users can choose probe targets.
    Not verified whether the exporter reaches this code path.
  - CVE-2026-97047: a malicious backend returning very many HTTP trailers can cause
    excessive CPU use in ReverseProxy.
    Relevance: probably none, because the exporter is a prober, not a reverse proxy.
<!-- SOURCE: advisory text from ~/blackbox-vulns.json (Trivy's saved JSON, "Description" field).
     CHANGED: replaced the earlier guess based on truncated titles. Relevance notes are my
     reading of the descriptions, not tested against the exporter's code. -->
- Image v0.30.0, HIGH/CRITICAL: 0 (only the Go binary was listed as a scan target)
<!-- CHANGED: was "prom/blackbox-exporter:latest". SOURCE: "trivy image --severity HIGH,CRITICAL
     prom/blackbox-exporter:v0.30.0" showed bin/blackbox_exporter (gobinary) = 0.
     Trivy listed no OS-package target, so the image seems to contain just the binary
     plus minimal files. Lower-severity image findings were not checked. -->
- SBOM: 43 components (CycloneDX), generated from go.mod
<!-- SOURCE: grep -c '"type": "library"' blackbox-sbom.json printed 43 -->

## Dependency licenses
44 packages: Apache-2.0, BSD-2-Clause, BSD-3-Clause, MIT. No copyleft licenses found.
Base-image licenses were not reviewed.
<!-- SOURCE: GOPATH=~/gopath trivy fs --scanners license . listed 44 packages, all "Notice"
     class, severity LOW. The count differs by one from the 43 in the SBOM because the two
     outputs count components differently, so don't treat 43 vs 44 as an error. -->

## Build-file findings (project's own Dockerfiles)
- DS-0002 (HIGH): no USER instruction. Confirmed in the published image: it runs as root.
- DS-0001 (MEDIUM): base image uses :latest
- DS-0026 (LOW): no HEALTHCHECK
<!-- SOURCE: "trivy config ." gave DS-0001, DS-0002, DS-0026 for Dockerfile (DS-0002 and DS-0026
     also for Dockerfile.distroless).
     CHANGED: DS-0002 line. "docker inspect --format 'user=[{{.Config.User}}]'" printed user=[],
     an empty value, which means the image sets no user, so it runs as root.
     This turns DS-0002 from a style warning into a real finding. -->

## Decision
Approve with conditions. No HIGH/CRITICAL vulnerabilities in source or image, and
permissive licenses throughout. Conditions:
1. Pin the image to a specific version (done: v0.30.0 in deploy.yml).
2. Run the pod as non-root with a restrictive securityContext and resource limits,
   because the image defaults to root. (Raw-socket ICMP probes may need extra
   capabilities; HTTP probes should not.)
3. Track the two x/net findings; upgrade once a release includes x/net >= 0.64.0.
4. Only probe trusted targets until that upgrade.
5. Rescan before every upgrade.
<!-- CHANGED: condition 1 now says "done" because we pinned the tag. Condition 2 is stronger
     because docker inspect showed the image runs as root. The ICMP remark is from my general
     knowledge of how blackbox exporter works; verify it in the project docs if you test ICMP. -->

## Limits of this review
Not covered: snippet-level matching (Black Duck's strength), vulnerability
reachability analysis, lower-severity findings in the image, and licenses in the base image.
<!-- CHANGED: added "lower-severity findings in the image", since only HIGH/CRITICAL was checked there -->
