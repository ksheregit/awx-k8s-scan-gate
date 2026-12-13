import json          # read the scanner's JSON output
import subprocess    # run another program (pip-audit) from Python
import sys           # set the exit code (0 = pass, non-zero = fail)

import pandas as pd  # build a table of results


def run_scan(path):
    # Run pip-audit on the requirements file and capture its output
    result = subprocess.run(
        ["pip-audit", "-r", path, "--no-deps", "-f", "json"],
        capture_output=True, text=True,
    )
    # No output means the scanner itself broke: show why, stop with code 2
    if not result.stdout.strip():
        print("Scanner error:", result.stderr)
        sys.exit(2)
    return json.loads(result.stdout)


def to_frame(data):
    rows = []
    for dep in data["dependencies"]:              # each package scanned
        for vuln in dep.get("vulns", []):         # each vulnerability found in it
            rows.append({
                "package": dep["name"],
                "version": dep["version"],
                "vuln_id": vuln["id"],
                "fix": ", ".join(vuln.get("fix_versions", [])) or "none",
            })
    return pd.DataFrame(rows)


if __name__ == "__main__":
    df = to_frame(run_scan("requirements.txt"))
    if df.empty:
        print("PASS: no vulnerabilities")
        sys.exit(0)
    print(df.to_string(index=False))
    df.to_csv("report.csv", index=False)
    print(f"FAIL: {len(df)} vulnerabilities")
    sys.exit(1)                                   # exit 1 = the "gate" closes
