# SBOM scan samples

Small demo files for the **SBOM scan** screen. They list old package versions on
purpose, so the scan finds problems. They are not real projects.

| File | Ecosystem | What it shows |
| --- | --- | --- |
| package-lock.json | npm (JavaScript) | 7 packages: old lodash, express, minimist, axios, and flatmap-stream (a known malicious package) |
| requirements.txt | PyPI (Python) | old Django, requests, jinja2; `PyYAML>=5.3` and `numpy` have no exact version, so they cannot be checked exactly |
| cyclonedx-sbom.json | CycloneDX SBOM (Java + Go) | log4j-core 2.14.1 (Log4Shell), spring-beans 5.3.17 (Spring4Shell), golang.org/x/net 0.7.0 |

How to try one:

1. Open VulnIntel and click **SBOM scan**.
2. Click **Upload a file** and choose a file from this folder (or open the file, copy all, and use **Paste contents**).
3. Click **Scan dependencies**.

Results change over time, because new advisories are published every day.
