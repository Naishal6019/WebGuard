# WebGuard

WebGuard is a standalone web reconnaissance and enumeration application. It maps a target’s public web surface, collects evidence about exposed routes and configuration, then flags potential security weaknesses found in that evidence. It does not exploit findings, attempt credential attacks, or require Kali or a separate scanner service.

## What it does

### Reconnaissance

- Resolves the target and records response, DNS, mail, TLS, technology, WAF, and favicon observations.
- Crawls same-host pages to collect links, forms, and query parameters.
- Seeds discovery from same-host paths in `robots.txt` and `sitemap.xml`; technology fingerprints are editable in `core/rules/technology_signatures.json`.
- Optionally checks passive public sources for ASN, archive, and subdomain context.

### Enumeration

- Checks a bounded set of common directories, sensitive file paths, and backup-file permutations.
- Includes a dedicated **Directory discovery** page for a focused, filterable path response inventory with separate candidate caps, status classifications, CSV export, and custom path input.
- Discovers common API and GraphQL endpoints and reports selected exposure indicators.
- Offers quick, standard, and deep discovery profiles. Directory checks combine bundled, synced, and uploaded wordlists within request limits.
- Lets you choose purpose-specific SecLists sources for common web paths, RAFT paths, high-value paths, API routes, or DNS subdomain prefixes. Select **Download selected SecLists file** to cache a list locally; scan profiles still cap how many entries are used. The balanced built-in mix remains available offline.
- Accepts pasted, one-off custom web/API paths on the website scan and DNS prefixes on the subdomain page. Reusable custom `.txt` lists can still be uploaded through **Wordlist Management** in scan history.
- Probes a small set of common service ports on the resolved target address.
- Discovers subdomains with quick, standard, and deep candidate limits. Passive public sources are opt-in; private or reserved resolutions are excluded from active probes.

### Evidence-based findings

WebGuard checks collected responses and metadata for issues such as missing browser security headers, TLS and cookie configuration, risky CORS behavior, exposed files or backups, DNS mail-policy gaps, and API/JWT exposure indicators. It also runs limited same-host heuristics for selected web issues. Findings need manual verification and do not demonstrate exploitability.

An optional **NVD CVE lookup** correlates an exact software version disclosed in supported HTTP response headers to an exact CPE query. It does not infer CVEs from generic configuration findings, and keeps candidate CVEs separate from the heuristic score. A CPE match does not confirm the target’s installed package or vulnerable code path. Without an NVD API key, WebGuard rate-limits lookups; set `NVD_API_KEY` in the environment for NVD's keyed rate allowance. The lookup sends the product/version CPE to NVD, not the target URL.

Reports include per-check coverage, request limits and status counts, evidence, severity, remediation guidance, and a heuristic score. Saved scans can be reviewed, compared, and exported as PDF, JSON, or SARIF.

## Run locally

Requirements: Python 3.10 or later.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. The web interface is restricted to the local computer. Use **Recon & Enumeration** for the scan workflows.

The **Recon Tools Console** also supports 33 optional local CLI adapters. WebGuard detects binaries available on `PATH`, in project-local tool environments, and in `tools/windows-x64/`; it does not require Kali/a VM. The registry covers passive subdomain/domain intelligence, DNS, HTTP inventory, ports, TLS, WAF identification, crawling, archived URLs, and web path/virtual-host enumeration. Each tool shows platform notes, availability, named controls, and the flags WebGuard actually passed. WebGuard-managed wordlists are materialized in a temporary file for the run and removed afterward.

The repository does not bundle CLI executables. GitHub secret scanning rejected compiled binaries because their embedded strings matched secret patterns. On Windows, install Go from [go.dev/dl](https://go.dev/dl/), then run `powershell -ExecutionPolicy Bypass -File scripts\install-go-adapters.ps1` to build 12 pinned Go tools into a project-local folder. Run `powershell -ExecutionPolicy Bypass -File scripts\install-python-adapters.ps1` to install SSLyze, WAFW00F, dirsearch, and Fierce into isolated Python environments. WebGuard does not download or run binaries automatically. Do not copy Python virtual environments between machines. Other tools remain optional and can be installed from their official upstream releases. `waybackurls` remains optional because its upstream repository does not publish a license.

Adapter runs use an allowlisted JSON registry at `core/rules/external_tools.json`, `shell=False`, validated targets/options, a 180-second maximum timeout, an output cap, and at most three simultaneous adapter runs. Tool output is streamed in the console and saved with the recon run history. If a binary is missing, WebGuard uses a native module only when it has an implemented equivalent; otherwise it reports the adapter as unavailable. It never marks an external tool successful just because a native tool ran.

For CI or command-line use:

```powershell
python app.py --cli --url https://example.com --json results.json --sarif results.sarif
```

Useful controls include `--profile quick|standard|deep`, `--web-wordlist auto|<catalog-id>`, `--request-limit`, `--min-interval`, repeatable `--allow-host`, `--timeout`, `--external-intel`, and `--cve-lookup`. Third-party ASN/archive and NVD lookups are opt-in. HTTP 429 stops further scoped HTTP requests.

Selected SecLists files are downloaded from fixed paths in the [SecLists repository](https://github.com/danielmiessler/SecLists) and cached under `wordlists/`. WebGuard does not clone or bundle the full repository. SecLists is MIT licensed; see its [license](https://github.com/danielmiessler/SecLists/blob/master/LICENSE).

## Scope and limits

- WebGuard’s own Python modules perform native checks in-process. Optional CLI adapters use binaries installed locally; they do not require a Kali VM or remote scanner service.
- Checks are bounded and focused on recon, enumeration, and low-impact evidence collection. No exploit execution or password attacks are provided.
- The scanner does not cover every application route, authenticated state, business-logic flaw, or infrastructure service. A missed finding does not mean a target is secure.
- The score is a triage aid, not a security certification. Review the evidence and coverage.
- Only scan systems you own or have explicit permission to assess.

## Development

Run the automated checks:

```powershell
python -m unittest discover -s tests -v
```

GitHub Actions runs the same suite on pushes and pull requests.
