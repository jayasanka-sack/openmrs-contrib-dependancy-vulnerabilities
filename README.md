# Dependency Vulnerabilities Dashboard

Assumptions:
- Minimal static app: plain HTML/CSS/JS, no build step, no backend 
- Severity buckets: None(0), Low[0–3.9], Medium[4–6.9], High[7–8.9], Critical[9–10].
- Fixed versions are extracted from CVE descriptions and links (names/URLs). If unparsable or missing, they are ignored.
- Fix version is the highest common value across CVEs’ fixedIn arrays; if any CVE lacks fixedIn or the intersection is empty, the result is “—” and fixesAll=false.

Quick start:
- Option A: Open index.html directly in a browser
- Option B: Serve the folder (e.g., http-server): npx http-server . -p 8080
-Available on:
  http://192.168.1.149:8080
  http://127.0.0.1:8080

Data loading:
- The app loads three JSON reports from public/data:
  - public/data/openmrs-core.json
  - public/data/openmrs-module-billing.json
  - public/data/openmrs-module-idgen.json
- They are transformed into the dashboard schema client-side.

Project structure:
- index.html entry (links public/css/styles.css and public/js/app.js)
- public/css/styles.css styles the page
- public/js/app.js loads JSON, transforms data, computes metrics, sorts, and renders
- Source reports are under public/data

Fix-version algorithm:
- Extract versions from CVE description and link names/URLs
- Normalize to x.y.z where possible; ignore unparsable values
- Intersect all fixedIn sets across CVEs for a dependency
- Pick the highest version in the intersection
- If the intersection is empty or any CVE has no fixedIn, show “—” and set fixesAll=false

Sorting rules:
- Repositories: by repoSeverity (desc), by highest CVE score, or by name A–Z
- Dependencies: by severity (desc), by highest CVE score, or by name A–Z
- CVE table defaults to Score desc
 - Exploit? shows “Yes” only if the CVE JSON contains `"exploit": true`, else “—”

Accessibility:
- Collapsible sections use buttons with aria-expanded and toggle via Enter/Space
- Focus outlines and ring styles are enabled

Data shape:
{
  "repoName": "string",
  "dependencies": [
    {
      "name": "group:artifact",
      "version": "1.0.0",
      "cves": [
        { "id": "CVE-YYYY-NNNN", "score": 7.5, "description": "text", "fixedIn": ["1.0.1","1.1.0"] }
      ]
    }
  ]
}

Briefly
Flow: Browser loads HTML → JS fetches JSON → transforms → computes metrics → renders UI → lets you sort and expand rows.
The app is intentionally minimal and simple for easy maintenance.
Nice Time
