# Investigation dashboard

A React + TypeScript single-page application (built with Vite) in
[`frontend/`](../frontend/). It uses only the REST API: there is no
hard-coded or sample data in the dashboard itself.

![Dashboard](screenshots/dashboard.jpg)

## Running it

Two processes: the API and the Vite dev server (Node.js LTS required).

```bash
# terminal 1: API on 127.0.0.1:8000 (optionally load the synthetic examples first)
cybersentinel import examples/alerts/phishing_defanged.json examples/alerts/powershell_encoded.json
cybersentinel serve

# terminal 2: dashboard on http://127.0.0.1:5173
cd frontend
npm ci
npm run dev
```

The dev server proxies `/api/*` to the API (`CYBERSENTINEL_API_URL`,
default `http://127.0.0.1:8000`), so the browser talks to one origin.
If the API has `CYBERSENTINEL_API_KEY` set, enter the key in the sidebar.

### With Docker

`docker compose up --build` builds the bundle and serves it from an
unprivileged nginx on `http://127.0.0.1:8080`, which also proxies `/api/` to
the API container and sends a strict Content-Security-Policy
(`script-src 'self'`, `style-src 'self'`, `connect-src 'self'`,
`frame-ancestors 'none'`). See the README's Docker section.

## Pages

| Page | What it shows | API calls |
|---|---|---|
| Dashboard | Totals; alerts and findings by severity; recent findings and alerts | `GET /stats` |
| Alerts | Filterable, paginated alert table (severity, host, source in the URL) | `GET /alerts` |
| Alert | The alert as ingested, command line, indicators, findings, original event and fingerprint | `GET /alerts/{id}` |
| Indicators | Paginated indicator table, filter by type | `GET /indicators` |
| Indicator | Observation window, alerts, threat-intel lookup history, Enrich / Force fresh lookup | `GET /indicators/{id}`, `POST .../enrich` |
| Investigations | List and create | `GET/POST /investigations` |
| Investigation workspace | Add alerts, run analysis (enrichment, window), timeline, correlation with reasons, findings, ATT&CK, recommendations, evidence gaps, threat intel, reports | `GET /investigations/{id}`, `POST .../alerts`, `.../analyze`, `.../reports` |
| Report | Rendered Markdown or formatted JSON, SHA-256 verified in the browser, download | `GET /reports/{id}`, `GET /reports/{id}/content` |

![Correlation in the investigation workspace](screenshots/investigation-correlation.jpg)

![ATT&CK mappings and recommendations](screenshots/investigation-attack.jpg)

![Report viewer with integrity check](screenshots/report-viewer.jpg)

## Design decisions

- **Same semantics as the backend.** Severity, confidence, *confirmed* vs
  *potential* links, "unknown is not benign", and "no findings is not
  benign" are shown with the same wording as the CLI and reports.
- **Themes.** Dark is the default, and a sidebar button switches to light;
  the choice is remembered in `localStorage` (a harmless preference, unlike
  the API key). Both themes use the same colour tokens, and every
  text/background pair was checked for at least 4.5:1 contrast.
- **Visualisation.** Severity counts are bar lists drawn with one ordinal
  blue ramp per theme, each validated for monotone lightness and contrast
  against its own card surface. On light, informational is the lightest step
  and critical the darkest; on dark the order is reversed, so severity always
  increases away from the background. Every bar has its severity name and
  count beside it, so colour never carries meaning on its own. Severity
  badges meet 4.5:1 text contrast in both themes.
- **State in the URL.** Alert and indicator filters and the page number
  live in the query string, so a filtered view can be bookmarked or shared.
- **Small dependency surface.** React, React Router, and react-markdown with
  remark-gfm; no UI framework. `npm audit` runs in CI.

## Security

| Concern | Mitigation |
|---|---|
| Attacker-controlled alert text (XSS) | Everything renders through React's escaping; no `dangerouslySetInnerHTML`. A test renders `<img onerror>` payloads and checks no element is created. |
| Hostile report Markdown | `react-markdown` with `skipHtml` (raw HTML ignored), images dropped, links allowed only to `https://attack.mitre.org/`. Tests cover `<script>`, `onerror`, `javascript:` and phishing links, and tracking images. |
| External links | Only ATT&CK references are clickable, opened with `rel="noopener noreferrer"`. |
| API key handling | Stored in `sessionStorage` (cleared when the tab closes) and sent only as `X-API-Key` to the same origin; never in URLs. A password field hides it on screen. |
| Report tampering | The viewer recomputes the report's SHA-256 with Web Crypto and compares it with the hash stored by the API. |
| Referrer leakage | `<meta name="referrer" content="no-referrer">`. |
| Dependencies | Lockfile committed; CI fails on high/critical advisories in production dependencies. |

**Limitations:** `sessionStorage` is readable by any script running on the
page, so the key is only as safe as the page itself; the dashboard is meant
for local use or behind an authenticating proxy. There is no production
TLS of its own (the Docker stack serves plain HTTP on 127.0.0.1), and no
user accounts.

## Development

```bash
cd frontend
npm run typecheck   # strict TypeScript
npm run lint        # oxlint
npm test            # Vitest + Testing Library (mocked API)
npm run build       # production bundle in dist/
```

Component tests mock `fetch` with responses shaped like the real API
(`src/test/fixtures.ts`), so they run without a backend.
