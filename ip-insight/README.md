# IP Insight

**IP Insight** is an internet monitoring and IP intelligence web application built with Flask, SQLite, Leaflet.js, and Chart.js. It solves a common network operations and security problem: turning unknown IPv4 and IPv6 addresses into clear, actionable context (geolocation, ISP, organization, ASN, timezone, and reverse DNS hostname) with local caching, bulk inspection, history search, and analytics.

## Features

- **Interactive bulk traffic maps**: `.txt`, `.csv`, and `.log` uploads extract and count IPv4/IPv6 addresses, run background batch jobs, and render heatmap and clustered Leaflet views.
- **Anonymity and hosting intelligence**: published feeds, curated ASN attribution, ip-api flags, and optional AbuseIPDB reputation provide classification, provider, confidence, risk, and bot likelihood.

- **Single IPv4 / IPv6 Lookup**: Retrieve country, region, city, ZIP/postal code, coordinates, ISP, organization, ASN, timezone, and reverse DNS (`PTR`) hostname.
- **Detect My IP**: Automatically detects and looks up the visitor's public IP from request headers (`X-Forwarded-For` / `remote_addr`), falling back to upstream public IP detection when running locally.
- **Smart Validation**: Rejects malformed inputs and identifies `private`, `loopback`, `link-local`, `multicast`, `unspecified`, and `reserved` IP ranges with clear HTTP 400 JSON explanations.
- **Interactive Geolocation Map**: Renders a Leaflet.js marker and popup showing coordinates, city/country, and ISP.
- **Lookup History**: Stores every lookup in SQLite with search/filtering, pagination, clickable re-inspection, and one-click delete-all confirmation.
- **Bulk IP Lookup**: Upload `.txt`, `.csv`, or `.log` files (up to 50 unique IPs) with automatic cache reuse and rate-limit-friendly pacing for the `ip-api.com` free tier (45 req/min).
- **CSV & JSON Export**: Download either full lookup history or any bulk lookup batch as CSV or JSON.
- **TTL Caching**: Returns stored results when the same IP is queried within 24 hours (`CACHE_TTL_SECONDS=86400`, configurable).
- **API Rate Limiting**: Sliding-window per-IP rate limiting on `/api/*` routes (default 50 requests/minute), returning HTTP 429 with `Retry-After`. Bulk uploads and job polling are excluded from this guard.
- **Monitoring Dashboard**: Displays total lookups, unique IPs, top 5 countries, top 5 ISPs, and lookups per day via Chart.js.
- **Swappable Geo Provider**: Geolocation calls are abstracted behind `IPGeoProvider` in `services/lookup.py`, with optional API key support via `.env`.

## Project Structure

```text
ip-insight/
├── app.py                  # Flask app factory + entry point
├── config.py               # Settings (DB path, cache TTL, rate limit, API URL)
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── services/
│   ├── __init__.py
│   ├── validator.py        # Validate IP, detect private/loopback/reserved
│   ├── lookup.py           # Provider abstraction, API calls, normalization
│   ├── dns_tools.py        # Reverse DNS with strict timeout
│   └── cache.py            # SQLite cache check/save with TTL
├── database/
│   ├── __init__.py
│   ├── db.py               # Connection management + init_db()
│   └── schema.sql          # lookups and bulk_batches tables
├── routes/
│   ├── __init__.py
│   ├── pages.py            # HTML routes
│   └── api.py              # JSON REST endpoints
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── history.html
│   ├── bulk.html
│   └── dashboard.html
├── static/
│   ├── css/style.css
│   └── js/
│       ├── main.js
│       ├── history.js
│       ├── bulk.js
│       └── dashboard.js
├── tests/
│   ├── test_validator.py
│   ├── test_lookup.py
│   └── test_api.py
├── data/                   # SQLite database directory (gitignored)
└── sample/
    └── sample_ips.txt      # Sample IPs for bulk lookup testing
```

## Setup & Installation

1. Navigate to the project directory:
   ```bash
   cd ip-insight
   ```

2. Create and activate a virtual environment:
   - **Windows (PowerShell)**:
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
   - **macOS / Linux**:
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. *(Optional)* Configure environment variables:
   ```bash
   cp .env.example .env
   ```
   Edit `.env` if you want to customize `CACHE_TTL_SECONDS`, `RATE_LIMIT_PER_MINUTE`, `DATABASE_PATH`, or supply an `IP_API_KEY`.

5. Initialize the SQLite database:
   ```bash
   python -m database.db
   ```

## Running the Application

Start the Flask server on port `5000`:

```bash
python app.py
```

Then open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser.

## Running Tests

Run the full `pytest` suite:

```bash
pytest -v
```

## Detection Sources and Limits

| Source | Use | Licensing / usage note |
|---|---|---|
| ip-api.com | Geolocation, ASN, proxy/hosting/mobile flags | Free tier is HTTP-only and non-commercial; review current terms before production use |
| Apple iCloud Private Relay | Private relay CIDRs | Apple feed; ranges and labels may change |
| Tor bulk exit list | Tor exit ranges | Public Tor Project data |
| AWS, Google Cloud, Cloudflare, DigitalOcean | Hosting/provider ranges | Use according to each provider's public data terms |
| Mullvad relays | VPN relay ranges | Public Mullvad API data |
| Googlebot/Bingbot published ranges | Crawler range pre-filter | Range matching is insufficient alone; reverse/forward DNS confirmation is required |
| AbuseIPDB | Optional abuse score | Key required; free tier limits apply; residential proxy value remains unavailable if no key |

Residential proxy and bot detections cannot be proven reliably from IP alone. Bot likelihood is explicitly a likelihood label based on transparent datacenter, Tor, and abuse evidence.

## REST API Documentation

All error responses return JSON in the form `{"error": "..."}` with an appropriate HTTP status code (`400`, `404`, `429`, `502`, `503`, `504`).

### `GET /api/lookup/<ip>`
Look up a single public IPv4 or IPv6 address.
- **200 OK**: Returns normalized lookup JSON (`ip`, `ip_version`, `country`, `country_code`, `region`, `city`, `zip_code`, `lat`, `lon`, `isp`, `org`, `asn`, `timezone`, `hostname`, `cached`, `timestamp`).
- **400 Bad Request**: Returned for malformed strings or non-public ranges (`private`, `loopback`, `link-local`, `multicast`, `unspecified`, `reserved`).

### `GET /api/myip`
Detect and look up the caller's public IP address using `X-Forwarded-For` / `remote_addr`, or upstream self-detection when called from localhost/private networks.

### `GET /api/history?page=1&q=`
Retrieve paginated lookup history.
- `page`: Page number (1-indexed, default `1`).
- `q`: Optional search filter matched against IP, country, city, ISP, organization, ASN, or hostname.

### `DELETE /api/history`
Delete all stored records in the `lookups` table (also clears the local lookup cache).

### `POST /api/bulk`
Upload a `.txt` or `.csv` file under the `file` multipart form field (one IP per line, max 100 IPs).
- Returns summary counts (`total`, `succeeded`, `failed`, `cached_hits`), `batch_id`, and per-IP `results`.

### `GET /api/export?type=history|bulk&format=csv|json`
Download stored history or the latest (or specified `batch_id`) bulk lookup results as CSV or JSON attachment.

### `GET /api/stats`
Return dashboard metrics: `total_lookups`, `unique_ips`, `top_countries` (top 5), `top_isps` (top 5), and `lookups_per_day`.

## Screenshots to Capture

When documenting or showcasing the application, capture the following views:

1. **Single Lookup & Map (`/` - Light & Dark Mode)**: Lookup result card for `8.8.8.8` alongside the Leaflet marker popup.
2. **Validation Error State (`/`)**: Clear error banner returned when testing a private IP such as `192.168.1.1`.
3. **Bulk Lookup Results (`/bulk`)**: Results table after uploading `sample/sample_ips.txt` showing `OK`, `Cached`, and `Failed` badges.
4. **History Page (`/history`)**: Searchable, paginated lookup table with export controls and delete confirmation dialog.
5. **Analytics Dashboard (`/dashboard`)**: KPI cards and Chart.js visualizations for daily lookups, top 5 countries, and top 5 ISPs.
