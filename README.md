# Instagram Scraper

Scrapes posts, stories, and highlights from public Instagram accounts using cookie-based auth. Data is saved incrementally to `./data/{username}.json`.

## Setup

```bash
pnpm install
```

Create `.env` with a high-entropy secret used to encrypt cookies at rest:

```bash
python3 -c "import secrets; print('COOKIE_SECRET=' + secrets.token_hex(32))" > .env
```

## Getting Cookies

### Option A: Browser DevTools (easiest)

1. Log into **instagram.com** in Chrome/Firefox.
2. Open DevTools (`F12`) → **Application** tab → **Cookies** → `https://www.instagram.com`.
3. Right‑click any cookie → **Select All** → **Copy** (copies as JSON).
4. Pipe into the encrypt script:

```bash
pbpaste | node encrypt-cookies.mjs
```

### Option B: Playwright (automated)

```js
// Run in an existing Playwright session
const cookies = await page.context().cookies();
const ig = cookies.filter(c => c.domain.includes('instagram'));
process.stdout.write(JSON.stringify(ig));
```

Pipe the output:

```bash
node export-cookies.js | node encrypt-cookies.mjs
```

### Verifying

The script validates that a `sessionid` cookie is present and encrypts with AES‑256‑GCM. `cookies.json` will contain an opaque blob — no plaintext secrets on disk.

## Usage

```bash
node index.js <username> [username2 ...]
```

First run fetches the last 14 days. Subsequent runs append only new items (deduplicated by id).

```bash
node index.js infolomba nasa
```

Output: `./data/infolomba.json`, `./data/nasa.json`

Cookies are encrypted with AES‑256‑GCM and committed to the repo. The
`COOKIE_SECRET` must be set as a GitHub repository secret for CI runs.

## Files

| File | Purpose |
|---|---|
| `index.js` | Main scraper |
| `encrypt-cookies.mjs` | Encrypt browser cookie export |
| `cookies.json` | Encrypted session cookies (committed) |
| `.env` | `COOKIE_SECRET` (gitignored) |
| `data/` | Scraped output per account (gitignored) |
| `.github/workflows/scrape.yml` | Runs every 12h on 4 accounts, commits data |
