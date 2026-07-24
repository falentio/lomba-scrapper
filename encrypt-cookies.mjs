import { readFileSync, writeFileSync, existsSync } from 'fs';
import { createCipheriv, randomBytes, scryptSync } from 'crypto';

const ENV_FILE = '.env';

if (existsSync(ENV_FILE)) {
  for (const line of readFileSync(ENV_FILE, 'utf-8').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const sep = trimmed.indexOf('=');
    if (sep === -1) continue;
    const key = trimmed.slice(0, sep).trim();
    let val = trimmed.slice(sep + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!process.env[key]) process.env[key] = val;
  }
}

const secret = process.env.COOKIE_SECRET;
if (!secret) {
  console.error('COOKIE_SECRET not found in .env file.');
  console.error('Create .env with: COOKIE_SECRET=<64-char-hex>');
  process.exit(1);
}

function toJarFormat(browserCookies) {
  return {
    cookies: browserCookies.map(c => {
      const domain = c.domain ? c.domain.replace(/^\./, '') : 'instagram.com';
      return {
        key: c.name,
        value: c.value,
        domain,
        path: c.path || '/',
        secure: c.secure !== false,
        hostOnly: !c.domain?.startsWith('.'),
        creation: new Date().toISOString(),
        lastAccessed: new Date().toISOString(),
        ...(c.expires && c.expires > 0 ? { expires: new Date(c.expires * 1000).toISOString() } : {}),
      };
    }),
  };
}

function isBrowserFormat(data) {
  return Array.isArray(data) && data.length > 0 && data[0].name && data[0].value;
}

async function main() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const input = chunks.join('').trim();

  if (!input) {
    console.error('Paste Instagram cookies (JSON array from browser export) and press Ctrl+D:');
    process.exit(1);
  }

  let parsed;
  try {
    parsed = JSON.parse(input);
  } catch {
    console.error('Invalid JSON input.');
    process.exit(1);
  }

  let jarData;
  if (parsed.cookies) {
    jarData = parsed;
  } else if (isBrowserFormat(parsed)) {
    jarData = toJarFormat(parsed);
  } else {
    console.error('Unrecognised cookie format. Paste a JSON array of cookie objects or a tough-cookie jar.');
    process.exit(1);
  }

  if (!jarData.cookies || jarData.cookies.length === 0) {
    console.error('No cookies found in input.');
    process.exit(1);
  }
  if (!jarData.cookies.some(c => c.key === 'sessionid')) {
    console.error('No sessionid cookie found. Make sure you are logged into Instagram before exporting cookies.');
    process.exit(1);
  }

  const key = scryptSync(secret, 'instagram-cookie-v1', 32);
  const plain = JSON.stringify(jarData);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  let encrypted = cipher.update(plain, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const tag = cipher.getAuthTag();

  writeFileSync('cookies.json', JSON.stringify({
    v: 1,
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    data: encrypted,
  }));

  console.error(`cookies.json written (${jarData.cookies.length} cookies, encrypted).`);
}

main();
