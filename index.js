import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'crypto';
import { CookieJar } from 'tough-cookie';
import fetchCookie from 'fetch-cookie';
import { Agent, fetch as undiciFetch } from 'undici';

const COOKIE_FILE = 'cookies.json';
const DATA_DIR = join(dirname(fileURLToPath(import.meta.url)), 'data');
const USER_AGENT = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36';
const APP_ID = '936619743392459';
const FOURTEEN_DAYS = 14 * 24 * 60 * 60;

const ENV_FILE = join(dirname(fileURLToPath(import.meta.url)), '.env');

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

function deriveKey() {
  const secret = process.env.COOKIE_SECRET;
  if (!secret) return null;
  return scryptSync(secret, 'instagram-cookie-v1', 32);
}

function encryptJar(jarJson) {
  const key = deriveKey();
  if (!key) return JSON.stringify(jarJson);
  const plain = JSON.stringify(jarJson);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  let encrypted = cipher.update(plain, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const tag = cipher.getAuthTag();
  return JSON.stringify({ v: 1, iv: iv.toString('hex'), tag: tag.toString('hex'), data: encrypted });
}

function decryptJar(raw) {
  const parsed = JSON.parse(raw);
  if (!parsed.v) return parsed;
  const key = deriveKey();
  if (!key) throw new Error('COOKIE_SECRET required to decrypt cookies.json');
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(parsed.iv, 'hex'));
  decipher.setAuthTag(Buffer.from(parsed.tag, 'hex'));
  let decrypted = decipher.update(parsed.data, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return JSON.parse(decrypted);
}

const http2Agent = new Agent({ allowH2: true, keepAliveTimeout: 60000 });

let cookieJar = new CookieJar();
let lsdToken = null;

function loadJar() {
  if (!existsSync(COOKIE_FILE)) return false;
  const raw = readFileSync(COOKIE_FILE, 'utf-8');
  const parsed = JSON.parse(raw);
  if (parsed.v && !process.env.COOKIE_SECRET) {
    throw new Error('cookies.json is encrypted but COOKIE_SECRET is not set in .env');
  }
  const data = decryptJar(raw);
  cookieJar = CookieJar.fromJSON(data);
  rebuildFetch();
  return true;
}

function saveJar() {
  writeFileSync(COOKIE_FILE, encryptJar(cookieJar.toJSON()));
}

let apiFetch;

function rebuildFetch() {
  const fetchWithH2 = (url, init) => undiciFetch(url, { ...init, dispatcher: http2Agent });
  const wrapped = fetchCookie(fetchWithH2, cookieJar);
  apiFetch = async (url, init) => {
    const resp = await wrapped(url, init);
    saveJar();
    return resp;
  };
}

rebuildFetch();

function getCookieValue(name) {
  return new Promise((resolve, reject) => {
    cookieJar.getCookies('https://www.instagram.com', (err, cookies) => {
      if (err) return reject(err);
      const found = cookies.find(c => c.key === name);
      resolve(found ? found.value : null);
    });
  });
}

async function extractLSD() {
  const resp = await apiFetch('https://www.instagram.com/accounts/login/', {
    headers: { 'user-agent': USER_AGENT },
  });
  const text = await resp.text();
  const match = text.match(/"LSD",\[\],\{"token":"([^"]+)"\}/);
  if (match) lsdToken = match[1];
}

class AuthError extends Error {}
class RateLimitError extends Error {}

async function apiRequest(path, options = {}, retries = 3) {
  const url = path.startsWith('http') ? path : `https://www.instagram.com${path}`;
  const csrftoken = await getCookieValue('csrftoken');

  const headers = {
    'user-agent': USER_AGENT,
    'accept': '*/*',
    'accept-language': 'en-US,en;q=0.9',
    'x-csrftoken': csrftoken || '',
    'x-ig-app-id': APP_ID,
    'x-ig-max-touch-points': '0',
    'x-asbd-id': '359341',
    'x-requested-with': 'XMLHttpRequest',
    'referer': 'https://www.instagram.com/',
    'sec-ch-prefers-color-scheme': 'light',
    'sec-ch-ua': '"Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"',
    'sec-ch-ua-full-version-list': '"Google Chrome";v="149.0.7827.155", "Chromium";v="149.0.7827.155", "Not)A;Brand";v="24.0.0.0"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"Linux"',
    'sec-fetch-dest': 'empty',
    'sec-fetch-mode': 'cors',
    'sec-fetch-site': 'same-origin',
    ...(lsdToken ? { 'x-fb-lsd': lsdToken } : {}),
    ...(options.headers || {}),
  };

  const resp = await apiFetch(url, { ...options, headers });

  if (resp.status === 429 && retries > 0) {
    const wait = Math.min(5000 * (4 - retries), 15000);
    console.error(`[rate-limit] waiting ${wait}ms (retries left: ${retries - 1})`);
    await new Promise(r => setTimeout(r, wait));
    return apiRequest(path, options, retries - 1);
  }
  if (resp.status === 429) {
    throw new RateLimitError('Rate limited after retries');
  }
  if (resp.status === 401 || resp.status === 403) {
    throw new AuthError('Session expired');
  }
  if (!resp.ok) {
    const text = await resp.text().catch(() => '');
    throw new Error(`HTTP ${resp.status}: ${text.slice(0, 200)}`);
  }

  return resp;
}

async function apiJson(path, options = {}) {
  const resp = await apiRequest(path, options);
  let text = await resp.text();
  if (!text) throw new Error(`Empty response from ${path}`);
  if (text.startsWith('for (;;);')) text = text.slice(9);
  return JSON.parse(text);
}

async function ensureSession() {
  if (!loadJar()) {
    throw new Error(
      'No cookies.json found. Log in to Instagram in a browser, export cookies to cookies.json, and re-run.'
    );
  }
  const sessionId = await getCookieValue('sessionid');
  if (!sessionId) {
    throw new Error('cookies.json exists but no sessionid cookie found. Export fresh cookies from a logged-in browser.');
  }
  if (!lsdToken) await extractLSD();
  try {
    await apiJson('/api/v1/users/web_profile_info/?username=instagram');
  } catch (e) {
    if (e instanceof AuthError) {
      throw new Error('Session expired. Export fresh cookies from a logged-in browser.');
    }
    throw e;
  }
}

async function getUserId(username) {
  const data = await apiJson(`/api/v1/users/web_profile_info/?username=${username}`);
  const user = data.data?.user;
  if (!user) throw new Error(`User "${username}" not found`);
  return user.id;
}

async function getPosts(userId, maxAge = FOURTEEN_DAYS) {
  const posts = [];
  let maxId = null;
  const now = Date.now() / 1000;

  while (true) {
    let path = `/api/v1/feed/user/${userId}/`;
    if (maxId) path += `?max_id=${maxId}`;

    const json = await apiJson(path);
    const items = json.items || [];

    for (const item of items) {
      const takenAt = item.taken_at;
      if (now - takenAt > maxAge) return posts;
      posts.push(extractPost(item));
    }

    if (!json.more_available || !json.next_max_id) break;
    maxId = json.next_max_id;
  }

  return posts;
}

function extractPost(item) {
  const images = [];
  if (item.image_versions2?.candidates) {
    images.push(item.image_versions2.candidates[0].url);
  }
  if (item.carousel_media) {
    for (const media of item.carousel_media) {
      if (media.image_versions2?.candidates) {
        images.push(media.image_versions2.candidates[0].url);
      }
    }
  }

  const videos = [];
  if (Array.isArray(item.video_versions)) {
    videos.push(...item.video_versions.map(v => ({ url: v.url, type: v.type })));
  }
  if (item.carousel_media) {
    for (const media of item.carousel_media) {
      if (Array.isArray(media.video_versions)) {
        videos.push(...media.video_versions.map(v => ({ url: v.url, type: v.type })));
      }
    }
  }

  return {
    id: item.pk,
    shortcode: item.code,
    taken_at: item.taken_at,
    media_type: item.media_type,
    caption: (item.caption && item.caption.text) || '',
    like_count: item.like_count,
    comment_count: item.comment_count,
    image_urls: images,
    video_urls: videos,
    has_multiple_media: !!item.carousel_media,
    carousel_media_count: item.carousel_media_count,
    location: item.location ? { name: item.location.name, id: item.location.pk } : null,
    is_video: item.media_type === 2,
    product_type: item.product_type,
    url: `https://www.instagram.com/p/${item.code}/`,
    owner: item.user ? { id: item.user.id, username: item.user.username } : null,
  };
}

async function getStories(userId) {
  const data = await apiJson(`/api/v1/feed/reels_media/?reel_ids=${userId}`);
  const reel = data.reels?.[userId];
  if (!reel || !reel.items) return [];

  const now = Date.now() / 1000;
  const stories = [];

  for (const item of reel.items) {
    if (now - item.taken_at > FOURTEEN_DAYS) continue;

    const images = [];
    if (item.image_versions2?.candidates) {
      images.push(item.image_versions2.candidates[0].url);
    }

    const videos = [];
    if (item.video_versions) {
      videos.push(...item.video_versions.map(v => ({ url: v.url, type: v.type })));
    }

    stories.push({
      id: item.pk,
      taken_at: item.taken_at,
      expiring_at: item.expiring_at,
      media_type: item.media_type,
      image_urls: images,
      video_urls: videos,
      caption: item.caption || '',
      has_audio: item.has_audio,
      video_duration: item.video_duration,
      mentions: item.story_bloks_stickers?.filter(s => s.bloks_sticker?.bloks_sticker_type === 'mention')
        .map(s => ({
          username: s.bloks_sticker.sticker_data.ig_mention.username,
          full_name: s.bloks_sticker.sticker_data.ig_mention.full_name,
        })) || [],
      links: item.story_link_stickers?.map(s => ({
        url: s.story_link?.url,
        display_url: s.story_link?.display_url,
        link_title: s.story_link?.link_title,
      })) || [],
      is_video: item.media_type === 2,
    });
  }

  return stories;
}

async function getHighlights(userId) {
  const data = await apiJson(`/api/v1/highlights/${userId}/highlights_tray/`);
  const tray = data.tray || [];
  const highlights = [];

  for (const hl of tray) {
    const items = await getHighlightItems(hl.id);
    const filteredItems = items.filter(item => {
      return (Date.now() / 1000) - item.taken_at <= FOURTEEN_DAYS;
    });

    if (filteredItems.length === 0) continue;

    highlights.push({
      id: hl.id,
      title: hl.title,
      created_at: hl.created_at,
      media_count: hl.media_count,
      cover_image_url: hl.cover_media?.cropped_image_version?.url,
      items: filteredItems,
    });
  }

  return highlights;
}

async function getHighlightItems(highlightId) {
  const data = await apiJson(`/api/v1/feed/reels_media/?reel_ids=${highlightId}`);
  const reel = data.reels?.[highlightId];
  if (!reel || !reel.items) return [];

  return reel.items.map(item => {
    const images = [];
    if (item.image_versions2?.candidates) {
      images.push(item.image_versions2.candidates[0].url);
    }
    const videos = [];
    if (item.video_versions) {
      videos.push(...item.video_versions.map(v => ({ url: v.url, type: v.type })));
    }

    return {
      id: item.pk,
      taken_at: item.taken_at,
      expiring_at: item.expiring_at,
      media_type: item.media_type,
      image_urls: images,
      video_urls: videos,
      caption: item.caption || '',
      is_video: item.media_type === 2,
    };
  });
}

function accountDataPath(username) {
  return join(DATA_DIR, `${username}.json`);
}

function loadAccountData(username) {
  const path = accountDataPath(username);
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, 'utf-8'));
}

function saveAccountData(username, data) {
  mkdirSync(DATA_DIR, { recursive: true });
  writeFileSync(accountDataPath(username), JSON.stringify(data, null, 2));
}

function mergeById(existing, fresh) {
  const seen = new Set(existing.map(i => i.id));
  const merged = [...existing];
  for (const item of fresh) {
    if (!seen.has(item.id)) {
      merged.unshift(item);
      seen.add(item.id);
    }
  }
  return merged;
}

function mergeHighlights(existing, fresh) {
  const seen = new Set(existing.map(h => h.id));
  const merged = [...existing];
  const map = {};
  for (const h of merged) map[h.id] = h;

  for (const hl of fresh) {
    if (map[hl.id]) {
      map[hl.id].items = mergeById(map[hl.id].items, hl.items);
      map[hl.id].media_count = hl.media_count;
      map[hl.id].cover_image_url = hl.cover_image_url;
    } else {
      merged.push(hl);
      map[hl.id] = hl;
    }
  }
  return merged;
}

async function scrapeAccount(username) {
  console.error(`[info] Scraping @${username}...`);

  const existing = loadAccountData(username);
  const userId = await getUserId(username);
  console.error(`[info] User ID: ${userId}`);

  const maxAge = existing ? FOURTEEN_DAYS : FOURTEEN_DAYS;

  const [posts, stories, highlights] = await Promise.all([
    getPosts(userId, maxAge),
    getStories(userId),
    getHighlights(userId),
  ]);

  let data;
  if (existing) {
    data = existing;
    data.posts = mergeById(data.posts, posts);
    data.stories = mergeById(data.stories, stories);
    data.highlights = mergeHighlights(data.highlights, highlights);
    data.scraped_at = new Date().toISOString();
  } else {
    data = {
      scraped_at: new Date().toISOString(),
      target: { username, id: userId },
      stats: {},
      posts,
      stories,
      highlights,
    };
  }

  data.stats = {
    posts: data.posts.length,
    stories: data.stories.length,
    highlights: data.highlights.length,
    total_highlight_items: data.highlights.reduce((s, h) => s + h.items.length, 0),
  };

  saveAccountData(username, data);
  console.error(`[info] @${username}: ${data.stats.posts} posts, ${data.stats.stories} stories, ${data.stats.highlights} highlights`);
}

async function main() {
  const targets = process.argv.slice(2);
  if (targets.length === 0) {
    console.error('Usage: node index.js <username> [username2 ...]');
    process.exit(1);
  }

  try {
    await ensureSession();

    for (const target of targets) {
      try {
        await scrapeAccount(target);
      } catch (err) {
        console.error(`[error] @${target}: ${err.message}`);
      }
    }
  } catch (err) {
    console.error(`[error] ${err.message}`);
    if (err instanceof AuthError) {
      console.error('[auth] Session expired. Export fresh cookies from a logged-in browser to cookies.json.');
    }
    process.exit(1);
  }
}

main();
