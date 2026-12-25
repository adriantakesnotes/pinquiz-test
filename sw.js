/* Hikari's PinQuiz: the helper that lets the site open and work without internet (update 30; update 31: pictures added offline;
   update 33: a download from the site, like the Android app, is never kept as the website).
   Upload this file once, next to index.html. You never need to edit it.

   What it does:
   - keeps a copy of the website (index.html), so PinQuiz opens with no internet. With internet, the newest copy is used.
   - keeps the fonts and the Supabase library from jsDelivr
   - keeps pictures: the ones the site keeps for your offline decks and quizzes, and the last few hundred you looked at
   It never keeps anything from the database itself (your account, decks, scores): the website does that itself. */
'use strict';
const SHELL = 'pinquiz-shell-v1';     // the website itself
const LIBS = 'pinquiz-libs-v1';       // fonts and the Supabase library
const KEPT = 'pinquiz-kept-pics';     // pictures of what's kept offline (the website looks after this one)
const SEEN = 'pinquiz-seen-pics';     // pictures looked at lately
const LOCAL = 'pinquiz-local-pics';   // (update 31) pictures added offline, until they're uploaded
const SEEN_MAX = 300;
const OURS = [SHELL, LIBS, KEPT, SEEN, LOCAL];
const SHELL_FILES = ['index.html', 'manifest.webmanifest', 'icon-192.png', 'icon-512.png', 'icon-maskable.png', 'apple-touch-icon.png'];
const SUPABASE_JS = 'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.119.2/dist/umd/supabase.js';

const here = p => new URL(p, self.registration.scope).href;

self.addEventListener('install', e => {
  e.waitUntil((async () => {
    const c = await caches.open(SHELL);
    await Promise.all(SHELL_FILES.map(f => fetch(here(f), { cache: 'reload' }).then(r => { if (r.ok) return c.put(here(f), r); }).catch(() => {})));
    try { const r = await fetch(SUPABASE_JS, { mode: 'cors', credentials: 'omit' }); if (r.ok) await (await caches.open(LIBS)).put(SUPABASE_JS, r); } catch (err) { /* it's kept the first time the site uses it */ }
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', e => {
  e.waitUntil((async () => {
    // (update 33: each site has its own kept pictures, "pinquiz-kept-pics-<site>": those stay, whichever site they're for)
    for (const k of await caches.keys()) if (/^pinquiz-/.test(k) && !OURS.includes(k) && !k.startsWith(KEPT + '-')) await caches.delete(k);
    await self.clients.claim();
  })());
});

function timeout(ms) { return new Promise((res, rej) => setTimeout(() => rej(new Error('timeout')), ms)); }

// the website's own files: the newest from the internet, or the kept copy when there's no internet
async function siteFile(req, key) {
  const c = await caches.open(SHELL);
  try {
    const r = await Promise.race([fetch(req), timeout(10000)]);
    const page = !/index\.html$/.test(key) || /text\/html/i.test(r.headers.get('content-type') || '');   // (update 33: only a web page is kept as the website)
    if (r && r.ok && r.type === 'basic' && !r.redirected && page) c.put(key, r.clone()).catch(() => {});
    return r;
  } catch (err) {
    const k = await c.match(key);
    if (k) return k;
    throw err;
  }
}

// fonts and the Supabase library: they never change at the same address, so the kept copy is used first
async function lib(req) {
  const c = await caches.open(LIBS);
  const k = await c.match(req.url, { ignoreVary: true });
  if (k) return k;
  try {
    const r = await fetch(req.url, { mode: 'cors', credentials: 'omit' });
    if (r.ok) { c.put(req.url, r.clone()).catch(() => {}); return r; }
  } catch (err) { /* below: try it the way the page asked */ }
  return fetch(req);
}

async function keepSeen(url, r) {
  try {
    const c = await caches.open(SEEN);
    await c.put(url, r);
    const keys = await c.keys();
    for (let i = 0; i < keys.length - SEEN_MAX; i++) await c.delete(keys[i]);
  } catch (err) { /* the device is full: just don't keep it */ }
}
// the site's pictures (Supabase Storage, or Cloudflare R2 through the Worker): kept copy first, they never change
async function picture(req) {
  const kept = await caches.match(req.url, { ignoreVary: true });
  if (kept) return kept;
  try {
    const r = await fetch(req.url, { mode: 'cors', credentials: 'omit' });
    if (r.ok) { keepSeen(req.url, r.clone()); return r; }
    return r;
  } catch (err) {
    return fetch(req);   // (a picture host without CORS: let the browser load it as usual)
  }
}
// pictures from other websites (games imported from PurposeGames): the internet first, then a kept copy
async function otherPicture(req) {
  try { return await fetch(req); }
  catch (err) { const k = await caches.match(req.url, { ignoreVary: true }); if (k) return k; throw err; }
}

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  let url; try { url = new URL(req.url); } catch (err) { return; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return;
  const p = url.pathname;
  // the database and sign-in: never kept here (the website keeps what it needs itself)
  if (/\/(rest|auth|functions|realtime|graphql)\/v1\//.test(p)) return;
  if (/\/storage\/v1\/object\/public\//.test(p) || /\/p\/[0-9a-f]{32,}\.(webp|png|jpe?g|gif)$/i.test(p)) { e.respondWith(picture(req)); return; }
  if (/\/storage\/v1\//.test(p)) return;
  const scope = self.registration.scope;
  if (url.origin === self.location.origin && req.url.startsWith(scope)) {
    const rest = req.url.slice(scope.length).replace(/[?#].*$/, '');
    // (update 31) a picture added offline: kept here by the website until it's uploaded
    if (rest.startsWith('__offline-pic/')) {
      e.respondWith(caches.open(LOCAL).then(c => c.match(here(rest))).then(r => r || new Response('', { status: 404 })));
      return;
    }
    // the website itself (a page of the site, which has no file ending; update 33: not a file like the Android app's download)
    if ((req.mode === 'navigate' && !/\.[a-z0-9]{2,5}$/i.test(rest)) || rest === '' || rest === 'index.html') { e.respondWith(siteFile(req, here('index.html'))); return; }
    if (SHELL_FILES.includes(rest)) { e.respondWith(siteFile(req, here(rest))); return; }
    return;   // config.js and everything else: as usual (the website keeps its own copy of the settings)
  }
  if (url.hostname === 'cdn.jsdelivr.net') { e.respondWith(lib(req)); return; }
  if (req.destination === 'image') { e.respondWith(otherPicture(req)); return; }
});
