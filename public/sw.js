// Europa AI service worker: caches only the app shell. Never caches /api/.
const CACHE = 'europa-shell-v4';
const SHELL = ['/', '/index.html', '/logo-icon.png', '/logo-sm.webp', '/logo-sm.png', '/logo.png', '/favicon.png', '/manifest.webmanifest'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname === '/ads.json') return;
  // Network first, shell cache as offline fallback.
  e.respondWith(fetch(e.request).then((res) => {
    if (res.ok && (SHELL.includes(url.pathname) || url.pathname.startsWith('/fonts/'))) {
      const copy = res.clone();
      caches.open(CACHE).then((c) => c.put(e.request, copy));
    }
    return res;
  }).catch(() => caches.match(e.request).then((r) => r || (e.request.mode === 'navigate' ? caches.match('/index.html') : Response.error()))));
});
