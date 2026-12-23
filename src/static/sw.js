// PackieAI Console service worker: offline shell + notification clicks.
const CACHE = 'packieai-shell-v2';
const SHELL = [
  '/dashboard/',
  '/dashboard/manifest.webmanifest',
  '/dashboard/favicon.svg',
  '/dashboard/icon-192.png',
  '/dashboard/icon-512.png',
  '/dashboard/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET') return;
  if (!url.pathname.startsWith('/dashboard')) return;
  // Network first so the console stays fresh; fall back to the cached shell.
  event.respondWith(
    fetch(event.request)
      .then((response) => {
        if (response && response.ok) {
          const copy = response.clone();
          const navCopy = event.request.mode === 'navigate' ? response.clone() : null;
          caches.open(CACHE).then((cache) => {
            cache.put(event.request, copy).catch(() => {});
            // Keep the offline shell current even when the page URL has a #hash.
            if (navCopy) cache.put('/dashboard/', navCopy).catch(() => {});
          }).catch(() => {});
        }
        return response;
      })
      .catch(() =>
        caches.match(event.request).then((hit) => hit || caches.match('/dashboard/'))
      )
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
      for (const client of list) {
        if (client.url.includes('/dashboard')) return client.focus();
      }
      return self.clients.openWindow('/dashboard/');
    })
  );
});
