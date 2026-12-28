// PackieAI Console service worker: offline shell, safe updates and private push display.
// Security rule: only allowlisted static shell files are cached. Conversation contents,
// evidence, verification codes, authenticated API responses and other sensitive data are
// never cached. Push payloads are generic and never include message text or codes.
// Cache name replaces packieai-shell-v2. Activation deletes only PackieAI-owned caches
// (names starting with packieai-), never unrelated caches on the same origin.
const CACHE = 'packieai-shell-v3';
const CACHE_PREFIX = 'packieai-';
const SHELL = [
  '/dashboard/',
  '/dashboard/manifest.webmanifest',
  '/dashboard/favicon.svg',
  '/dashboard/icon-192.png',
  '/dashboard/icon-512.png',
  '/dashboard/apple-touch-icon.png',
];
const SHELL_PATHS = new Set(SHELL);

function isShellAsset(pathname) {
  return SHELL_PATHS.has(pathname) || pathname === '/dashboard/index.html';
}

function isDashboardNavigation(request, url) {
  if (request.mode !== 'navigate') return false;
  return url.pathname === '/dashboard/' || url.pathname === '/dashboard' || url.pathname === '/dashboard/index.html';
}

function safeDashboardUrl(value) {
  const text = String(value || '/dashboard/');
  // Only same-origin dashboard paths. Never honor a full URL from notification data.
  if (text === '/dashboard/' || text.startsWith('/dashboard/#')) return text;
  return '/dashboard/';
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => Promise.allSettled(SHELL.map((path) => cache.add(new Request(path, { cache: 'reload' })))))
      .catch(() => {})
  );
  // Do NOT call skipWaiting() here. A new worker waits so open tabs can show the update
  // banner. applyAppUpdate() posts SKIP_WAITING when the user applies the update.
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys.filter((key) => key !== CACHE && key.startsWith(CACHE_PREFIX))
          .map((key) => caches.delete(key))
      )
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  const data = event.data || {};
  if (data.type === 'SKIP_WAITING') self.skipWaiting();
  if (data.type === 'GET_VERSION' && event.ports && event.ports[0]) {
    event.ports[0].postMessage({ version: CACHE });
  }
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  let url;
  try { url = new URL(request.url); } catch (e) { return; }
  if (url.origin !== self.location.origin) return;
  // Never intercept or cache API, authentication, evidence or download requests.
  if (url.pathname.startsWith('/api') || url.pathname.startsWith('/webhooks') || url.pathname.startsWith('/t/') || url.pathname.startsWith('/d/')) return;
  if (!url.pathname.startsWith('/dashboard')) return;

  if (isDashboardNavigation(request, url)) {
    // Network first with no-store so a new deployment always loads fresh inline JS.
    // If offline, show the cached shell; the page itself shows an offline banner and
    // loads no cached conversation/API data.
    event.respondWith(
      fetch(request, { cache: 'no-store' })
        .then((response) => response)
        .catch(() => caches.match('/dashboard/').then((hit) => hit || caches.match('/dashboard/index.html')))
    );
    return;
  }

  if (isShellAsset(url.pathname)) {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response && response.ok) {
            const copy = response.clone();
            caches.open(CACHE).then((cache) => cache.put(url.pathname, copy)).catch(() => {});
          }
          return response;
        })
        .catch(() => caches.match(url.pathname))
    );
  }
  // Other dashboard assets (image files, future files) are network-only; nothing sensitive cached.
});

self.addEventListener('push', (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (e) { data = {}; }
  const title = typeof data.title === 'string' && data.title ? data.title.slice(0, 90) : 'PackieAI alert';
  const body = typeof data.body === 'string' && data.body ? data.body.slice(0, 180) : 'Open PackieAI to review.';
  const tag = typeof data.tag === 'string' && data.tag ? data.tag.slice(0, 80) : 'packieai-alert';
  const target = safeDashboardUrl(data.url);
  event.waitUntil(
    self.registration.showNotification(title, {
      body: body,
      icon: '/dashboard/icon-192.png',
      badge: '/dashboard/icon-192.png',
      tag: tag,
      renotify: false,
      requireInteraction: false,
      data: { url: target },
    })
  );
});

self.addEventListener('pushsubscriptionchange', (event) => {
  // The browser rotated or expired the push subscription. Do not silently register a new
  // device: tell an open dashboard so the signed-in operator can re-enable notifications.
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
      list.forEach((client) => {
        try { client.postMessage({ type: 'push-subscription-changed' }); } catch (e) {}
      });
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = safeDashboardUrl((event.notification.data || {}).url);
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
      for (const client of list) {
        if (client.url.includes('/dashboard')) {
          return client.focus().then((focused) => {
            if (focused && 'navigate' in focused && !focused.url.endsWith(target)) {
              return focused.navigate(target).catch(() => focused);
            }
            return focused;
          });
        }
      }
      return self.clients.openWindow(target);
    })
  );
});
