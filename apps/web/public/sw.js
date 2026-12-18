// SOCMind AI Service Worker — caches ONLY public static app shell assets.
// Private API responses under /api/v1/* are NEVER cached.
const CACHE_NAME = "socmind-shell-v1";
const PUBLIC_SHELL = ["/manifest.webmanifest", "/icon.svg", "/samples/demo.csv"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PUBLIC_SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.pathname.startsWith("/api/") || event.request.method !== "GET") {
    return; // Never cache private API calls or mutations
  }
  if (PUBLIC_SHELL.includes(url.pathname)) {
    event.respondWith(
      caches.match(event.request).then((cached) => cached || fetch(event.request))
    );
  }
});
