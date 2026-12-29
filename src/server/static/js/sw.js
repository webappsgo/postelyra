"use strict";

const CACHE_VERSION = "__ASSET_STAMP__";
const CACHE_PREFIX = "postelyra-cache-";
const CACHE_NAME = CACHE_PREFIX + CACHE_VERSION;
const STRINGS_CACHE = "postelyra-offline-strings";
const NAV_TIMEOUT_MS = 8000;
const ASSET_URLS = [
  "/static/css/common.css",
  "/static/css/components.css",
  "/static/css/public.css",
  "/static/css/admin.css",
  "/static/js/app.js",
  "/static/icon.svg"
];
const PRECACHE_ASSETS = ASSET_URLS.map((path) => path + "?v=" + CACHE_VERSION);
const DEFAULT_STRINGS = {
  lang: "en",
  dir: "ltr",
  title: "Offline",
  heading: "You are offline",
  message: "This page could not be loaded and no cached copy is available. Check your connection and try again.",
  reload: "Reload"
};

function response(status, text, contentType) {
  return new Response(text, {
    status,
    headers: { "Content-Type": contentType || "text/plain; charset=utf-8" }
  });
}

function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("navigation timeout")), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      }
    );
  });
}

async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(fetch(request), NAV_TIMEOUT_MS);
  } catch (error) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw error;
    return withTimeout(fetch(request), remaining);
  }
}

const VARIANT_KEY = "/__offline/current-variant";
const validVariant = (value) => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);
const offlineKey = (variant, url) => new Request(`/__offline/${variant}${url.pathname}${url.search}`);

async function currentVariant(cache) {
  const stored = await cache.match(VARIANT_KEY);
  return stored ? stored.text() : "";
}

async function deleteOfflineCopies(cache, url) {
  const wanted = url.pathname + url.search;
  for (const key of await cache.keys()) {
    const path = new URL(key.url).pathname + new URL(key.url).search;
    if (!path.startsWith("/__offline/")) continue;
    const rest = path.slice("/__offline/".length);
    const slash = rest.indexOf("/");
    if (slash > 0 && rest.slice(slash) === wanted) await cache.delete(key);
  }
}

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;"
  })[character]);
}

async function offlineFallbackResponse() {
  let strings = DEFAULT_STRINGS;
  try {
    const cache = await caches.open(STRINGS_CACHE);
    const stored = await cache.match("/offline-strings.json");
    if (stored) strings = Object.assign({}, DEFAULT_STRINGS, await stored.json());
  } catch {
    strings = DEFAULT_STRINGS;
  }
  const body = "<!doctype html><html lang=\"" + escapeHTML(strings.lang) + "\" dir=\"" + escapeHTML(strings.dir)
    + "\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    + "<title>" + escapeHTML(strings.title) + "</title></head><body><main><h1>"
    + escapeHTML(strings.heading) + "</h1><p>" + escapeHTML(strings.message) + "</p></main></body></html>";
  return response(503, body, "text/html; charset=utf-8");
}

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_ASSETS)));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(caches.keys().catch(() => [])
    .then((keys) => Promise.all(keys
      .filter((key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME)
      .map((key) => caches.delete(key))))
    .catch(() => undefined)
    .then(() => self.clients.claim()));
});

self.addEventListener("message", (event) => {
  const message = event.data || {};
  if (message.type === "SKIP_WAITING") {
    self.skipWaiting();
    return;
  }
  if (message.type === "OFFLINE_VARIANT" && validVariant(String(message.variant || ""))) {
    event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(VARIANT_KEY, new Response(message.variant))));
  }
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname === "/sw.js") return;

  if (request.mode === "navigate") {
    event.respondWith(
      fetchNavigation(request)
        .then((live) => {
          const variant = live.headers.get("X-Offline-Variant") || "";
          if (live.ok && !live.redirected && live.headers.get("X-Offline-Cache") === "public" && validVariant(variant)) {
            const clone = live.clone();
            event.waitUntil(caches.open(CACHE_NAME)
              .then((cache) => cache.put(offlineKey(variant, url), clone))
              .catch(() => undefined));
          } else {
            event.waitUntil(caches.open(CACHE_NAME)
              .then((cache) => deleteOfflineCopies(cache, url))
              .catch(() => undefined));
          }
          return live;
        })
        .catch(async () => {
          const cache = await caches.open(CACHE_NAME);
          const variant = await currentVariant(cache);
          return (variant && await cache.match(offlineKey(variant, url))) || await offlineFallbackResponse();
        })
        .catch(() => offlineFallbackResponse())
    );
    return;
  }

  const generatedStylesheet = /^\/static\/css\/(runtime|swagger-theme|graphql-theme)\.css$/.test(url.pathname);
  const generatedStamp = url.searchParams.get("v") || "";
  if (generatedStylesheet && generatedStamp.startsWith(CACHE_VERSION + "-")) {
    event.respondWith((async () => {
      let cache = null;
      try {
        cache = await caches.open(CACHE_NAME);
      } catch {
        cache = null;
      }
      try {
        const live = await fetch(request);
        if (cache && live.ok && !live.redirected) {
          try {
            await cache.put(request, live.clone());
          } catch {
            // A cache quota failure must not hide a valid generated stylesheet.
          }
        }
        return live;
      } catch {
        if (cache) {
          try {
            const cached = await cache.match(request);
            if (cached) return cached;
          } catch {
            // Fall through to a real offline response.
          }
        }
        return response(504, "The requested stylesheet is unavailable offline.");
      }
    })().catch(() => response(504, "The requested stylesheet is unavailable offline.")));
    return;
  }

  if (url.pathname.startsWith("/static/") && url.searchParams.get("v") === CACHE_VERSION) {
    event.respondWith((async () => {
      let cache = null;
      try {
        cache = await caches.open(CACHE_NAME);
        const cached = await cache.match(request);
        if (cached) return cached;
      } catch {
        cache = null;
      }
      try {
        const live = await fetch(request);
        if (cache && live.ok && !live.redirected) {
          try {
            await cache.put(request, live.clone());
          } catch {
            // A cache quota failure must not hide a valid resource response.
          }
        }
        return live;
      } catch {
        return response(504, "The requested resource is unavailable offline.");
      }
    })().catch(() => response(504, "The requested resource is unavailable offline.")));
  }
});
