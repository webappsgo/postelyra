"use strict";

const OFFLINE_RECOVERY_WATCHDOG_MS = 10000;
const OFFLINE_RECOVERY_KEY = "postelyra_recovered";
let recoveryTimer = 0;

function renderRecoveryPanel() {
  const template = document.getElementById("offline-recovery-template");
  if (!template) return;
  const panel = template.content.cloneNode(true);
  const reload = panel.querySelector("[data-offline-reload]");
  if (reload) reload.href = window.location.href;
  document.title = template.dataset.title || document.title;
  document.body.replaceChildren(panel);
}

async function clearBrowserCachesAndReload() {
  const tasks = [];
  if ("serviceWorker" in navigator) {
    tasks.push(navigator.serviceWorker.getRegistrations()
      .then((registrations) => Promise.all(registrations.map((registration) => registration.unregister()))));
  }
  if ("caches" in window) {
    tasks.push(caches.keys().then((keys) => Promise.all(keys.map((key) => caches.delete(key)))));
  }
  const cleanup = Promise.allSettled(tasks);
  await Promise.race([cleanup, new Promise((resolve) => window.setTimeout(resolve, 5000))]);
  window.location.reload();
}

function startBootWatchdog() {
  recoveryTimer = window.setTimeout(() => {
    if (readSessionValue(OFFLINE_RECOVERY_KEY)) {
      renderRecoveryPanel();
      return;
    }
    writeSessionValue(OFFLINE_RECOVERY_KEY, "boot");
    clearBrowserCachesAndReload().catch(() => window.location.reload());
  }, OFFLINE_RECOVERY_WATCHDOG_MS);
  const clear = () => {
    window.clearTimeout(recoveryTimer);
    if (readSessionValue(OFFLINE_RECOVERY_KEY) === "boot") removeSessionValue(OFFLINE_RECOVERY_KEY);
  };
  if (document.readyState === "complete") {
    clear();
  } else {
    window.addEventListener("load", clear, { once: true });
  }
}

startBootWatchdog();
