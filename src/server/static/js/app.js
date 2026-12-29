"use strict";

const TOAST_DURATIONS = {
  success: readToastDuration("--toast-duration", 3),
  info: readToastDuration("--toast-duration", 3),
  warning: readToastDuration("--toast-duration-warning", 5),
  error: 0
};

const toastTimers = new Map();
let toastSequence = 0;

function readToastDuration(name, fallback) {
	const container = document.getElementById("toast-container");
	const attribute = name === "--toast-duration-warning" ? "toastWarningDuration" : "toastDuration";
	const value = Number.parseFloat(container?.dataset[attribute] || "");
	return Number.isFinite(value) && value >= 0 ? value * 1000 : fallback * 1000;
}

function showToast(message, type = "info") {
  const kind = ["success", "info", "warning", "error"].includes(type) ? type : "info";
  const container = document.getElementById("toast-container");
  if (!container) return "";
  const toast = document.createElement("div");
  const id = `toast-${Date.now()}-${toastSequence++}`;
  toast.id = id;
  toast.className = `toast toast-${kind}`;
  toast.setAttribute("role", "alert");
  toast.setAttribute("aria-live", "polite");
  const icon = document.createElement("span");
  icon.className = "toast-icon";
  icon.setAttribute("aria-hidden", "true");
  icon.textContent = { success: "✓", error: "✗", warning: "⚠", info: "ℹ" }[kind];
  const text = document.createElement("span");
  text.className = "toast-message";
  text.textContent = message;
  const close = document.createElement("button");
  close.className = "toast-close";
  close.type = "button";
  close.setAttribute("aria-label", container.dataset.dismissLabel || "Close");
  close.textContent = "×";
  close.addEventListener("click", () => dismissToast(id));
  const progress = document.createElement("div");
  progress.className = "toast-progress";
  toast.append(icon, text, close, progress);
  container.prepend(toast);
  const duration = TOAST_DURATIONS[kind];
  if (duration > 0) {
    const timer = { remaining: duration, started: performance.now(), timeout: 0 };
    const resume = () => {
      timer.started = performance.now();
      timer.timeout = window.setTimeout(() => dismissToast(id), timer.remaining);
    };
    toast.addEventListener("mouseenter", () => {
      window.clearTimeout(timer.timeout);
      timer.remaining = Math.max(0, timer.remaining - (performance.now() - timer.started));
    });
    toast.addEventListener("mouseleave", () => {
      resume();
    });
    toastTimers.set(id, timer);
    resume();
  }
  return id;
}

function dismissToast(id) {
  const toast = document.getElementById(id);
  if (!toast) return;
  const timer = toastTimers.get(id);
  if (timer) window.clearTimeout(timer.timeout);
  toastTimers.delete(id);
  toast.classList.add("toast-removing");
  toast.addEventListener("transitionend", () => toast.remove(), { once: true });
  window.setTimeout(() => toast.remove(), 400);
}

function dismissAllToasts() {
  document.querySelectorAll("#toast-container .toast").forEach((toast) => dismissToast(toast.id));
}

const RECOVERY_KEY = "postelyra_recovered";
const REQUEST_TIMEOUT_MS = 30000;
let reconnectBanner = null;
let updateBanner = null;
let acceptedUpdate = false;
let updateReloaded = false;
let updateReloadTimer = 0;
let activeRegistration = null;

function readSessionValue(key) {
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeSessionValue(key, value) {
  try {
    sessionStorage.setItem(key, value);
  } catch {
    // Recovery still works through the browser's native reload path.
  }
}

function removeSessionValue(key) {
  try {
    sessionStorage.removeItem(key);
  } catch {
    // No session storage is needed for normal page rendering.
  }
}

function translatedPageStrings() {
  const root = document.documentElement;
  const config = document.getElementById("toast-container");
  return {
    lang: root.lang || "en",
    dir: root.dir || "ltr",
    title: config?.dataset.offlineTitle || "Offline",
    heading: config?.dataset.offlineHeading || "You are offline",
    message: config?.dataset.offlineMessage || "This page could not be loaded and no cached copy is available. Check your connection and try again.",
    reload: config?.dataset.offlineReload || "Reload"
  };
}

function postOfflineVariant(worker) {
  if (!worker || !navigator.onLine) return;
  const variant = document.querySelector('meta[name="offline-variant"]')?.content || "";
  if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(variant)) return;
  worker.postMessage({ type: "OFFLINE_VARIANT", variant });
}

function storeOfflineStrings() {
  const strings = translatedPageStrings();
  writeSessionValue("postelyra_offline_strings", JSON.stringify(strings));
  if (!navigator.onLine || !("caches" in window)) return;
  caches.open("postelyra-offline-strings")
    .then((cache) => cache.put("/offline-strings.json", new Response(JSON.stringify(strings), {
      headers: { "Content-Type": "application/json" }
    })))
    .catch(() => undefined);
}

function dirtyFormsExist() {
  return document.querySelector('form[data-postelyra-dirty="true"]') !== null;
}

function pageMessage(name, fallback) {
  return document.getElementById("toast-container")?.dataset[name] || fallback;
}

function removeBanner(banner) {
  if (banner && banner.isConnected) banner.remove();
}

function showReconnectBanner() {
  if (reconnectBanner || !document.body) return;
  reconnectBanner = document.createElement("div");
  reconnectBanner.setAttribute("role", "status");
  reconnectBanner.setAttribute("aria-live", "polite");
  reconnectBanner.textContent = pageMessage("reconnecting", "Reconnecting to the server…");
  document.body.prepend(reconnectBanner);
}

function clearReconnectBanner() {
  removeBanner(reconnectBanner);
  reconnectBanner = null;
}

function markFormsDirty() {
  document.addEventListener("input", (event) => {
    const form = event.target.closest("form");
    if (form) form.dataset.postelyraDirty = "true";
  });
  document.addEventListener("change", (event) => {
    const form = event.target.closest("form");
    if (form) form.dataset.postelyraDirty = "true";
  });
  document.addEventListener("submit", (event) => {
    const form = event.target.closest("form");
    if (form) delete form.dataset.postelyraDirty;
  });
}

function reloadUpdatedPage() {
  if (updateReloaded) return;
  updateReloaded = true;
  window.location.reload();
}

function requestAcceptedUpdate() {
  if (acceptedUpdate) return;
  acceptedUpdate = true;
  if (updateBanner) {
    const button = updateBanner.querySelector("button");
    if (button) button.disabled = true;
  }
  if (activeRegistration && activeRegistration.waiting) {
    activeRegistration.waiting.postMessage({ type: "SKIP_WAITING" });
  }
  updateReloadTimer = window.setTimeout(reloadUpdatedPage, 5000);
}

function showUpdatePrompt() {
  if (updateBanner || !document.body) return;
  const dock = document.querySelector(".banner-dock");
  if (!dock) return;
  updateBanner = document.createElement("div");
  updateBanner.className = "site-banner site-banner-info";
  updateBanner.setAttribute("role", "status");
  updateBanner.setAttribute("aria-live", "polite");
  const message = document.createElement("span");
  message.className = "site-banner-text";
  message.textContent = dock.dataset.updateAvailable;
  const button = document.createElement("button");
  button.className = "btn btn-primary btn-sm";
  button.type = "button";
  button.textContent = dock.dataset.updateNow;
  button.addEventListener("click", async () => {
    if (dirtyFormsExist() && !(await confirmUpdateDialog())) return;
    requestAcceptedUpdate();
  });
  const later = document.createElement("button");
  later.className = "btn btn-secondary btn-sm";
  later.type = "button";
  later.textContent = dock.dataset.updateLater;
  later.addEventListener("click", () => removeBanner(updateBanner));
  updateBanner.append(message, button, later);
  dock.append(updateBanner);
}

function confirmUpdateDialog() {
  return new Promise((resolve) => {
    const dialog = document.createElement("dialog");
    dialog.className = "site-confirm-dialog";
    dialog.setAttribute("aria-label", pageMessage("updateUnsaved", "Reloading may discard unsaved changes. Continue?"));
    const message = document.createElement("p");
    message.textContent = pageMessage("updateUnsaved", "Reloading may discard unsaved changes. Continue?");
    const form = document.createElement("form");
    form.method = "dialog";
    form.className = "cluster site-confirm-dialog-actions";
    const cancel = document.createElement("button");
    cancel.className = "btn btn-secondary";
    cancel.value = "cancel";
    cancel.textContent = pageMessage("updateLater", "Later");
    const confirm = document.createElement("button");
    confirm.className = "btn btn-primary";
    confirm.value = "confirm";
    confirm.textContent = pageMessage("updateReload", "Update now");
    form.append(cancel, confirm);
    dialog.append(message, form);
    dialog.addEventListener("close", () => {
      resolve(dialog.returnValue === "confirm");
      dialog.remove();
    }, { once: true });
    document.body.append(dialog);
    dialog.showModal();
    cancel.focus();
  });
}

function handleBuildStamp(buildStamp) {
  const current = document.getElementById("toast-container")?.dataset.buildStamp || "";
  if (!buildStamp || !current || buildStamp === current) return;
  if (dirtyFormsExist()) {
    showUpdatePrompt();
    return;
  }
  if (!readSessionValue(RECOVERY_KEY)) {
    writeSessionValue(RECOVERY_KEY, current);
    window.location.reload();
  }
}

let deferredInstallPrompt = null;
const installAction = document.querySelector("[data-install-action]");

function isInstalledPWA() {
  return window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
}

if (installAction && !isInstalledPWA()) {
  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    deferredInstallPrompt = event;
    installAction.hidden = false;
  });

  installAction.addEventListener("click", async () => {
    if (!deferredInstallPrompt) return;
    const prompt = deferredInstallPrompt;
    deferredInstallPrompt = null;
    installAction.hidden = true;
    await prompt.prompt();
    await prompt.userChoice;
  });

  window.addEventListener("appinstalled", () => {
    deferredInstallPrompt = null;
    installAction.hidden = true;
  });
}

function setupServiceWorkerUpdates(registration) {
  activeRegistration = registration;
  const waitingUpdate = () => {
    if (navigator.serviceWorker.controller) showUpdatePrompt();
  };
  if (registration.waiting) waitingUpdate();
  window.setInterval(() => {
    if (document.visibilityState === "visible") registration.update().catch(() => undefined);
  }, 60 * 60 * 1000);
  registration.addEventListener("updatefound", () => {
    const installing = registration.installing;
    if (!installing) return;
    installing.addEventListener("statechange", () => {
      if (installing.state === "installed" && navigator.serviceWorker.controller) waitingUpdate();
    });
  });
}

function retryAfterDelay(response, attempt) {
  const retryAfter = response && response.headers.get("Retry-After");
  if (retryAfter) {
    const seconds = Number(retryAfter);
    const dateDelay = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(retryAfter) - Date.now();
    if (Number.isFinite(dateDelay) && dateDelay >= 0) return Math.min(30000, dateDelay);
  }
  const base = Math.min(30000, 1000 * (2 ** Math.min(attempt, 5)));
  return Math.round(base * (0.8 + Math.random() * 0.4));
}

function waitForRetry(milliseconds) {
  return new Promise((resolve) => window.setTimeout(resolve, milliseconds));
}

function installTimedFetch() {
  if (typeof window.fetch !== "function" || typeof AbortController !== "function") return;
  const nativeFetch = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const requestMethod = String(init.method || (input instanceof Request ? input.method : "GET")).toUpperCase();
    const safeToRetry = requestMethod === "GET" || requestMethod === "HEAD";
    const externalSignal = init.signal || (input instanceof Request ? input.signal : null);
    let attempt = 0;
    for (;;) {
      if (externalSignal && externalSignal.aborted) throw externalSignal.reason || new DOMException("Request aborted", "AbortError");
      const controller = new AbortController();
      const abortFromCaller = () => controller.abort(externalSignal.reason || new DOMException("Request aborted", "AbortError"));
      if (externalSignal) externalSignal.addEventListener("abort", abortFromCaller, { once: true });
      const timeout = window.setTimeout(() => controller.abort(new DOMException("Request timed out", "TimeoutError")), REQUEST_TIMEOUT_MS);
      try {
        const response = await nativeFetch(input, { ...init, signal: controller.signal });
        handleBuildStamp(response.headers.get("X-Build"));
        if (response.ok) clearReconnectBanner();
        if (response.status === 503 && safeToRetry) {
          showReconnectBanner();
          await waitForRetry(retryAfterDelay(response, attempt++));
          continue;
        }
        if (response.status >= 500) showReconnectBanner();
        return response;
      } catch (error) {
        if (externalSignal && externalSignal.aborted) throw error;
        showReconnectBanner();
        if (!safeToRetry) throw error;
        await waitForRetry(retryAfterDelay(null, attempt++));
      } finally {
        window.clearTimeout(timeout);
        if (externalSignal) externalSignal.removeEventListener("abort", abortFromCaller);
      }
    }
  };
}

function setupCopyButtons() {
  document.querySelectorAll("[data-js-copy]").forEach((button) => {
    let copiedTimer = 0;
    button.addEventListener("click", async () => {
      const visibleValue = button.parentElement.querySelector(".copy-value");
      const text = button.dataset.copy !== undefined ? button.dataset.copy : visibleValue?.textContent || "";
      const status = button.parentElement.querySelector("[data-copy-status]") || button.querySelector(".copy-text");
      const icon = button.querySelector(".copy-icon");
      if (!text.trim() || (!status && !icon)) return;
      button.classList.remove("is-copied");
      window.clearTimeout(copiedTimer);
      try {
        await navigator.clipboard.writeText(text.trim());
        if (icon) {
          icon.dataset.originalContent = icon.textContent;
          icon.textContent = "✓";
        }
        if (status?.classList.contains("copy-text")) {
          status.dataset.originalContent = status.textContent;
          status.textContent = button.dataset.copiedLabel;
          status.setAttribute("aria-live", "polite");
        } else if (status) {
          status.textContent = `✓ ${button.dataset.copiedLabel}`;
        } else {
          button.setAttribute("aria-live", "polite");
        }
        button.classList.add("is-copied");
        copiedTimer = window.setTimeout(() => {
          if (icon?.dataset.originalContent !== undefined) {
            icon.textContent = icon.dataset.originalContent;
            delete icon.dataset.originalContent;
          }
          if (status?.dataset.originalContent !== undefined) {
            status.textContent = status.dataset.originalContent;
            delete status.dataset.originalContent;
          } else if (status) {
            status.textContent = "";
          }
          button.classList.remove("is-copied");
        }, 2000);
      } catch {
        if (status) status.textContent = button.dataset.copyFailure;
      }
    });
  });
}

function setupCookieConsent() {
  document.querySelectorAll("#cookie-consent form").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        const response = await fetch(form.action, {
          method: "POST",
          body: new FormData(form),
          credentials: "same-origin"
        });
        if (!response.ok) throw new Error("Consent could not be saved");
        form.closest(".cookie-banner")?.remove();
      } catch {
        setSubmitBusy(form, false);
        form.submit();
      } finally {
        setSubmitBusy(form, false);
      }
    });
  });

  document.querySelectorAll("[data-js-cookie-preferences]").forEach((link) => {
    link.addEventListener("click", (event) => {
      const dialog = document.getElementById("cookie-preferences-modal");
      if (!dialog || typeof dialog.showModal !== "function") return;
      event.preventDefault();
      dialog.showModal();
    });
  });
}

function setupJSActionButtons() {
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-js-action]");
    if (!button) return;

    switch (button.dataset.jsAction) {
      case "back":
        window.history.back();
        break;
      case "forward":
        window.history.forward();
        break;
      case "reload":
        window.location.reload();
        break;
      case "print":
        window.print();
        break;
      case "select-all": {
        const field = document.getElementById(button.dataset.target);
        if (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) field.select();
        break;
      }
      default:
        break;
    }
  });
}

function initializePageEnhancements() {
  setupNativeSubmitButtonState();
  setupSmartPublicNavigation();
  setupCopyButtons();
  setupCookieConsent();
  setupJSActionButtons();
}

function setupNativeSubmitButtonState() {
  document.addEventListener("submit", (event) => {
    if (!(event.target instanceof HTMLFormElement)) return;
    const form = event.target;
    if (form.method === "dialog") return;
    if (form.dataset.submitting === "true") {
      event.preventDefault();
      return;
    }
    setSubmitBusy(form, true, event.submitter);
  });

  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return;
    document.querySelectorAll('form[data-submitting="true"]').forEach((form) => setSubmitBusy(form, false));
  });
}

function setSubmitBusy(form, busy, submitter) {
  if (!(form instanceof HTMLFormElement)) return;
  const controls = Array.from(form.elements).filter((element) => element.type === "submit");
  if (submitter && !controls.includes(submitter)) controls.push(submitter);
  controls.forEach((control) => {
    if (busy) {
      const width = control.getBoundingClientRect().width;
      if (width > 0) control.style.setProperty("--button-stable-width", `${width}px`);
      if (control.dataset.idleText === undefined) {
        control.dataset.idleText = control instanceof HTMLInputElement ? control.value : control.textContent;
      }
      if (control === submitter && control instanceof HTMLInputElement && control.name) {
        const submittedValue = document.createElement("input");
        submittedValue.type = "hidden";
        submittedValue.name = control.name;
        submittedValue.value = control.value;
        submittedValue.dataset.submitValue = "";
        control.after(submittedValue);
        control.dataset.submitName = control.name;
        control.removeAttribute("name");
      }
      control.setAttribute("aria-busy", "true");
      control.setAttribute("aria-disabled", "true");
      const actionText = String(control.dataset.idleText || "").trim().toLowerCase();
      const loadingText = control.dataset.loadingText || ({
        save: "Saving...",
        "save changes": "Saving...",
        search: "Searching...",
        submit: "Submitting...",
        create: "Creating...",
        delete: "Deleting...",
        send: "Sending...",
        login: "Logging in...",
        register: "Registering...",
        upload: "Uploading...",
        download: "Downloading..."
      })[actionText] || "Working...";
      control.dataset.loadingText = loadingText;
      if (control instanceof HTMLInputElement) control.value = loadingText;
      else control.textContent = loadingText;
      return;
    }
    control.removeAttribute("aria-busy");
    control.removeAttribute("aria-disabled");
    if (control.dataset.idleText !== undefined) {
      if (control instanceof HTMLInputElement) control.value = control.dataset.idleText;
      else control.textContent = control.dataset.idleText;
      delete control.dataset.idleText;
    }
    control.parentElement?.querySelectorAll("input[data-submit-value]").forEach((input) => input.remove());
    if (control.dataset.submitName !== undefined) {
      control.name = control.dataset.submitName;
      delete control.dataset.submitName;
    }
    control.style.removeProperty("--button-stable-width");
  });
  if (busy) form.dataset.submitting = "true";
  else delete form.dataset.submitting;
}

function setupSmartPublicNavigation() {
  const header = document.querySelector(".site-header");
  const links = header?.querySelector(".nav-links");
  if (!header || !links) return;

  const update = () => {
    const desktop = window.matchMedia("(min-width: 768px)").matches;
    if (!desktop) {
      document.documentElement.classList.remove("nav-collapsed");
      return;
    }
    const navigationItems = [...links.children];
    if (navigationItems.length < 2) {
      document.documentElement.classList.remove("nav-collapsed");
      return;
    }
    const navigationStyle = getComputedStyle(links);
    const linkGap = Number.parseFloat(navigationStyle.columnGap) || 0;
    const requiredLinks = navigationItems.reduce((total, item) => total + item.getBoundingClientRect().width, 0)
      + linkGap * Math.max(0, navigationItems.length - 1);
    document.documentElement.classList.toggle("nav-collapsed", requiredLinks > links.clientWidth);
  };

  update();
  window.addEventListener("resize", update, { passive: true });
  window.addEventListener("load", update, { once: true });
}

markFormsDirty();
installTimedFetch();
initializePageEnhancements();

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || form.action !== new URL("/server/announcements/dismiss", window.location.href).href) return;
  event.preventDefault();
  fetch(form.action, { method: "POST", body: new FormData(form), credentials: "same-origin", redirect: "follow" })
    .then((response) => {
      if (response.ok) form.closest("[data-announcement-id]")?.remove();
      else window.location.reload();
    })
    .catch(() => form.submit());
});

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (acceptedUpdate) {
      window.clearTimeout(updateReloadTimer);
      reloadUpdatedPage();
    }
  });
  window.addEventListener("load", () => {
    const updateOfflineState = () => {
      storeOfflineStrings();
      postOfflineVariant(navigator.serviceWorker.controller);
    };
    navigator.serviceWorker.addEventListener("controllerchange", updateOfflineState);
    updateOfflineState();
    navigator.serviceWorker.register("/sw.js", { scope: "/" })
      .then((registration) => {
        setupServiceWorkerUpdates(registration);
        storeOfflineStrings();
        postOfflineVariant(registration.active);
      })
      .catch((error) => console.warn("postelyra offline support could not be enabled", error));
  }, { once: true });
}

window.addEventListener("online", clearReconnectBanner);
window.addEventListener("offline", showReconnectBanner);

const currentPageBuild = document.getElementById("toast-container")?.dataset.buildStamp || "";
const previousRecovery = readSessionValue(RECOVERY_KEY);
if (previousRecovery && previousRecovery !== "boot" && previousRecovery !== currentPageBuild) {
  removeSessionValue(RECOVERY_KEY);
}
const pageBuildCookie = document.cookie.split(";").map((entry) => entry.trim()).find((entry) => entry.startsWith("postelyra_build="));
if (pageBuildCookie && currentPageBuild) {
  const cookieStamp = decodeURIComponent(pageBuildCookie.slice("postelyra_build=".length));
  if (cookieStamp !== currentPageBuild) handleBuildStamp(cookieStamp);
}
