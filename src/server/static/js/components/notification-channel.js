"use strict";

function setupNotificationSocket() {
  const notificationLink = document.querySelector("[data-notification-link][data-notification-ws]");
  if (!notificationLink || !("WebSocket" in window)) return;
  const socketURL = new URL(notificationLink.dataset.notificationWs, window.location.href);
  socketURL.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  let reconnectAttempt = 0;
  let reconnectTimer;

  function updateNotificationBadge(value) {
    const count = Number.isSafeInteger(value) && value > 0 ? value : 0;
    let badge = notificationLink.querySelector("[data-notification-count]");
    notificationLink.setAttribute("aria-label", notificationLink.dataset.notificationLabel);
    if (count === 0) {
      badge?.remove();
      return;
    }
    if (!badge) {
      badge = document.createElement("span");
      badge.className = "notification-badge";
      badge.dataset.notificationCount = "";
      notificationLink.append(" ", badge);
    }
    badge.textContent = count > 9 ? "9+" : String(count);
  }

  function connectNotificationSocket() {
    const socket = new WebSocket(socketURL);
    socket.addEventListener("open", () => {
      reconnectAttempt = 0;
      window.clearReconnectBanner?.();
    });
    socket.addEventListener("message", (event) => {
      let frame;
      try {
        frame = JSON.parse(event.data);
      } catch {
        return;
      }
      if (frame.type === "snapshot" || frame.type === "badge") updateNotificationBadge(frame.unread_count);
      if (frame.type === "notification" && frame.notification) {
        updateNotificationBadge(frame.unread_count);
        const type = frame.notification.type === "security" ? "warning" : frame.notification.type;
        const message = [frame.notification.title, frame.notification.message].filter(Boolean).join(": ");
        window.showToast?.(message, type);
      }
    });
    socket.addEventListener("close", () => {
      if (navigator.onLine) window.showReconnectBanner?.();
      const baseDelay = Math.min(30000, 1000 * 2 ** reconnectAttempt);
      const jitteredDelay = baseDelay * (0.8 + Math.random() * 0.4);
      reconnectAttempt = Math.min(reconnectAttempt + 1, 5);
      reconnectTimer = window.setTimeout(connectNotificationSocket, jitteredDelay);
    });
  }

  connectNotificationSocket();
  window.addEventListener("pagehide", () => window.clearTimeout(reconnectTimer), { once: true });
}

setupNotificationSocket();
