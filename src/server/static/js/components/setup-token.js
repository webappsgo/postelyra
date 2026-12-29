"use strict";

function setupTokenVerification() {
  const form = document.querySelector("[data-setup-form]");
  const tokenField = document.querySelector("#setup_token");
  const tokenStatus = document.querySelector("#setup-token-status");
  if (!form || !tokenField || !tokenStatus) return;
  let requestID = 0;
  let timerID;
  let requestController;
  tokenField.addEventListener("input", () => {
    const token = tokenField.value.trim();
    const currentRequest = ++requestID;
    window.clearTimeout(timerID);
    if (requestController) requestController.abort();
    tokenStatus.textContent = "";
    if (!/^[a-fA-F0-9]{32}$/.test(token)) return;
    timerID = window.setTimeout(async () => {
      requestController = new AbortController();
      try {
        const response = await fetch(form.dataset.verifyUrl, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json", Authorization: `Bearer ${token}` },
          body: new URLSearchParams(),
          credentials: "same-origin",
          signal: requestController.signal
        });
        const result = await response.json();
        if (currentRequest === requestID) tokenStatus.textContent = result.success ? form.dataset.tokenVerified : form.dataset.tokenInvalid;
      } catch {
        if (currentRequest === requestID) tokenStatus.textContent = form.dataset.tokenUnavailable;
      }
    }, 350);
  });
}

setupTokenVerification();
