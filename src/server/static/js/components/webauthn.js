"use strict";

function decodeBase64URL(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = window.atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes.buffer;
}

function encodeBase64URL(value) {
  const bytes = new Uint8Array(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return window.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function webAuthnPublicKey(options) {
  const publicKey = { ...(options.publicKey || options) };
  publicKey.challenge = decodeBase64URL(publicKey.challenge);
  if (publicKey.user && typeof publicKey.user.id === "string") {
    publicKey.user = { ...publicKey.user, id: decodeBase64URL(publicKey.user.id) };
  }
  for (const key of ["allowCredentials", "excludeCredentials"]) {
    if (Array.isArray(publicKey[key])) {
      publicKey[key] = publicKey[key].map((credential) => ({
        ...credential,
        id: decodeBase64URL(credential.id)
      }));
    }
  }
  return publicKey;
}

function serializeCredential(credential) {
  const response = credential.response;
  const result = {
    id: credential.id,
    rawId: encodeBase64URL(credential.rawId),
    type: credential.type,
    response: { clientDataJSON: encodeBase64URL(response.clientDataJSON) },
    clientExtensionResults: credential.getClientExtensionResults()
  };
  if (response.attestationObject) {
    result.response.attestationObject = encodeBase64URL(response.attestationObject);
    if (typeof response.getTransports === "function") result.response.transports = response.getTransports();
  } else {
    result.response.authenticatorData = encodeBase64URL(response.authenticatorData);
    result.response.signature = encodeBase64URL(response.signature);
    if (response.userHandle) result.response.userHandle = encodeBase64URL(response.userHandle);
  }
  if (credential.authenticatorAttachment) result.authenticatorAttachment = credential.authenticatorAttachment;
  return result;
}

async function postJSON(url, body, csrf, messages = {}) {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-CSRF-Token": csrf
    },
    credentials: "same-origin",
    body: JSON.stringify(body)
  });
  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error(messages.passkeyErrorUnreadable || "");
  }
  if (!response.ok || result.ok === false || result.success === false) {
    throw new Error(result.error?.message || result.message || messages.passkeyErrorFailed || "");
  }
  return result.data || result;
}

function setupPasskeyLogin(button) {
  const status = button.parentElement?.querySelector("[data-passkey-login-status]") || (() => {
    const node = document.createElement("p");
    node.dataset.passkeyLoginStatus = "";
    node.setAttribute("role", "status");
    node.setAttribute("aria-live", "polite");
    button.insertAdjacentElement("afterend", node);
    return node;
  })();
  if (!window.PublicKeyCredential || !navigator.credentials?.get) {
    button.disabled = true;
    status.textContent = button.dataset.passkeyLoginUnsupported || "";
    return;
  }
  button.addEventListener("click", async () => {
    const identifier = document.querySelector("#username")?.value.trim() || "";
    const partial = button.dataset.partial === "true";
    if (!partial && !identifier) {
      status.textContent = button.dataset.passkeyLoginIdentifierRequired || "";
      document.querySelector("#username")?.focus();
      return;
    }
    button.disabled = true;
    status.textContent = button.dataset.passkeyWaitingForAuthenticator || "";
    try {
      const begin = await postJSON(button.dataset.challengeUrl, {
        ...(partial ? {} : { identifier }),
        csrf_token: button.dataset.csrf
      }, button.dataset.csrf, button.dataset);
      const credential = await navigator.credentials.get({ publicKey: webAuthnPublicKey(begin.request) });
      if (!credential) throw new Error(button.dataset.passkeyLoginCancelled || "");
      const result = await postJSON(button.dataset.verifyUrl, {
        ceremony_id: begin.ceremony_id,
        credential: serializeCredential(credential),
        csrf_token: button.dataset.csrf,
        redirect: button.dataset.redirect || ""
      }, button.dataset.csrf, button.dataset);
      window.location.assign(result.redirect || "/users");
    } catch (error) {
      status.textContent = error?.name === "NotAllowedError"
        ? button.dataset.passkeyLoginCancelled || ""
        : error instanceof Error ? error.message : button.dataset.passkeyLoginFailed || "";
    } finally {
      button.disabled = false;
    }
  });
}

async function beginPasskeyReauthentication(form) {
  const response = await fetch(form.dataset.challengeUrl, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-CSRF-Token": form.dataset.csrf
    },
    credentials: "same-origin",
    body: "{}"
  });
  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error(form.dataset.jsUnreadable);
  }
  if (!response.ok || result.ok === false || result.success === false) {
    throw new Error(form.dataset.jsStartFailed);
  }
  const ceremony = result.data || result;
  const challengeID = ceremony.challenge_id || ceremony.ceremony_id;
  const publicKey = ceremony.public_key || ceremony.request;
  if (!challengeID || !publicKey) throw new Error(form.dataset.jsStartFailed);
  const credential = await navigator.credentials.get({ publicKey: webAuthnPublicKey(publicKey) });
  if (!credential) throw new Error(form.dataset.jsCancelled);
  form.elements.ceremony_id.value = challengeID;
  form.elements.credential.value = JSON.stringify(serializeCredential(credential));
}

function setUserPrivacyReauthField(form, name, value) {
  const field = form.elements.namedItem(name);
  if (field instanceof HTMLSelectElement && name === "second_factor_type" && !Array.from(field.options).some((option) => option.value === value)) {
    field.disabled = true;
    const hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = name;
    hidden.value = value;
    form.append(hidden);
    return;
  }
  if (field) {
    field.value = value;
    return;
  }
  const hidden = document.createElement("input");
  hidden.type = "hidden";
  hidden.name = name;
  hidden.value = value;
  form.append(hidden);
}

function setupUserPrivacyPasskeyForms() {
  document.querySelectorAll("form[data-user-privacy-form]").forEach((form) => {
    const button = form.querySelector("[data-user-privacy-passkey]");
    const status = form.querySelector("[data-user-privacy-passkey-status]");
    if (!button || !status) return;
    status.setAttribute("role", "status");
    status.setAttribute("aria-live", "polite");
    if (!window.PublicKeyCredential || !navigator.credentials?.get) {
      button.disabled = true;
      status.textContent = form.dataset.jsUnsupported || "";
      return;
    }
    button.addEventListener("click", async () => {
      if (!form.reportValidity()) return;
      button.disabled = true;
      status.textContent = form.dataset.jsWaiting || "";
      try {
        const ceremony = await postJSON(
          form.dataset.challengeUrl,
          {},
          form.dataset.csrf,
          { passkeyErrorUnreadable: form.dataset.jsUnreadable, passkeyErrorFailed: form.dataset.jsStartFailed }
        );
        const credential = await navigator.credentials.get({ publicKey: assertionOptions(ceremony.public_key) });
        if (!credential) throw new DOMException("Passkey request was cancelled", "NotAllowedError");
        setUserPrivacyReauthField(form, "second_factor_type", "passkey");
        setUserPrivacyReauthField(form, "second_factor_proof", JSON.stringify(serializeCredential(credential)));
        setUserPrivacyReauthField(form, "challenge_id", ceremony.challenge_id);
        status.textContent = form.dataset.jsConfirmed || "";
        form.requestSubmit();
      } catch (error) {
        status.textContent = error?.name === "NotAllowedError"
          ? form.dataset.jsCancelled || ""
          : error?.message === form.dataset.jsUnreadable
            ? form.dataset.jsUnreadable || ""
            : form.dataset.jsFailed || "";
      } finally {
        button.disabled = false;
      }
    });
  });
}

function setupEmailPasskeyForms() {
  document.querySelectorAll("[data-email-account-form]").forEach((form) => {
    const button = form.querySelector("[data-email-passkey]");
    const status = form.querySelector("[data-email-passkey-status]");
    if (!button || !status) return;
    if (!window.PublicKeyCredential || !navigator.credentials?.get) {
      button.disabled = true;
      status.textContent = form.dataset.jsUnsupported;
      return;
    }
    button.addEventListener("click", async () => {
      button.disabled = true;
      status.textContent = form.dataset.jsWaiting;
      try {
        await beginPasskeyReauthentication(form);
        status.textContent = form.dataset.jsConfirmed;
        form.requestSubmit();
      } catch (error) {
        status.textContent = error instanceof Error ? error.message : form.dataset.jsFailed;
      } finally {
        button.disabled = false;
      }
    });
  });
}



document.querySelectorAll("[data-passkey-login]").forEach(setupPasskeyLogin);
setupUserPrivacyPasskeyForms();
setupEmailPasskeyForms();
