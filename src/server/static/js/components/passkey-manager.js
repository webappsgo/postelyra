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

function statusFor(root) {
  let status = root.querySelector("[data-passkey-status]");
  if (!status) {
    status = document.createElement("p");
    status.dataset.passkeyStatus = "";
    status.setAttribute("role", "status");
    status.setAttribute("aria-live", "polite");
    root.append(status);
  }
  return status;
}

function showRecoveryKeys(root, keys, acknowledgmentID, csrf, ackURL) {
  if (!Array.isArray(keys) || keys.length === 0) return;
  const template = root.querySelector("template[data-passkey-recovery-template]");
  if (!template) return;
  const section = template.content.firstElementChild.cloneNode(true);
  const list = section.querySelector("[data-passkey-recovery-list]");
  const itemTemplate = template.content.querySelector("template[data-passkey-recovery-item]");
  for (const key of keys) {
    const item = itemTemplate.content.firstElementChild.cloneNode(true);
    item.querySelector("code").textContent = key;
    list.append(item);
  }
  const form = section.querySelector("form");
  form.action = ackURL;
  form.elements.csrf_token.value = csrf;
  form.elements.acknowledgement_id.value = acknowledgmentID;
  root.replaceChildren(section);
  statusFor(root);
}

function setupPasskeyManager(root) {
  const form = root.querySelector("[data-passkey-register]");
  if (!form) return;
  const status = statusFor(root);
  if (!window.PublicKeyCredential || !navigator.credentials?.create) {
    status.textContent = root.dataset.passkeyRegistrationUnsupported || "";
    form.querySelector("button[type=submit]")?.setAttribute("disabled", "disabled");
    return;
  }
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const password = form.elements.current_password?.value || form.elements.password?.value || "";
    const name = form.elements.name?.value.trim() || "";
    if (!password || !name) {
      status.textContent = root.dataset.passkeyRegistrationFieldsRequired || "";
      setSubmitBusy(form, false);
      return;
    }
    status.textContent = root.dataset.passkeyWaitingForAuthenticator || "";
    try {
      const begin = await postJSON(root.dataset.setupUrl, { current_password: password }, root.dataset.csrf, root.dataset);
      const credential = await navigator.credentials.create({ publicKey: webAuthnPublicKey(begin.options) });
      if (!credential) throw new Error(root.dataset.passkeyOperationCancelled || "");
      const completed = await postJSON(root.dataset.registerUrl, {
        challenge_id: begin.challenge_id || begin.ceremony_id,
        name,
        csrf_token: root.dataset.csrf,
        credential: serializeCredential(credential)
      }, root.dataset.csrf, root.dataset);
      if (Array.isArray(completed.recovery_keys) && completed.recovery_keys.length > 0) {
        showRecoveryKeys(root, completed.recovery_keys, completed.acknowledgement_id, root.dataset.csrf, root.dataset.ackUrl);
        return;
      }
      status.textContent = root.dataset.passkeyRegistrationSuccess || "";
      window.location.reload();
    } catch (error) {
      status.textContent = error?.name === "NotAllowedError"
        ? root.dataset.passkeyOperationCancelled || ""
        : error instanceof Error ? error.message : root.dataset.passkeyRegistrationFailed || "";
    } finally {
      setSubmitBusy(form, false);
    }
  });
}

document.querySelectorAll("[data-passkey-widget]").forEach(setupPasskeyManager);
