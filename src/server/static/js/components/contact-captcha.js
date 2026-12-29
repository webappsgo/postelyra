"use strict";

function loadContactCaptcha() {
  const widget = document.querySelector(".g-recaptcha, .h-captcha");
  if (!widget) return;
  const sources = {
    "g-recaptcha": "https://www.google.com/recaptcha/api.js",
    "h-captcha": "https://js.hcaptcha.com/1/api.js"
  };
  const className = widget.classList.contains("g-recaptcha") ? "g-recaptcha" : "h-captcha";
  const source = sources[className];
  if (document.querySelector(`script[src="${source}"]`)) return;
  const script = document.createElement("script");
  script.src = source;
  script.async = true;
  script.defer = true;
  document.head.append(script);
}

loadContactCaptcha();
