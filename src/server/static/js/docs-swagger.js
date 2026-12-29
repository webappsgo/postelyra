"use strict";

const mount = document.querySelector("#swagger-ui");
const fallback = document.querySelector("#swagger-fallback");

if (mount && window.SwaggerUIBundle && window.SwaggerUIStandalonePreset) {
  window.SwaggerUIBundle({
    url: mount.dataset.specUrl,
    validatorUrl: null,
    dom_id: "#swagger-ui",
    deepLinking: true,
    presets: [window.SwaggerUIBundle.presets.apis, window.SwaggerUIStandalonePreset],
    layout: "StandaloneLayout",
    onComplete: () => {
      if (fallback) fallback.hidden = true;
    },
  });
}
