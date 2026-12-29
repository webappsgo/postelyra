"use strict";

window.regeneratorRuntime = window.regeneratorRuntime || {};

const mountGraphiQL = () => {
  const mount = document.querySelector("#graphiql-ui");
  const fallback = document.querySelector("#graphql-query-form");

  if (!mount || !fallback || !window.React || !window.ReactDOM || !window.GraphiQL) {
    return;
  }

  const endpoint = fallback.action;
  const storage = {
    getItem() { return null; },
    setItem() {},
    removeItem() {},
  };
  const fetcher = (parameters) =>
    fetch(endpoint, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(parameters),
    }).then((response) => response.json());
  const editor = document.createElement("div");
  editor.id = "graphiql-editor";
  mount.replaceChildren(editor);
  window.ReactDOM.render(
    window.React.createElement(window.GraphiQL, {
      fetcher,
      storage,
      defaultQuery: "{ serverAbout { name description version features } }",
    }),
    editor,
  );
  fallback.hidden = true;
};

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", mountGraphiQL, { once: true });
} else {
  mountGraphiQL();
}
