"use strict";

function setupNavigationDrawers() {
  const checkboxes = document.querySelectorAll(".nav-checkbox, .page-admin-nav-checkbox");
  checkboxes.forEach((checkbox) => {
    const panel = checkbox.classList.contains("page-admin-nav-checkbox")
      ? document.querySelector(".page-admin-sidebar")
      : document.querySelector(".nav-panel");
    if (!panel) return;

    const focusable = () => [...panel.querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])'
    )].filter((element) => element.getClientRects().length > 0);
    const originalBodyOverflow = document.body.style.overflow;
    const originalRootOverflow = document.documentElement.style.overflow;
    const setScrollLock = (locked) => {
      document.body.style.overflow = locked ? "hidden" : originalBodyOverflow;
      document.documentElement.style.overflow = locked ? "hidden" : originalRootOverflow;
    };
    const updateExpanded = (expanded) => {
      checkbox.setAttribute("aria-expanded", String(expanded));
      document.querySelectorAll("label[for]").forEach((toggle) => {
        if (toggle.htmlFor === checkbox.id) toggle.setAttribute("aria-expanded", String(expanded));
      });
    };
    panel.inert = !checkbox.checked;
    setScrollLock(checkbox.checked);
    updateExpanded(checkbox.checked);

    checkbox.addEventListener("change", () => {
      const open = checkbox.checked;
      panel.inert = !open;
      setScrollLock(open);
      updateExpanded(open);
      if (!open) {
        checkbox.focus({ preventScroll: true });
        return;
      }
      window.requestAnimationFrame(() => {
        if (checkbox.checked) focusable()[0]?.focus({ preventScroll: true });
      });
    });

    document.addEventListener("focusin", (event) => {
      if (!checkbox.checked || panel.contains(event.target)) return;
      focusable()[0]?.focus({ preventScroll: true });
    });

    document.addEventListener("keydown", (event) => {
      if (event.target instanceof HTMLElement && event.target.matches("label[role='button'][for][tabindex='0']") && (event.key === "Enter" || event.key === " ")) {
        event.preventDefault();
        event.target.click();
        return;
      }
      if (!checkbox.checked) return;
      if (event.key === "Escape") {
        event.preventDefault();
        checkbox.checked = false;
        checkbox.dispatchEvent(new Event("change", { bubbles: true }));
        return;
      }
      if (event.key !== "Tab") return;
      const items = focusable();
      if (items.length === 0) {
        event.preventDefault();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && (document.activeElement === first || !panel.contains(document.activeElement))) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (document.activeElement === last || !panel.contains(document.activeElement))) {
        event.preventDefault();
        first.focus();
      }
    });

    const desktopNavigation = window.matchMedia("(min-width: 768px)");
    desktopNavigation.addEventListener("change", (event) => {
      if (!event.matches || !checkbox.checked) return;
      checkbox.checked = false;
      checkbox.dispatchEvent(new Event("change", { bubbles: true }));
    });
  });
}

setupNavigationDrawers();
