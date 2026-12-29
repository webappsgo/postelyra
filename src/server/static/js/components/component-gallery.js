"use strict";

function setupComponentGalleryModals() {
  const gallery = document.querySelector("[data-component-gallery]");
  if (!gallery) return;

  gallery.querySelectorAll("input[data-gallery-indeterminate]").forEach((input) => {
    input.indeterminate = true;
  });

  const openDialog = gallery.querySelector("[data-gallery-modal-open]");
  const closingDialog = gallery.querySelector("[data-gallery-modal-closing]");
  const bindClose = (dialog, showClosingState = false) => {
    if (!dialog) return;
    dialog.querySelectorAll("[data-gallery-modal-close]").forEach((button) => {
      button.addEventListener("click", () => {
        if (showClosingState) dialog.dataset.state = "closing";
        if (dialog.open) dialog.close();
      });
    });
  };

  bindClose(openDialog);
  bindClose(closingDialog, true);

  if (openDialog) {
    if (openDialog.open) openDialog.close();
    openDialog.showModal();
  }
}

setupComponentGalleryModals();
