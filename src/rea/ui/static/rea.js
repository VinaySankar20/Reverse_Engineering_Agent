// rea local UI. Small helpers only; pages work without JavaScript.
"use strict";

// Forms with data-busy: disable the button while the request runs, so a slow
// action (a live model test, later a scan) is not sent twice.
document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || !form.dataset.busy) return;
  for (const button of form.querySelectorAll("button[type=submit]")) {
    button.disabled = true;
    button.textContent = form.dataset.busy;
  }
});
