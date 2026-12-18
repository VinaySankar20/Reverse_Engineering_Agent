// rea local UI. Small helpers only; pages work without JavaScript.
"use strict";

// Forms with data-busy: disable the button while the request runs, so a slow
// action (a live model test, a scan) is not sent twice.
document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || !form.dataset.busy) return;
  for (const button of form.querySelectorAll("button[type=submit]")) {
    button.disabled = true;
    button.textContent = form.dataset.busy;
  }
});

// A job panel (scan box, backup box) with data-poll="1" and a data-endpoint:
// poll the endpoint while the job runs, and reload the page when it finishes.
function pollJob(elementId) {
  const box = document.getElementById(elementId);
  if (!box || box.dataset.poll !== "1" || !box.dataset.endpoint) return;
  let stop = false;
  const tick = () => {
    if (stop) return;
    fetch(box.dataset.endpoint, { headers: { Accept: "application/json" } })
      .then((r) => r.json())
      .then((data) => {
        const job = data.job;
        if (!job || job.state !== "running") {
          stop = true;
          window.location.reload();
          return;
        }
        const line = box.querySelector(".notice");
        if (line && box.dataset.label) {
          line.textContent = box.dataset.label + " · " + job.elapsed_seconds + "s";
        }
        setTimeout(tick, 2000);
      })
      .catch(() => setTimeout(tick, 3000));
  };
  setTimeout(tick, 2000);
}
pollJob("scan-status");
pollJob("backup-status");
