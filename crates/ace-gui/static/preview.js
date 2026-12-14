// The preview lives outside the refreshed rows. Each request owns a controller,
// even when the analyst closes and reopens the same alert.
(() => {
  const dialog = document.getElementById("alert-preview");
  const content = document.getElementById("preview-content");
  const retry = document.getElementById("preview-retry");
  const inline = dialog?.tagName === "SECTION";
  if (!(inline || dialog?.showModal) || !content || !retry ||
      !window.AbortSignal?.any || !AbortSignal.timeout) return;
  let current;
  const report = detail => dialog.dispatchEvent(new CustomEvent("ace-preview", {detail}));

  async function preview(id, refresh = false) {
    current?.abort();
    const request = current = new AbortController();
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(8000)]);
    const selected = () => current === request && (inline || dialog.open) && dialog.dataset.alert === id;
    dialog.dataset.alert = id;
    retry.hidden = true;
    if (!refresh) content.textContent = "Loading preview…";
    if (!inline && !dialog.open) dialog.showModal();
    if (!refresh) report("request");
    try {
      const response = await fetch("/alerts/" + id + "/preview?workspace=" + encodeURIComponent(document.body.dataset.workspace), {
        signal, redirect: "error", headers: {"Datastar-Request": "true"}
      });
      if (!selected()) return;
      if (response.status === 401) {
        content.textContent = "Session expired. Reload the queue to sign in.";
        report("error");
        return;
      }
      if (!response.ok) throw new Error("Preview unavailable");
      const html = await response.text();
      if (selected()) {
        const fragment = new DOMParser().parseFromString(html, "text/html");
        const evidence = fragment.querySelector("[data-evidence]")?.dataset.evidence;
        if (document.getElementById("activity-view") && !evidence) throw new Error("Trial unavailable");
        if (refresh && evidence === content.querySelector("[data-evidence]")?.dataset.evidence) return;
        content.replaceChildren(...fragment.body.childNodes);
        if (refresh) content.scrollTop = 0;
        report(refresh ? "updated" : "ready");
      }
    } catch (error) {
      if (!selected()) return;
      content.textContent = error.name === "TimeoutError" ?
        "Preview timed out." : "Preview unavailable.";
      retry.hidden = false;
      report("error");
    }
  }

  if (inline) {
    content.addEventListener("submit", async event => {
      const form = event.target;
      if (!form.matches(".explanation form")) return;
      event.preventDefault();
      const button = form.querySelector("button");
      button.disabled = true;
      try {
        const response = await fetch(form.action, {
          method: "POST", redirect: "error", signal: AbortSignal.timeout(8000)
        });
        if (response.status !== 204) throw new Error("Revoke failed");
        if (form.isConnected) await preview(dialog.dataset.alert, true);
      } catch {
        form.querySelector("[role=status]").textContent = "Could not verify revocation. Reload before deciding.";
        button.disabled = false;
      }
    });
    dialog.addEventListener("ace-preview-load", event => preview(event.detail));
    dialog.addEventListener("ace-preview-refresh", () => preview(dialog.dataset.alert, true));
  }
  else document.body.addEventListener("click", event => {
    const link = event.target.closest("a[data-preview]");
    if (!link || event.defaultPrevented || event.button !== 0 ||
        event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    preview(link.dataset.preview);
  });
  retry.addEventListener("click", () => preview(dialog.dataset.alert));
  dialog.addEventListener("close", () => {
    // A queued close event may arrive after the next selection.
    if (dialog.open) return;
    current?.abort();
    current = null;
    report("close");
    delete dialog.dataset.alert;
    retry.hidden = true;
    content.replaceChildren();
  });
})();
