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

  async function preview(id) {
    current?.abort();
    const request = current = new AbortController();
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(8000)]);
    const selected = () => current === request && (inline || dialog.open) && dialog.dataset.alert === id;
    dialog.dataset.alert = id;
    retry.hidden = true;
    content.textContent = "Loading preview…";
    if (!inline && !dialog.open) dialog.showModal();
    report("request");
    try {
      const response = await fetch("/alerts/" + id + "/preview?workspace=" + encodeURIComponent(document.body.dataset.workspace), {
        signal, redirect: "error", headers: {"Datastar-Request": "true"}
      });
      if (!selected()) return;
      if (response.status === 401) {
        report("error");
        content.textContent = "Session expired. Reload the queue to sign in.";
        return;
      }
      if (!response.ok) throw new Error("Preview unavailable");
      const html = await response.text();
      if (selected()) {
        const fragment = new DOMParser().parseFromString(html, "text/html");
        content.replaceChildren(...fragment.body.childNodes);
        report("ready");
      }
    } catch (error) {
      if (!selected()) return;
      content.textContent = error.name === "TimeoutError" ?
        "Preview timed out." : "Preview unavailable.";
      retry.hidden = false;
      report("error");
    }
  }

  if (inline) dialog.addEventListener("ace-preview-load", event => preview(event.detail));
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
    content.replaceChildren();
  });
})();
