// Keep the normal result URL for copying and for opening a separate investigation.
(() => {
    const report = document.getElementById("analysis");
    const decisions = document.getElementById("alert-disposition");
    if (decisions) {
        const group = document.createElement("fieldset");
        group.setAttribute("aria-label", "Disposition");
        for (const option of decisions.options) {
            const choice = document.createElement("input");
            choice.type = "radio";
            choice.name = "choice";
            choice.value = option.value;
            choice.defaultChecked = option.selected;
            choice.addEventListener("change", () => { decisions.value = choice.value; });
            const label = document.createElement("label");
            const name = option.textContent.replaceAll("_", " ").toLowerCase();
            label.append(choice, name.charAt(0).toUpperCase() + name.slice(1));
            group.append(label);
        }
        decisions.after(group);
        decisions.hidden = true;
        decisions.labels[0].hidden = true;
    }

    let expanded;
    function close() {
        if (!expanded) return;
        expanded.request.abort();
        expanded.panel.remove();
        document.getElementById(expanded.id)?.querySelector("a.summary")?.setAttribute("aria-expanded", "false");
        expanded = null;
    }

    function attach() {
        if (!expanded) return;
        const item = document.getElementById(expanded.id);
        const link = item?.querySelector("a.summary");
        if (link?.href !== expanded.href) return close();
        link.setAttribute("aria-expanded", "true");
        item.insertBefore(expanded.panel, item.querySelector(":scope > ul"));
    }

    report.addEventListener("click", async event => {
        const link = event.target.closest(".result > a.summary");
        if (!link || event.defaultPrevented || event.button !== 0 ||
            event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        const collapse = expanded?.href === link.href;
        close();
        if (collapse) return;
        const panel = document.createElement("div");
        panel.className = "inline-result";
        panel.setAttribute("aria-live", "polite");
        panel.textContent = "Loading result…";
        const request = new AbortController();
        expanded = {id: link.parentElement.id, href: link.href, panel, request};
        attach();
        try {
            const url = new URL(link.href);
            url.searchParams.set("workspace", "casefile");
            url.searchParams.set("observable", link.closest("li.observable").id.slice(1));
            const response = await fetch(url, {
                redirect: "error", signal: AbortSignal.any([request.signal, AbortSignal.timeout(8000)]),
                headers: {"Datastar-Request": "true"}
            });
            if (!response.ok) throw new Error();
            const html = new DOMParser().parseFromString(await response.text(), "text/html");
            const section = html.querySelector(".result-page > .section");
            if (!section || html.body.dataset.renderer !== "casefile") throw new Error();
            panel.replaceChildren(section);
        } catch {
            if (request.signal.aborted) return;
            const retry = document.createElement("a");
            retry.href = link.href;
            retry.textContent = "Open the result separately";
            panel.replaceChildren("Result unavailable. ", retry);
        }
    });

    // Datastar can replace a branch above the result the analyst is reading.
    let patching = false;
    document.addEventListener("datastar-fetch", event => {
        const {el, type} = event.detail;
        if (type !== "datastar-patch-elements" || !el.matches(".alert[data-init]")) return;
        // A tree, owner notice and work summary can arrive in one batch. Only
        // the first patch sees the original scroll position and open result.
        if (patching || !expanded) return;
        patching = true;
        const item = document.getElementById(expanded.id);
        const before = item?.getBoundingClientRect();
        const focus = document.activeElement;
        expanded.panel.remove();
        queueMicrotask(() => {
            patching = false;
            attach();
            if (!expanded) return;
            if (expanded.panel.contains(focus)) focus.focus({preventScroll: true});
            if (before && before.bottom > 0 && before.top < innerHeight) {
                window.scrollBy(0, document.getElementById(expanded.id).getBoundingClientRect().top - before.top);
            }
        });
    }, true);
})();
