// The URL names the alert and queue position. Keep a selection on its history
// entry so copied links never select another analyst's targets.
(() => {
    const menu = document.getElementById("workspace-menu");
    if (!menu) return;
    menu.hidden = false;
    const active = document.body.dataset.workspace;
    const user = document.getElementById("username").textContent;
    const dialog = document.getElementById("disposition-dialog");
    const review = document.getElementById("disposition-review");
    const queue = document.getElementById("alert-page");
    const boxes = () => Array.from(document.querySelectorAll('#alert-list input[type=checkbox][name=alert]'));
    const selected = () => boxes().filter(box => box.checked).map(box => box.value);

    function restoreSelection() {
        const state = history.state;
        if (!queue || state?.user !== user || !state.selection) return;
        const ids = boxes().map(box => box.value);
        queue.dispatchEvent(new CustomEvent("ace-select", { detail: {
            on: ids.filter(id => state.selection.includes(id)),
            off: ids.filter(id => !state.selection.includes(id)),
        }}));
    }
    // Datastar installs the ace-select handler asynchronously. A cached page
    // already has it and only fires pageshow when the analyst goes Back.
    document.addEventListener("datastar-ready", restoreSelection);
    window.addEventListener("pageshow", event => {
        if (event.persisted) restoreSelection();
    });
    // A later reload must not restore ticks that the analyst has cleared.
    function rememberSelection() {
        if (history.state?.user === user) {
            queueMicrotask(() => history.replaceState({ user, selection: selected() }, ""));
        }
    }
    queue?.addEventListener("change", rememberSelection);
    queue?.addEventListener("ace-select", rememberSelection);
    window.addEventListener("pagehide", () => {
        dialog?.close();
        menu.open = false;
    });

    // Entries created with pushState can share the current document on Back.
    // Redraw it if the address now requests a different workspace.
    const override = () => new URL(location.href).searchParams.get("workspace");
    const initial = override();
    window.addEventListener("popstate", () => {
        if (override() !== initial) location.reload();
    });

    // Keep the href neutral for copying and opening a new tab. Only a normal
    // click in this tab follows its preview into the queue or an investigation.
    if (initial === active) {
        document.addEventListener("click", event => {
            if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey ||
                event.shiftKey || event.altKey) return;
            const link = event.target.closest("a[href]");
            if (!(link instanceof HTMLAnchorElement) || link.target || link.hasAttribute("download")) return;
            const url = new URL(link.href);
            if (url.origin !== location.origin || url.searchParams.has("workspace") ||
                !/^\/(alerts\/[a-f0-9-]{36}(?:\/(?:observables|results)\/\d+)?)?$/.test(url.pathname)) return;
            event.preventDefault();
            url.searchParams.set("workspace", active);
            location.assign(url);
        });
        // Run after the disposition dialog has intercepted its own submit.
        // A POST button can override both the form's method and its action.
        window.addEventListener("submit", event => {
            const form = event.target;
            const button = event.submitter;
            if (event.defaultPrevented || (button?.getAttribute("formmethod") || form.method) !== "post") return;
            const target = button?.hasAttribute("formaction") ? button : form;
            const attr = target === form ? "action" : "formaction";
            const url = new URL(target.getAttribute(attr) || location.href, location.href);
            if (url.origin !== location.origin) return;
            url.searchParams.set("workspace", active);
            target.setAttribute(attr, url.href);
        });
        document.addEventListener("formdata", event => {
            const form = event.target;
            if (form.method !== "get") return;
            const url = new URL(form.getAttribute("action") || location.href, location.href);
            if (url.origin === location.origin && url.pathname === "/") {
                event.formData.set("workspace", active);
            }
        });
    }

    function pendingEdits(redrawn) {
        return Array.from(document.querySelectorAll("main textarea, main input, main select")).some(field => {
            if (field.type === "hidden" || field.closest("dialog:not([open])")) return false;
            // A POST can redraw an unsaved draft as the new field defaults.
            if (redrawn && field.form) return true;
            if (field.type === "checkbox" || field.type === "radio") {
                if (field.name === "alert" && queue || field.id === "tick-all") return false;
                return field.checked !== field.defaultChecked;
            }
            if (field.tagName === "SELECT") {
                const options = Array.from(field.options);
                if (!options.length) return false;
                if (field.multiple) return options.some(option => option.selected !== option.defaultSelected);
                const original = options.findIndex(option => option.defaultSelected);
                return field.selectedIndex !== Math.max(0, original);
            }
            return field.value !== field.defaultValue;
        });
    }

    for (const button of menu.querySelectorAll("[data-switch]")) {
        button.addEventListener("click", () => {
            const selection = selected();
            const supports = button.dataset.selection === "true";
            const posted = menu.hasAttribute("data-posted");
            const cancel = document.querySelector("[data-workspace-cancel] a");
            const result = document.querySelector("[data-workspace-return]");
            const redrawn = posted && !cancel && !review;
            const pending = document.querySelector("main form[data-workspace-pending]");
            const loss = [];
            if (result?.dataset.workspaceReturn === "secret") loss.push("this one-time view of the secret");
            if (pending) loss.push("the pending action and any unsaved text");
            if (cancel) loss.push("the pending confirmation");
            if ((posted && review) || dialog?.open) loss.push("the current review");
            if (pendingEdits(redrawn) || (posted && review?.elements.comment.value)) loss.push("unsaved edits");
            if (!supports && selection.length) loss.push("the selected alerts");
            if (loss.length && !window.confirm("Switch workspaces and discard " + loss.join(" and ") + "?")) return;

            // Back must neither replay a POST nor reopen a confirmation.
            if (posted || cancel) {
                const back = result?.querySelector("a");
                const target = cancel?.href || review?.elements.next.value || back?.href || "/";
                const url = new URL(target, location.origin);
                url.searchParams.set("workspace", button.dataset.switch);
                location.replace(url);
                return;
            }
            const url = new URL(location.href);
            url.searchParams.set("workspace", button.dataset.switch);
            const state = { user, selection };
            const previous = new URL(location.href);
            previous.searchParams.set("workspace", active);
            history.replaceState(state, "", previous);
            history.pushState(supports ? state : null, "", url);
            document.dispatchEvent(new CustomEvent("ace-switch", {detail: button.dataset.switch}));
            location.reload();
        });
    }

    const save = document.getElementById("workspace-default");
    const status = menu.querySelector("[role=status]");
    save?.addEventListener("click", async () => {
        save.disabled = true;
        status.textContent = "Saving…";
        try {
            const response = await fetch("/preferences/workspace", {
                method: "POST", body: new URLSearchParams({ id: active }),
                redirect: "error", signal: AbortSignal.timeout(15000),
            });
            if (response.status !== 204) throw new Error("Save failed");
            status.textContent = "Default saved.";
        } catch {
            status.textContent = "Could not save the default. Try again.";
        } finally {
            save.disabled = false;
        }
    });
})();
