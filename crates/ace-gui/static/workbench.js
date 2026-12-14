// A row can have keyboard focus or a tick without being the alert under review.
(() => {
    const queue = document.getElementById("alert-page");
    const saved = workbenchTabs(queue);
    const views = document.getElementById("triage-views");
    if (views) {
        const wide = matchMedia("(min-width: 75rem)");
        const resize = () => { views.open = wide.matches; };
        wide.addEventListener("change", resize);
        resize();
        // Resizing or enlarging text can move the current row out of the queue.
        // Scroll just that pane so the evidence stays in view.
        new ResizeObserver(() => {
            const selected = queue.querySelector("[data-preview][aria-current]");
            if (!selected) return;
            const title = selected.getBoundingClientRect();
            const bounds = queue.getBoundingClientRect();
            if (title.top < bounds.top) queue.scrollTop += Math.floor(title.top - bounds.top);
            else if (title.bottom > bounds.bottom) queue.scrollTop += Math.ceil(title.bottom - bounds.bottom);
        }).observe(queue);
    }
    if (!queue) {
        for (const link of document.querySelectorAll(".result-page .tree a.summary")) {
            if (link.pathname === location.pathname) {
                link.setAttribute("aria-current", "page");
                const details = document.querySelector(".result-page .overview + .section");
                if (details && details.getBoundingClientRect().top > link.getBoundingClientRect().bottom) {
                    details.scrollIntoView();
                } else {
                    link.scrollIntoView({block: "nearest"});
                }
                break;
            }
        }
        const related = document.getElementById("related");
        let request;
        related?.addEventListener("toggle", async () => {
            request?.abort();
            if (!related.open) return;
            const panel = related.querySelector("[role=status]");
            if (!saved.ids.length) {
                panel.textContent = "Open a queue page first to compare its alerts.";
                return;
            }
            const body = new URLSearchParams();
            for (const id of saved.ids) body.append("alert", id);
            const controller = request = new AbortController();
            panel.textContent = "Comparing alerts…";
            try {
                const response = await fetch(location.pathname + "/related", {
                    method: "POST", body, redirect: "error", headers: {"Datastar-Request": "true"},
                    signal: AbortSignal.any([controller.signal, AbortSignal.timeout(8000)])
                });
                if (response.status === 401) {
                    panel.textContent = "Session expired. Reload to sign in.";
                    return;
                }
                if (!response.ok) throw new Error("Comparison failed");
                const html = await response.text();
                if (controller.signal.aborted) return;
                const fragment = new DOMParser().parseFromString(html, "text/html");
                panel.replaceChildren(...fragment.body.childNodes);
            } catch {
                if (!controller.signal.aborted) panel.textContent = "Comparison unavailable. Reopen this panel to retry.";
            }
        });
        const live = document.getElementById("bench-live");
        document.addEventListener("datastar-fetch", event => {
            const {el, type, argsRaw} = event.detail;
            if (!live || !el.matches(".alert[data-init]")) return;
            if (type === "error" && argsRaw.status === "401") {
                live.textContent = "Session expired. Reload to sign in.";
            } else if (type === "finished" && !live.textContent &&
                !document.querySelector("#workspace-notice a")) {
                live.textContent = "Live updates stopped. Reload to check access and reconnect.";
            }
            live.hidden = !live.textContent;
        });
        const reveal = () => {
            const target = document.getElementById(location.hash.slice(1));
            const panel = target?.closest("details.section");
            if (panel && !panel.open) {
                panel.open = true;
                target.scrollIntoView();
            }
        };
        window.addEventListener("hashchange", reveal);
        reveal();
        return;
    }
    const preview = document.getElementById("alert-preview");
    const cursor = document.getElementById("cursor");
    const actions = cursor.querySelector("fieldset");
    const bulkReview = document.querySelector("#bulk button.primary");
    const alert = cursor.elements.alert;
    const draft = cursor.elements.comment;
    const investigate = document.getElementById("investigate");
    const previewStatus = document.getElementById("bench-status");
    const warning = document.getElementById("bench-warning");
    const dialog = document.getElementById("disposition-dialog");
    const view = document.getElementById("activity-view");
    const expand = document.body.dataset.renderer === "casefile";
    const boxes = () => Array.from(queue.querySelectorAll("tr[id^=alert-row-]:not([hidden]) input[name=alert]"));
    const row = id => document.getElementById("alert-row-" + id);
    const link = id => row(id)?.querySelector("[data-preview]");
    const review = document.getElementById("disposition-review");
    let source;
    review?.addEventListener("ace-review", event => { source = event.detail; });
    dialog?.addEventListener("close", () => {
        if (source && !review.querySelector("[role=alert]").hidden) {
            source.elements.comment.value = review.elements.comment.value;
        }
    });
    dialog?.addEventListener("cancel", event => {
        if (busy) event.preventDefault();
    });
    let stale = false;
    let busy = false;
    let ready = false;

    const categories = view?.querySelectorAll("button");
    let category = "";

    function filterRows(pinned) {
        if (!view) return;
        const rows = Array.from(queue.querySelectorAll("[data-views]"));
        const matches = (tr, value) => !value || tr.dataset.views.split(" ").includes(value);
        for (const tr of rows) tr.hidden = tr !== pinned && !matches(tr, category);
        for (const button of categories) {
            button.setAttribute("aria-pressed", String(button.value === category));
            button.querySelector("b").textContent = rows.filter(tr => matches(tr, button.value)).length;
        }
        document.getElementById("activity-count").textContent = boxes().length + " shown on this page";
    }

    view?.addEventListener("click", event => {
        const button = event.target.closest("button");
        if (!button || button.value === category || busy) return;
        const selected = row(alert.value);
        if (selected && (!button.value || selected.dataset.views.split(" ").includes(button.value))) {
            category = button.value;
            filterRows();
            return;
        }
        if (draft?.value && !window.confirm("Discard the draft for " + alert.dataset.title + "?")) return;
        category = button.value;
        clearSelection();
        filterRows();
    });

    function clearSelection() {
        const selected = link(alert.value);
        selected?.removeAttribute("aria-current");
        if (expand) {
            selected?.setAttribute("aria-expanded", "false");
            preview.closest("tr")?.remove();
            preview.hidden = true;
            queue.after(preview);
        }
        if (alert.value) preview.dispatchEvent(new Event("close"));
        alert.value = "";
        if (draft) draft.value = "";
        cursor.hidden = true;
        warning.textContent = "";
        previewStatus.replaceChildren();
        document.getElementById("preview-content").textContent = "Select an alert to preview it.";
    }
    filterRows();

    function updateActions() {
        actions.disabled = !ready || stale || busy;
        if (bulkReview) bulkReview.disabled = busy;
        if (draft) draft.readOnly = busy;
    }

    function placePreview(selected) {
        selected.setAttribute("aria-current", "true");
        if (!expand) return;
        selected.setAttribute("aria-expanded", "true");
        const parent = selected.closest("tr");
        const detail = document.createElement("tr");
        detail.className = "expanded";
        const cell = detail.insertCell();
        cell.colSpan = parent.cells.length;
        cell.append(preview);
        parent.after(detail);
        preview.hidden = false;
    }

    function select(box) {
        if (!box || busy || dialog?.open) return;
        if (draft?.value && box.value !== alert.value &&
            !window.confirm("Discard the draft for " + alert.dataset.title + "?")) return;
        if (expand) {
            link(alert.value)?.setAttribute("aria-expanded", "false");
            preview.closest("tr")?.remove();
        }
        link(alert.value)?.removeAttribute("aria-current");
        if (draft && box.value !== alert.value) draft.value = "";
        filterRows();
        alert.value = box.value;
        alert.disabled = false;
        alert.dataset.title = box.dataset.title;
        alert.dataset.version = box.dataset.version;
        stale = false;
        cursor.hidden = false;
        warning.textContent = "";
        previewStatus.replaceChildren();
        investigate.href = "/alerts/" + alert.value;
        const selected = link(alert.value);
        placePreview(selected);
        selected.focus({preventScroll: true});
        selected.scrollIntoView({block: "nearest"});
        preview.dispatchEvent(new CustomEvent("ace-preview-load", {detail: alert.value}));
    }

    preview.addEventListener("ace-preview", event => {
        if (event.detail === "updated") {
            review?.dispatchEvent(new Event("ace-refresh"));
            return;
        }
        ready = event.detail === "ready";
        updateActions();
        if (event.detail === "error") review?.dispatchEvent(new Event("ace-refresh"));
    });
    if (saved.cursor) {
        const box = row(saved.cursor)?.querySelector("input[name=alert]");
        if (box) select(box);
        else warning.textContent = "The alert you were reviewing left the queue.";
    }
    queue.addEventListener("click", event => {
        const target = event.target.closest("[data-preview]");
        if (!target || event.defaultPrevented || event.button !== 0 ||
            event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        if (expand && target.dataset.preview === alert.value && !stale) {
            if (!busy && !dialog?.open && (!draft.value || window.confirm("Discard the draft for " + alert.dataset.title + "?"))) clearSelection();
            return;
        }
        select(target.closest("tr").querySelector("input[name=alert]"));
    });
    document.addEventListener("keydown", event => {
        if (event.defaultPrevented || dialog?.open || busy || event.isComposing || event.metaKey ||
            event.ctrlKey || event.altKey || event.shiftKey || event.target.isContentEditable ||
            event.target.closest("textarea, select, input:not([type=checkbox])")) return;
        if (event.key === "Enter" && alert.value && (!expand || event.target.dataset.preview === alert.value) &&
            (event.target === document.body || event.target.matches("[data-preview], input[name=alert]"))) {
            event.preventDefault();
            if (!event.repeat) investigate.click();
        }
        if (event.key !== "j" && event.key !== "k") return;
        event.preventDefault();
        const rows = boxes();
        const at = rows.findIndex(box => box.value === alert.value);
        select(rows[event.key === "j" ? at + 1 : (at < 0 ? rows.length : at) - 1]);
    });

    // Capture the row's position immediately before Datastar morphs the list.
    document.addEventListener("datastar-fetch", event => {
        const {el, type, argsRaw} = event.detail;
        if (el !== queue) return;
        if ((view || expand) && alert.value && type === "error" && ["401", "403"].includes(argsRaw.status)) {
            invalidateSelection();
            warning.textContent = "Queue access lost. Your draft is still here. Reload to check access.";
        }
        if (type !== "datastar-patch-elements") return;
        const selected = link(alert.value);
        const top = selected?.getBoundingClientRect().top;
        const focused = document.activeElement;
        const focusRow = focused.closest("tr")?.id;
        // Keep the draft outside the table while Datastar replaces its rows.
        if (expand) preview.closest("tr")?.remove();
        queueMicrotask(() => {
            // A late result can change categories while the analyst is reading.
            filterRows(row(alert.value));
            const current = link(alert.value);
            if (current) {
                placePreview(current);
                if (expand && preview.contains(focused)) focused.focus({preventScroll: true});
                if (top != null) {
                    const shift = current.getBoundingClientRect().top - top;
                    if (expand) window.scrollBy(0, shift);
                    else queue.scrollTop += shift;
                }
            } else if (expand && alert.value) {
                queue.before(preview);
            }
            if (focusRow && document.activeElement === document.body) {
                const target = document.getElementById(focusRow);
                target?.querySelector(focused.tagName)?.focus({preventScroll: true});
            }
            if (!stale && alert.value) checkCursor();
            if (view && !stale && ready && !busy) preview.dispatchEvent(new Event("ace-preview-refresh"));
            review?.dispatchEvent(new Event("ace-refresh"));
        });
    }, true);

    function invalidateSelection() {
        stale = true;
        alert.disabled = true;
        updateActions();
        if (view) {
            preview.dispatchEvent(new Event("close"));
            review?.dispatchEvent(new Event("ace-refresh"));
        }
    }

    function checkCursor(completed = []) {
        const box = row(alert.value)?.querySelector("input[name=alert]");
        if (box?.dataset.version === alert.dataset.version && !completed.includes(alert.value)) return;
        invalidateSelection();
        warning.textContent = (box ? "This alert changed." : "This alert left the queue.") +
            " Your draft is still here. Select a row to review it before deciding.";
    }

    if (expand) document.addEventListener("submit", event => {
        const form = event.target;
        if (form !== cursor && !(form === review && source === cursor)) return;
        const selected = link(alert.value);
        if (selected?.getAttribute("aria-expanded") === "true" &&
            preview.closest("tr")?.previousElementSibling === row(alert.value) &&
            preview.dataset.alert === alert.value && form.elements.alert.value === alert.value &&
            !actions.disabled) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        invalidateSelection();
        warning.textContent = "The expanded alert changed. Select it again before saving.";
        review?.dispatchEvent(new Event("ace-refresh"));
    }, true);

    // The shared confirmation checks the versions first. Its submit listener
    // and the review timer add the submitter and review ID to this FormData.
    window.addEventListener("submit", async event => {
        if (event.defaultPrevented || ![cursor, review].includes(event.target)) return;
        event.preventDefault();
        if (busy || !event.submitter) return;
        const decision = event.target === review;
        const single = !decision || source === cursor;
        const status = expand && !single ? document.getElementById("bulk-status") : previewStatus;
        const button = event.submitter;
        const url = button.getAttribute("formaction") || event.target.getAttribute("action");
        const body = new URLSearchParams(new FormData(event.target, button));
        const commenting = !decision && !body.has("owner");
        const targets = body.getAll("alert");
        const visible = boxes();
        const next = visible[visible.findIndex(box => box.value === alert.value) + 1]?.value;
        busy = true;
        updateActions();
        if (decision) dialog.inert = true;
        status.textContent = "Saving…";
        let success = false;
        try {
            const response = await fetch(url, {
                method: "POST", body, redirect: "error", signal: AbortSignal.timeout(30000),
                headers: {"Datastar-Request": "true"}
            });
            if (response.status === 204 && !decision) {
                success = true;
                status.textContent = commenting ? "Comment saved." : "Ownership updated.";
            } else {
                const html = new DOMParser().parseFromString(await response.text(), "text/html");
                const result = html.querySelector(".bulk-result");
                if (result) {
                    const done = Array.from(result.querySelectorAll(".done a"), a => a.textContent);
                    success = decision && response.ok && done.length === targets.length &&
                        targets.every(id => done.includes(id));
                    result.querySelector("[data-workspace-return]")?.remove();
                    status.replaceChildren(result);
                    if (!single) {
                        if (alert.value && !stale) checkCursor(done);
                        queue.dispatchEvent(new CustomEvent("ace-select", {detail: {off: done, on: []}}));
                    }
                } else {
                    status.textContent = html.querySelector("section.failure")?.textContent ||
                        "Could not save this change (HTTP " + response.status + ").";
                }
            }
        } catch {
            status.textContent = "Could not verify the result. Check the alert before trying again.";
        } finally {
            busy = false;
            updateActions();
            if (decision) {
                source.elements.comment.value = success ? "" : body.get("comment");
                review.dispatchEvent(new CustomEvent("ace-submitted", {detail: !success}));
                dialog.inert = false;
                dialog.close();
            }
        }
        if (success && !decision) {
            if (commenting) draft.value = "";
            if (!stale) preview.dispatchEvent(new CustomEvent("ace-preview-load", {detail: alert.value}));
        }
        if (success && decision && single) {
            const box = row(next)?.querySelector("input[name=alert]");
            if (box) {
                const save = status.querySelector(".save-to-event");
                const completed = status.querySelector(".done a");
                select(box);
                if (save) status.append("Previous alert ", completed, save);
            } else {
                invalidateSelection();
                status.prepend("Saved. No next alert on this page.");
            }
        }
        queue.dispatchEvent(new Event("ace-refresh"));
    });

    // Each switch is a normal navigation. Only the document on screen has live
    // evidence. Keep positions and IDs in this browser tab, never forms or HTML.
    function workbenchTabs(queue) {
        const tabs = document.getElementById("bench-tabs");
        if (!tabs) return {};
        const workspace = document.body.dataset.workspace;
        const key = "ace-" + workspace + ":" + document.getElementById("username").textContent;
        const alertPath = /^\/alerts\/([0-9a-f-]{36})(?:\/(?:observables|results)\/\d+)?$/;
        const current = alertPath.exec(location.pathname)?.[1];
        if (!queue && !current) return {};
        let saved = {};
        try {
            saved = JSON.parse(sessionStorage.getItem(key)) || {};
        } catch {
            // Storage may be disabled. The queue and alert links still work.
        }
        const open = new Map();
        for (const tab of Array.isArray(saved.open) ? saved.open : []) {
            if (tab?.id && typeof tab.path === "string" && alertPath.exec(tab.path)?.[1] === tab.id) open.set(tab.id, tab);
        }
        function save() {
            try {
                sessionStorage.setItem(key, JSON.stringify({queue: saved.queue, open: [...open.values()]}));
            } catch {
                tabs.title = "This browser could not save the tabs.";
            }
        }

        const queueLink = tabs.querySelector("a");
        function address(path, state) {
            // Rebuild from a checked path. A stored query can never supply a host.
            const url = new URL(path, location.origin);
            url.search = state?.search || "";
            url.searchParams.set("workspace", workspace);
            url.hash = state?.hash || "";
            return url;
        }
        const previous = queue ? saved.queue : open.get(current);
        if (queue) {
            queueLink.href = location.href;
            queueLink.setAttribute("aria-current", "page");
        } else {
            queueLink.href = address("/", saved.queue);
            if (workspace === "workbench" || workspace === "console") open.set(current, {id: current, path: location.pathname});
        }
        for (const [id, state] of open) {
            const tab = document.createElement("span");
            const link = document.createElement("a");
            link.textContent = "Alert " + id.slice(0, 8);
            link.title = id;
            link.href = id === current ? location.href : address(state.path, state);
            if (id === current) link.setAttribute("aria-current", "page");
            const close = document.createElement("button");
            close.type = "button";
            close.textContent = "×";
            close.setAttribute("aria-label", "Close " + link.textContent);
            close.addEventListener("click", () => {
                open.delete(id);
                save();
                tab.remove();
                if (id === current) location.replace(queueLink.href);
            });
            tab.append(link, close);
            tabs.append(tab);
        }
        tabs.querySelector("[aria-current]")?.scrollIntoView({block: "nearest", inline: "nearest"});

        // The URL identifies the result. Match each position to its disclosure
        // without saving summary text, which can include evidence.
        const evidence = Array.from(document.querySelectorAll(
            ".analysis-view details, .analysis-view pre, .analysis-view .scroll"
        ), element => {
            const summary = element.closest("details")?.querySelector("summary");
            let key = 0;
            for (const char of element.tagName + (summary?.textContent || "")) {
                key = (31 * key + char.codePointAt(0)) | 0;
            }
            return {element, key};
        });
        window.addEventListener("pagehide", () => {
            const state = {path: location.pathname, search: location.search, hash: location.hash, y: scrollY};
            if (queue) {
                state.ids = Array.from(queue.querySelectorAll("[data-preview]"), a => a.dataset.preview);
                state.cursor = queue.querySelector("[data-preview][aria-current]")?.dataset.preview;
                state.top = queue.scrollTop;
                saved.queue = state;
            } else if (open.has(current)) {
                state.id = current;
                state.panels = Array.from(document.querySelectorAll("details.section[open][id]"), d => d.id);
                state.evidence = evidence.map(({element, key}) => ({
                    key, open: element.open, x: element.scrollLeft, y: element.scrollTop
                }));
                open.set(current, state);
            }
            save();
            // The browser can freeze an old document for Back. Tear down the
            // Datastar request and fetch a fresh page before showing it again.
            document.querySelector(".alert[data-init]")?.remove();
        });
        window.addEventListener("pageshow", event => {
            if (event.persisted) location.reload();
        });
        const same = previous?.path === location.pathname &&
            address(previous.path, previous).href === address(location.pathname, location).href;
        if (same) {
            for (const panel of document.querySelectorAll("details.section[id]")) {
                if (previous.panels?.includes(panel.id)) panel.open = true;
            }
            evidence.forEach(({element, key}, i) => {
                const position = previous.evidence?.[i];
                if (position?.key !== key) return;
                if (element.matches("details")) element.open = position.open;
                element.scrollTo(position.x, position.y);
            });
            window.addEventListener("load", () => requestAnimationFrame(() => {
                if (queue) queue.scrollTop = previous.top;
                window.scrollTo(0, previous.y);
            }));
        }
        return {cursor: same ? previous.cursor : null, ids: saved.queue?.ids || []};
    }

})();
