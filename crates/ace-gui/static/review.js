// A review belongs to one tab. Every event consumes its interval so adding
// the events for one renderer gives just the time spent in that renderer.
(() => {
    function randomId() {
        // crypto.randomUUID requires HTTPS, but getRandomValues works on the dev stack too.
        const bytes = crypto.getRandomValues(new Uint8Array(16));
        bytes[6] = (bytes[6] & 15) | 64;
        bytes[8] = (bytes[8] & 63) | 128;
        return Array.from(bytes, (v, i) =>
            ([4, 6, 8, 10].includes(i) ? "-" : "") + v.toString(16).padStart(2, "0")).join("");
    }

    class Review {
        constructor(now, send) {
            this.now = now;
            this.send = send;
            this.focused = true;
            this.until = 0;
        }

        tick() {
            if (!this.current && !this.waiting) return;
            const now = this.now();
            const elapsed = now - this.last;
            if (!this.focused) this.time.hidden_ms += elapsed;
            else if (this.waiting) this.time.wait_ms += elapsed;
            else {
                // A delayed timer must not give a sleeping tab extra active time.
                const active = Math.max(0, Math.min(now, this.until) - this.last);
                this.time.active_ms += active;
                this.time.idle_ms += elapsed - active;
            }
            this.last = now;
        }

        focus(focused) {
            this.tick();
            this.focused = focused;
            if (!focused) this.until = 0;
        }

        interact() {
            this.tick();
            if (this.focused && !this.waiting) this.until = this.now() + 60000;
        }

        wait() {
            // A first preview or incoming transfer has no visible evidence yet.
            if (this.current) this.tick();
            else {
                this.last = this.now();
                this.time = {active_ms: 0, wait_ms: 0, hidden_ms: 0, idle_ms: 0};
            }
            this.waiting = true;
            this.until = 0;
        }

        pause() {
            this.tick();
            this.waiting = false;
            this.until = 0;
        }

        abandon() {
            this.record("review", "abandon");
            this.current = null;
        }

        leave(phase = "checkpoint") {
            if (!this.current) return;
            this.record("review", phase);
            const transfer = {...this.current, left: this.last};
            this.current = null;
            return transfer;
        }

        begin(alert, screen, transfer) {
            this.current = transfer ? {...transfer, screen} : {alert, screen, review_id: randomId(), seq: 0};
            this.last = this.now();
            const gap = transfer ? Math.max(0, this.last - transfer.left) : 0;
            const hidden = this.waiting ? Math.min(this.time.hidden_ms, gap) : 0;
            this.waiting = false;
            this.time = {active_ms: 0, wait_ms: gap - hidden, hidden_ms: hidden, idle_ms: 0};
        }

        show(alert, screen, requested, transfer, switched = false) {
            if (!this.focused) return;
            if (this.current?.alert === alert) {
                if (this.current.screen === screen && !this.waiting) return;
                transfer = this.leave();
            } else this.abandon();
            const resume = transfer?.alert === alert;
            this.begin(alert, screen, resume ? transfer : null);
            this.until = this.last + 60000;
            this.record("exposure", switched ? "switch" : resume ? "checkpoint" : "start",
                resume || requested == null ? null : this.last - requested);
        }

        record(kind, phase = "checkpoint", first_ms = null) {
            if (!this.current) return;
            this.tick();
            const {alert, screen, review_id} = this.current;
            const timing = {seq: ++this.current.seq, phase, first_ms, ...this.time};
            this.send({alert, screen, review_id, kind, timing});
            this.time = {active_ms: 0, wait_ms: 0, hidden_ms: 0, idle_ms: 0};
        }

        submit() {
            return this.leave("submit");
        }
    }
    if (typeof document === "undefined") {
        module.exports = {Review};
        return;
    }

    // Failure to generate IDs must leave all the form handlers alone.
    try {
        randomId();
    } catch {
        return;
    }
    const workspace = document.body.dataset.workspace;
    const endpoint = "/workspace/metrics?workspace=" + encodeURIComponent(workspace);
    const now = () => Math.floor(performance.timeOrigin + performance.now());
    const focused = () => document.visibilityState === "visible" && document.hasFocus();
    const investigation = path => path.match(/^\/alerts\/([0-9a-f-]{36})(?:\/(?:observables|results)\/\d+)?$/i)?.[1];
    const alert = investigation(location.pathname);
    const preview = document.getElementById("alert-preview");
    const inline = preview?.tagName === "SECTION";
    const dialog = document.getElementById("disposition-dialog");
    const form = document.getElementById("disposition-review");
    const result = document.querySelector(".bulk-result");
    const storageKey = "ace-review";
    let pending, returning, navigation, batch, timer;

    function flush() {
        if (!batch) return;
        clearTimeout(timer);
        const count = batch.events.length;
        const body = JSON.stringify(batch);
        batch = null;
        fetch(endpoint, {
            body, method: "POST", keepalive: true, redirect: "error",
            headers: {"Content-Type": "application/json"}, signal: AbortSignal.timeout(3000),
        }).then(response => {
            if (!response.ok) console.warn("Workspace measurements refused", response.status, count);
        }).catch(error => console.warn("Workspace measurements lost", error.name, count));
    }

    let paused;
    let review = new Review(now, ({alert, screen, review_id, kind, timing}) => {
        if (batch && (batch.review_id !== review_id || batch.screen !== screen || batch.events.length >= 16)) flush();
        if (!batch) {
            batch = {version: 1, screen, alert, review_id, events: []};
            // Keep the original Classic payload for older servers.
            if (workspace !== "classic") {
                batch.workspace_version = Number(document.body.dataset.workspaceVersion);
            }
            timer = setTimeout(flush, 100);
        }
        const history = kind === "exposure" && screen === "preview" && !dialog?.open &&
            preview?.dataset.alert === alert ? visibleHistory?.dataset.history : undefined;
        batch.events.push({id: randomId(), kind, timing, history});
    });

    // A narrow viewport or long warning can put history below the fold.
    // Record it once it actually enters the focused preview.
    let visibleHistory;
    if (workspace === "recognition" && inline && window.IntersectionObserver) {
        const observer = new IntersectionObserver(entries => {
            for (const entry of entries) {
                if (!entry.target.isConnected) continue;
                visibleHistory = entry.isIntersecting ? entry.target : undefined;
                if (visibleHistory && focused() && !dialog?.open &&
                    review.current?.screen === "preview" && review.current.alert === preview.dataset.alert) {
                    review.record("exposure");
                }
            }
        });
        preview.addEventListener("ace-preview", () => {
            observer.disconnect();
            visibleHistory = undefined;
            const history = preview.querySelector("[data-history]");
            if (history) observer.observe(history);
        });
    }

    function visible() {
        review.focus(focused());
        if (!review.focused || !pending || paused) return;
        const {id, screen, requested: started, transfer} = pending;
        pending = null;
        review.show(id, screen, started, transfer, transfer?.switchTo === workspace);
        if (screen === "preview") requested = null;
        if (result) review.pause();
        else if (form && !dialog) review.record("selection");
        else if (screen === "investigation") review.record("investigation");
        else if (screen === "queue") review.pause();
    }

    function enter() {
        navigation = returning = null;
        let transfer;
        try {
            const value = sessionStorage.getItem(storageKey);
            sessionStorage.removeItem(storageKey);
            const saved = JSON.parse(value);
            if (saved && saved.path === location.pathname && now() - saved.left < 60000) transfer = saved;
        } catch {
            // Storage can be disabled. Start an independent review on this page.
        }
        if (result) {
            // Only a retry of the same failed target continues an individual review.
            if (!transfer?.alert || result.querySelector(".done") ||
                result.querySelector("input[name=alert]")?.value !== transfer.alert) return;
            pending = {id: transfer.alert, screen: transfer.screen, transfer};
        } else if (alert) {
            pending = {id: alert, screen: "investigation", requested: Math.floor(performance.timeOrigin), transfer};
        } else if (form && !dialog) {
            const screen = form.elements.next.value.startsWith("/alerts/") ? "investigation" : "queue";
            pending = {id: target(), screen, transfer};
        } else if (transfer?.switchTo) {
            pending = {id: transfer.alert, screen: "queue", transfer};
        } else if ((workspace === "triage" || workspace === "casefile" || workspace === "console") && inline && transfer?.screen === "investigation") {
            // Queue restores the cursor after this script runs. Wait for its evidence.
            returning = transfer;
        }
        // A hidden tab may not get an animation frame until it regains focus.
        review.focus(focused());
        if (transfer) review.wait();
        requestAnimationFrame(visible);
    }

    document.addEventListener("visibilitychange", () => {
        visible();
        if (document.hidden) flush();
    });
    window.addEventListener("focus", visible);
    window.addEventListener("blur", () => review.focus(false));
    for (const type of ["keydown", "pointerdown", "wheel", "touchmove", "input"]) {
        document.addEventListener(type, event => {
            if (event.isTrusted && (alert || preview?.open || inline && preview.dataset.alert || dialog?.open || (form && !dialog))) review.interact();
        }, {capture: true, passive: true});
    }

    let requested;
    function unsuccessfulPreview(id, kind, phase) {
        const clock = paused || review;
        if (clock.current) clock.record(kind, phase);
        else if (returning && phase === "error") {
            // Retry continues this investigation from the error, without an exposure yet.
            clock.tick();
            clock.begin(id, "preview", returning);
            returning = clock.leave(phase);
        } else if (requested != null) {
            // A request that never showed evidence isn't a timed review.
            clock.tick();
            clock.send({alert: id, screen: "preview", review_id: randomId(), kind,
                timing: {seq: 1, phase, first_ms: null, ...clock.time}});
        }
        clock.pause();
        requested = null;
    }
    preview?.addEventListener("ace-preview", event => {
        const id = preview.dataset.alert;
        switch (event.detail) {
            case "request":
                pending = null;
                if (returning?.alert !== id) returning = null;
                if (review.current?.alert !== id) review.abandon();
                review.wait();
                requested = now();
                break;
            case "ready":
                pending = {id, screen: "preview", requested, transfer: returning};
                returning = null;
                requestAnimationFrame(visible);
                break;
            case "error":
                unsuccessfulPreview(id, "review", "error");
                break;
            case "close":
                pending = null;
                unsuccessfulPreview(id, "cancellation", "checkpoint");
        }
    });

    function target() {
        const ids = form.querySelectorAll("[name=alert]");
        return ids.length === 1 ? ids[0].value : null;
    }
    function openDialog() {
        visible();
        const id = target();
        if (inline && preview.dataset.alert && id !== preview.dataset.alert) {
            // The bulk dialog covers the preview. Charge its time only to the checked rows.
            paused = review;
            paused.tick();
            review = new Review(now, paused.send);
        }
        review.show(id, alert ? "investigation" : "queue", null);
        review.interact();
        review.record("selection");
    }
    form?.addEventListener("ace-review", openDialog);
    function resumePreview() {
        review = paused;
        paused = null;
        review.last = now();
        if (document.getElementById("cursor").elements.alert.disabled) {
            pending = null;
            review.abandon();
            return;
        }
        visible();
        review.interact();
    }
    // close fires asynchronously, sometimes after the next review has opened.
    function cancel() {
        // Workbench blocks Escape during a save. Only ace-submitted can resume the preview.
        if (inline && dialog.inert) return;
        review.record("cancellation");
        // A new bulk selection can name a different set of alerts.
        if (paused || review.current?.alert === null) review.abandon();
        else if (!alert && !inline) review.pause();
        if (paused) resumePreview();
        else if (inline && preview.dataset.alert) review.show(preview.dataset.alert, "preview", null);
    }
    dialog?.addEventListener("cancel", cancel);
    dialog?.querySelector("a").addEventListener("click", cancel);
    window.addEventListener("submit", event => {
        if (event.defaultPrevented || !review.current) return;
        if (result?.contains(event.target)) {
            navigation = {path: location.pathname};
            review.wait();
            return;
        }
        const confirmation = event.target === form;
        if (!confirmation && (!alert || review.current.alert !== alert || event.target.method !== "post")) return;
        // Withdraw overrides the destination. SVS buttons named "action" hide the form.action property.
        const destination = event.submitter?.getAttribute("formaction") || event.target.getAttribute("action");
        const action = new URL(destination || location.href, location.href);
        if (!confirmation) {
            if (action.origin !== location.origin) return;
            const path = "/alerts/" + alert;
            if (action.pathname.startsWith(path + "/") || action.pathname === "/alerts/owner" ||
                action.pathname === "/preferences/alert-section" ||
                /^\/signatures\/tuning\/requests\/\d+\/withdraw$/.test(action.pathname)) {
                navigation = {path: event.target.elements?.return_to?.value === "result" ? location.pathname : path};
                review.wait();
            }
            return;
        }
        const id = review.current.review_id;
        form.addEventListener("formdata", event => event.formData.set("review_id", id), {once: true});
        navigation = {path: action.pathname, submitted: review.submit()};
        flush();
    });

    form?.addEventListener("ace-submitted", event => {
        // An inline result has no pagehide to consume the handoff.
        const transfer = navigation?.submitted;
        navigation = null;
        if (paused) resumePreview();
        else if (event.detail && transfer?.alert === preview.dataset.alert) {
            review.show(transfer.alert, "preview", null, transfer);
        }
    });

    document.addEventListener("click", event => {
        if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        const link = event.target.closest("a[href]");
        if (workspace === "casefile" && alert && link?.matches(".alert[data-init] #analysis #alert-tree .result > a.summary")) {
            // Capture runs before the report toggles the link.
            if (review.current?.alert === alert && link.getAttribute("aria-expanded") !== "true") {
                review.record("evidence_expansion");
            }
            return;
        }
        if (alert && review.current?.alert === alert &&
            event.target.closest("main details.section:not([open]) > summary, main .analysis-view details:not([open]) > summary")) {
            review.record("evidence_expansion");
        }
        if (!link || dialog?.contains(link) || link.target || link.hasAttribute("download") || link.hasAttribute("data-preview") ||
            link.origin !== location.origin || (link.pathname === location.pathname && link.search === location.search)) return;
        const id = investigation(link.pathname);
        const queue = (workspace === "triage" || workspace === "casefile" || workspace === "console") && alert && review.current?.alert === alert &&
            link.matches("#bench-tabs > a") && link.pathname === "/";
        if (queue || (id && id === review.current?.alert && !form?.contains(link))) {
            navigation = {path: link.pathname};
            review.wait();
        } else if (review.current) {
            if (form?.contains(link)) review.record("cancellation");
            review.abandon();
        }
    }, true);
    document.addEventListener("ace-switch", event => {
        navigation = {path: location.pathname, switchTo: event.detail};
        review.wait();
    });
    window.addEventListener("pagehide", () => {
        const transfer = navigation?.submitted ?? review.leave();
        flush();
        if (transfer && navigation) {
            try {
                const {path, switchTo} = navigation;
                sessionStorage.setItem(storageKey, JSON.stringify({...transfer, path, switchTo}));
            } catch {
                // The previous interval stays incomplete if the next page cannot resume it.
            }
        }
    });
    window.addEventListener("pageshow", event => {
        if (event.persisted) enter();
    });
    enter();
})();
