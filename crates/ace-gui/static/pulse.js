// A range filters this page only. Comparing rows and reviewing one alert
// use separate controls. Neither reads a target from the chart.
(() => {
    const $ = selector => document.querySelector(selector);
    const all = selector => Array.from(document.querySelectorAll(selector));
    const node = (tag, text, name) => {
        const element = document.createElement(tag);
        element.textContent = text;
        if (name) element.className = name;
        return element;
    };
    const feedback = message => $("#feedback").textContent = message;
    const queue = $("#alert-page");
    const plot = $("#plot");
    const dates = $("#window");
    const limit = Number($("#activity").dataset.limit);
    const rows = () => all(".feed tr");
    const box = row => row.querySelector("[data-compare]");
    const selected = () => rows().filter(row => !row.hidden && box(row).checked);
    const at = row => Number(row.dataset.at);
    const iso = time => new Date(time).toISOString();
    const stamp = time => iso(time).slice(0, 19).replace("T", " ");
    const dateInput = time => iso(time).slice(0,19).replace(/:00$/, "");
    const hour = 3600000;
    let hours = 0, range, start, end;
    const percent = time => 100 * (time - start) / (end - start) + "%";
    const source = queue => {
        const lane = ["email", "endpoint", "identity", "cloud"].indexOf(queue.toLowerCase());
        return lane < 0 ? 4 : lane;
    };
    const count = n => n + (n === 1 ? " alert" : " alerts");

    function selection() {
        const n = selected().length;
        $("#combine").disabled = n === 0 || n > limit;
        $("#combine").textContent = n > limit ? "Select up to " + limit :
            n ? "Combine " + count(n) : "Combine selected alerts";
    }
    queue.addEventListener("change", selection);
    // A single group selection may update every checkbox on the page.
    let changing = false;
    queue.addEventListener("pulse-check", () => {
        if (changing) return;
        changing = true;
        queueMicrotask(() => {
            changing = false;
            selection();
        });
    });

    function highlight([lo, hi]) {
        const band = $("#band");
        band.hidden = hi < start || lo > end;
        band.style.left = percent(Math.max(lo, start));
        band.style.width = 100 * Math.max(0, Math.min(hi, end) - Math.max(lo, start)) / (end - start) + "%";
    }

    function draw() {
        const page = rows();
        $(".chart").hidden = !page.length;
        $("#clear-range").hidden = !range;
        if (range) $("#clear-range").textContent = range.map(stamp).join(" – ") + " UTC ×";
        // A newer event can move the preset past an explicit UTC selection.
        if (page.length && hours && range && range[0] < at(page[0]) - hours * hour) hours = 0;
        for (const button of all("[data-hours]")) {
            button.setAttribute("aria-pressed", Number(button.dataset.hours) === hours);
        }
        $("#matches").textContent = "";
        $("#interval").textContent = "UTC · Current page";
        if (page.length) {
            end = at(page[0]);
            start = hours ? end - hours * hour : Math.min(at(page.at(-1)), end - 1000);
            const [lo, hi] = range ?? [start, end];
            const visible = page.filter(row => {
                const time = at(row);
                row.hidden = time < lo || time > hi;
                return !row.hidden;
            });
            $("#matches").textContent = count(visible.length);
            $("#interval").textContent = stamp(start) + " – " + stamp(end) + " UTC";
            dates.elements.start.defaultValue = dateInput(lo);
            dates.elements.end.defaultValue = dateInput(hi);
            if (!$("#dates").open) dates.reset();
            const events = page.filter(row => at(row) >= start);
            $("#scope").textContent = count(events.length) + (hours ? " in " + hours + " hours" : " on this page");
            const groups = Map.groupBy(events, row => row.dataset.queue);
            const lanes = [...groups.keys()];
            lanes.sort((a,b) => source(a) - source(b) || a.localeCompare(b));
            $("#lanes").replaceChildren();
            const band = node("div", "");
            band.id = "band";
            band.hidden = !range;
            plot.replaceChildren(band);
            if (range) highlight(range);
            const width = plot.clientWidth;
            const steps = width < 540 ? 3 : 6;
            $(".ticks").replaceChildren();
            for (let i = 0; i <= steps; i++) {
                const time = start + (end - start) * i / steps;
                const tick = node("time", stamp(time).slice(end - start > 24*hour ? 5 : 11, end-start < 6*60000 ? 19 : 16));
                tick.style.left = percent(time);
                $(".ticks").append(tick);
                const grid = node("span", "", "grid");
                grid.style.left = percent(time);
                plot.append(grid);
            }
            for (const name of lanes) {
                const group = groups.get(name);
                const label = node("div", name, "lane");
                label.title = name;
                label.dataset.lane = source(name);
                label.append(node("small", group.length));
                $("#lanes").append(label);
                const line = node("div", "", "track");
                line.dataset.lane = source(name);
                plot.append(line);
                let last, point, n;
                for (const row of group) {
                    row.dataset.lane = source(name);
                    const time = at(row);
                    if (point && (last-time)*width/(end-start) < 28 && row.hidden === point.disabled) {
                        point.textContent = ++n;
                        point.setAttribute("aria-label", name + " · " + count(n) + " near " + stamp(last) + " UTC");
                        point.title = name + " · " + count(n) + " near " + stamp(last) + " UTC";
                        continue;
                    }
                    last = time;
                    n = 1;
                    point = node("button", "", "point");
                    point.style.left = percent(time);
                    point.title = name + " · " + stamp(time) + " UTC · " + row.querySelector("a").textContent;
                    point.disabled = row.hidden;
                    point.addEventListener("click", () => row.querySelector("a").focus());
                    line.append(point);
                }
            }
        }
        selection();
    }

    function apply(next, span = hours) {
        hours = span;
        range = next;
        draw();
        const url = new URL(location.href);
        url.hash = "pulse=" + [hours, ...(range || [])].join(",");
        history.pushState(history.state, "", url);
    }
    function restore() {
        const [span, lo, hi] = location.hash.startsWith("#pulse=") ?
            location.hash.slice(7).split(",").map(Number) : [];
        hours = [2,6,24].includes(span) ? span : 0;
        range = lo <= hi && isFinite(new Date(lo)) && isFinite(new Date(hi)) ? [lo,hi] : undefined;
        draw();
    }
    addEventListener("popstate", restore);
    for (const button of all("[data-hours]")) {
        button.addEventListener("click", () => apply(null, Number(button.dataset.hours)));
    }
    $("#clear-range").addEventListener("click", () => apply(null));
    dates.addEventListener("submit", event => {
        event.preventDefault();
        const lo = dates.elements.start.valueAsNumber;
        const hi = dates.elements.end.valueAsNumber;
        if (hi < lo) return feedback("The end must be at or after the start.");
        feedback("");
        $("#dates").open = false;
        apply([lo, hi + 999], lo >= start && hi <= end ? hours : 0);
        $("#clear-range").focus();
    });
    let drag;
    function timeAt(event) {
        const bounds = plot.getBoundingClientRect();
        if (event.clientX <= bounds.left + 1) return start;
        if (event.clientX >= bounds.right - 1) return end;
        return start + (event.clientX - bounds.left) / bounds.width * (end-start);
    }
    plot.addEventListener("pointerdown", event => {
        if (event.button !== 0 || !event.isPrimary || event.target.closest("button")) return;
        plot.setPointerCapture(event.pointerId);
        drag = timeAt(event);
    });
    plot.addEventListener("pointermove", event => {
        if (drag == null || !event.isPrimary) return;
        highlight([drag,timeAt(event)].sort((a,b) => a-b));
    });
    plot.addEventListener("pointerup", event => {
        if (drag == null || !event.isPrimary) return;
        const step = end-start >= hour ? 60000 : 1000;
        const [lo, hi] = [drag,timeAt(event)].sort((a,b) => a-b);
        drag = null;
        const snap = time => Math.round(time/step)*step;
        apply([lo === start ? start : Math.min(end, snap(lo)),
            hi === end ? end : Math.max(start, snap(hi) + 999)]);
    });
    plot.addEventListener("pointercancel", () => { drag = null; draw(); });
    addEventListener("resize", draw);
    restore();

    const session = $("#activity").dataset.pulseSession;
    const pins = new Map();
    const copy = $("#copy");
    const cursor = $("#cursor");
    let request, preview;
    const sources = () => [...new Set(pins.values())];
    function save() {
        $("#show-handoff b").textContent = pins.size;
        try {
            sessionStorage.setItem("ace-pulse", JSON.stringify({session, ids:[...pins]}));
        } catch {
            feedback("Browser storage unavailable. Pins last until this page closes.");
        }
    }
    try {
        const saved = JSON.parse(sessionStorage.getItem("ace-pulse"));
        if (saved?.session === session) {
            for (const [key, id] of saved.ids) pins.set(key,id);
        }
    } catch {
        pins.clear();
    }
    save();

    function clearEvidence() {
        request?.abort();
        copy.disabled = true;
        preview = undefined;
        $("#events").replaceChildren();
        $("#sources").replaceChildren();
        $("#pins").replaceChildren();
        $("#sequence h1").textContent = "Event sequence";
        if (cursor) {
            cursor.hidden = true;
            $("#target").replaceChildren();
            cursor.elements.alert.value = "";
            delete cursor.elements.alert.dataset.title;
            delete cursor.elements.alert.dataset.version;
        }
    }
    function show(id) {
        clearEvidence();
        if (cursor) cursor.elements.comment.value = "";
        feedback("");
        for (const panel of ["activity","sequence","handoff"]) $("#" + panel).hidden = panel !== id;
        for (const section of ["activity","handoff"]) {
            const tab = $("#show-" + section);
            if (id === section || section === "activity" && id === "sequence") tab.setAttribute("aria-current","page");
            else tab.removeAttribute("aria-current");
        }
        scrollTo(0,0);
        if (id === "activity") draw();
        else $("#" + id + " h1").focus({preventScroll:true});
    }
    function unavailable() {
        clearEvidence();
        $("#notes").value = "";
        if (cursor) {
            cursor.elements.alert.disabled = true;
            $("#disposition-review").dispatchEvent(new Event("ace-refresh"));
        }
        pins.clear();
        save();
        feedback("Access lost. Reload to check your permissions.");
    }
    async function load(ids) {
        request?.abort();
        const current = request = new AbortController();
        const body = new URLSearchParams({session});
        for (const id of ids) body.append("alert",id);
        feedback("Checking sources…");
        try {
            const response = await fetch("/alerts/pulse", {
                method:"POST", body, redirect:"error", headers:{"Datastar-Request":"true"},
                signal:AbortSignal.any([current.signal,AbortSignal.timeout(8000)])
            });
            if (current.signal.aborted) return;
            if ([401,403].includes(response.status)) return unavailable();
            if (!response.ok) throw Error("Evidence unavailable");
            const data = await response.json();
            if (current.signal.aborted) return;
            feedback("");
            return data;
        } catch {
            if (current.signal.aborted) return;
            clearEvidence();
            feedback("Could not check sources. Reopen this view to retry.");
        }
    }

    const leaving = () => !cursor?.elements.comment.value || confirm("Discard the draft?");
    const key = event => event.href + (event.source === "Alert created" ? ":arrival" : "");
    const clean = text => text.replace(/[\u0000-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]/g," ");
    function entry(event, handoff) {
        const arrival = event.source === "Alert created";
        const item = node("li", "", arrival ? "arrival" : "");
        const time = node("time",stamp(Date.parse(event.at)).slice(5) + (handoff ? " UTC" : ""));
        const title = node("div", (arrival ? "Alert created · " : "") + clean(event.text));
        const link = node("a",event.source + " / " + event.alert + " ↗");
        link.href = event.href;
        title.append(link);
        const id = key(event);
        const button = node("button", "", "pin");
        function update() {
            button.setAttribute("aria-pressed",pins.has(id));
            button.textContent = pins.has(id) ? "Unpin" : "Pin";
            button.setAttribute("aria-label",button.textContent + " " + event.text);
        }
        update();
        button.addEventListener("click", () => {
            if (!pins.delete(id)) {
                const alerts = sources();
                if (!alerts.includes(event.alert) && alerts.length >= limit) {
                    return feedback("Unpin an alert before adding another.");
                }
                pins.set(id,event.alert);
            }
            save();
            if (handoff) openHandoff();
            else update();
        });
        item.append(time,title,button);
        return item;
    }
    function checkTarget() {
        if (!cursor || cursor.hidden) return;
        const field = cursor.elements.alert;
        const row = selected().find(row => box(row).value === field.value);
        if (!row || box(row).dataset.version !== field.dataset.version) {
            field.disabled = true;
            cursor.querySelector("fieldset").disabled = true;
            $("#disposition-review").dispatchEvent(new Event("ace-refresh"));
            feedback("The selection changed. Return to Activity and check the sources again.");
        }
    }
    function target() {
        if (!cursor || cursor.hidden) return;
        if (cursor.elements.comment.value && cursor.elements.alert.value !== $("#target").value) {
            if (!confirm("Discard the draft and review another alert?")) {
                $("#target").value = cursor.elements.alert.value;
                return;
            }
            cursor.elements.comment.value = "";
        }
        const option = $("#target").selectedOptions[0];
        const field = cursor.elements.alert;
        field.value = option.value;
        field.dataset.title = option.dataset.title;
        field.dataset.version = option.dataset.version;
        field.disabled = false;
        cursor.querySelector("fieldset").disabled = false;
        checkTarget();
    }
    $("#target")?.addEventListener("change", target);
    $("#combine").addEventListener("click", async () => {
        // A poll can change even the first target while the sequence loads.
        const versions = new Map(selected().map(row => [box(row).value, box(row).dataset.version]));
        const ids = [...versions.keys()];
        show("sequence");
        const events = await load(ids);
        if (!events) return;
        const titles = new Map();
        for (const event of events) {
            $("#events").append(entry(event,false));
            if (event.source !== "Detection") titles.set(event.alert,event.text);
        }
        if (titles.size !== ids.length) feedback("Some alerts are no longer available.");
        if (!titles.size) return;
        $("#sequence h1").textContent = titles.values().next().value;
        for (const [id,text] of titles) {
            const link = node("a",text);
            link.href = "/alerts/" + id;
            link.append(node("small",id + " ↗"));
            $("#sources").append(link);
            if (cursor) {
                const option = new Option(id + " · " + text,id);
                option.dataset.title = text;
                option.dataset.version = versions.get(id);
                $("#target").append(option);
            }
        }
        if (cursor) {
            cursor.hidden = false;
            target();
        }
    });

    function report(events) {
        const lines = ["Shift handoff · " + $("#username").textContent];
        if ($("#notes").value) lines.push($("#notes").value);
        for (const e of events) lines.push(stamp(Date.parse(e.at)) + " UTC · " + e.source +
            " · " + clean(e.text) + "\n" + location.origin + e.href);
        return lines.join("\n\n");
    }
    async function openHandoff(copying = false) {
        const previous = preview;
        show("handoff");
        if (!pins.size) return feedback("Select alerts and pin findings in the event sequence.");
        const events = await load(sources());
        if (!events) return;
        const available = events.filter(event => pins.has(key(event)));
        if (available.length < pins.size) {
            pins.clear();
            for (const event of available) pins.set(key(event), event.alert);
            save();
            feedback("Removed unavailable evidence. Review the remaining pins.");
        }
        if (!pins.size) return;
        preview = available;
        for (const event of available) $("#pins").append(entry(event,true));
        copy.disabled = false;
        if (!copying) return;
        if (JSON.stringify(previous) !== JSON.stringify(available)) {
            return feedback("Evidence changed. Review it again before copying.");
        }
        try {
            await navigator.clipboard.writeText(report(available));
            if (preview === available) feedback("Handoff copied.");
        } catch {
            if (preview === available) feedback("Clipboard unavailable. Nothing was copied.");
        }
    }

    $("#show-handoff").addEventListener("click", () => leaving() && openHandoff());
    copy.addEventListener("click", () => openHandoff(true));
    for (const button of all("#show-activity, .back")) button.addEventListener("click", () => leaving() && show("activity"));
    window.addEventListener("pagehide", () => {
        $("#notes").value = "";
        show("activity");
    });

    document.addEventListener("datastar-fetch", event => {
        const {el,type,argsRaw} = event.detail;
        if (el !== queue) return;
        if (type === "error" && ["401", "403"].includes(argsRaw.status)) unavailable();
        if (type !== "datastar-patch-elements") return;
        queueMicrotask(() => {
            if ($("#workspace-notice a")) return unavailable();
            draw();
            checkTarget();
        });
    }, true);
})();
