(() => {
    const queue = document.getElementById("alert-page");
    const palette = document.getElementById("commands");
    const search = document.getElementById("command-search");
    const results = document.getElementById("command-list");
    const cursor = document.getElementById("cursor");
    const bulk = document.getElementById("bulk");
    const checked = () => Array.from(queue.querySelectorAll('input[name=alert]:checked'));
    const collapsed = new Set();
    const count = document.getElementById("checked-count");
    for (const event of ["change", "ace-select"]) {
        queue?.addEventListener(event, () => queueMicrotask(restoreGroups));
    }

    function expand(button, open) {
        button.setAttribute("aria-expanded", String(open));
        for (const row of button.closest("tbody").querySelectorAll("tr[id]")) row.hidden = !open;
    }
    queue?.addEventListener("click", event => {
        if (event.target.closest("#commonality-panel button[data-ids]")) queueMicrotask(restoreGroups);
        const button = event.target.closest("[data-rule]");
        if (!button) return;
        // Keep checked targets and the current preview in sight.
        const open = collapsed.has(button.dataset.rule);
        if (!open && button.closest("tbody").querySelector(":checked, [aria-current]")) {
            document.getElementById("group-notice").textContent = "Untick this rule's alerts and move the preview to another row before collapsing.";
            return;
        }
        document.getElementById("group-notice").textContent = "";
        if (open) collapsed.delete(button.dataset.rule);
        else collapsed.add(button.dataset.rule);
        expand(button, open);
    });
    function restoreGroups() {
        if (count) count.textContent = checked().length + " checked";
        for (const button of queue.querySelectorAll("[data-rule]")) {
            if (button.closest("tbody").querySelector(":checked, [aria-current]")) collapsed.delete(button.dataset.rule);
            expand(button, !collapsed.has(button.dataset.rule));
        }
    }

    // Read the same rendered tree the analyst sees. Keep the filter outside the
    // fragment so that a live replacement cannot reset it or take keyboard focus.
    const filter = document.getElementById("observable-type");
    const table = document.querySelector("#observable-table tbody");
    const rows = new Map();
    function filterRows() {
        const type = filter.value;
        for (const row of rows.values()) {
            const hide = type !== "" && row.cells[0].textContent !== type;
            if (row.hidden !== hide) row.hidden = hide;
        }
    }
    function observables() {
        const nodes = document.querySelectorAll("#alert-tree li.observable[id]");
        const ids = new Set(Array.from(nodes, node => node.id));
        for (const [id, row] of rows) {
            if (!ids.has(id)) {
                row.remove();
                rows.delete(id);
            }
        }
        const types = new Set();
        let next = table.firstElementChild;
        for (const node of nodes) {
            const type = node.querySelector(".type").textContent;
            const value = node.querySelector(".value").textContent;
            types.add(type);
            let row = rows.get(node.id);
            if (!row) {
                row = document.createElement("tr");
                row.insertCell();
                const link = document.createElement("a");
                link.href = "#" + node.id;
                row.insertCell().append(link);
                rows.set(node.id, row);
            }
            if (row.cells[0].textContent !== type) row.cells[0].textContent = type;
            const link = row.cells[1].firstElementChild;
            if (link.textContent !== value) link.textContent = value;
            if (row === next) next = next.nextElementSibling;
            else if (row.isConnected && table.moveBefore) table.moveBefore(row, next);
            else table.insertBefore(row, next);
        }
        const options = [...types].sort();
        if (filter.length !== options.length + 1 || options.some((type, i) => filter.options[i + 1].value !== type)) {
            const previous = filter.value;
            filter.replaceChildren(new Option("All types", ""), ...options.map(type => new Option(type, type)));
            if (types.has(previous)) filter.value = previous;
        }
        filterRows();
    }
    if (filter) {
        observables();
        filter.addEventListener("change", filterRows);
        new MutationObserver(observables).observe(document.getElementById("alert-tree"), {
            subtree: true, childList: true, characterData: true
        });
    }

    // Commands invoke existing controls. Never reconstruct a write URL or carry
    // a selection from one list revision into another.
    function commands() {
        const items = [];
        const add = (label, control, group) => {
            if (control && !control.matches(":disabled") && !control.closest("[hidden]")) {
                items.push({label, control, group});
            }
        };
        const boxes = queue ? checked() : [];
        const decision = boxes.length ? bulk : cursor || document.querySelector("form.disposition");
        const owner = boxes.length ? bulk : cursor || document.querySelector("form.ownership");
        const current = cursor ? cursor.elements.alert.dataset.title : document.querySelector(".alert-header h1")?.textContent;
        const id = cursor ? cursor.elements.alert.value : location.pathname.split("/")[2];
        const target = boxes.length ? boxes.length + " checked" : current && current + " · " + id.slice(0, 8);
        if (target && !document.querySelector("#workspace-notice a") && !bulk?.querySelector("button.primary:disabled")) {
            const choice = decision?.elements.disposition?.value;
            if (choice) add("Review disposition · " + choice, decision.querySelector("button.primary"), target);
            add("Take ownership", owner?.querySelector('button[name=owner][value=me]'), target);
        }
        if (cursor && !cursor.querySelector("fieldset").disabled) {
            add("Investigate " + cursor.elements.alert.dataset.title, document.getElementById("investigate"), "Current alert");
        }
        for (const tab of document.querySelectorAll("#bench-tabs a:not([aria-current])")) {
            add(tab.textContent, tab, "Open tabs");
        }
        for (const link of document.querySelectorAll("[data-preview]")) {
            add(link.textContent + " · " + link.dataset.preview.slice(0, 8), link, "Alerts on this page");
        }
        for (const link of document.querySelectorAll(".bench-evidence a, .sections a, .account > a")) {
            add(link.textContent, link, "Go to");
        }
        return items;
    }

    // The modal stops input on the queue. A pending save can still finish and
    // change its selection, so check IDs and decision versions again on Enter.
    function selection() {
        return queue ? checked().map(box => box.value + ":" + box.dataset.version).join(",") : "";
    }
    let items, matches, active, targets;
    function focusOption(index) {
        const buttons = results.querySelectorAll("button");
        if (!buttons.length) return;
        buttons[active]?.setAttribute("aria-selected", "false");
        active = (index + buttons.length) % buttons.length;
        const button = buttons[active];
        button.setAttribute("aria-selected", "true");
        search.setAttribute("aria-activedescendant", button.id);
        button.scrollIntoView({block: "nearest"});
    }
    function draw() {
        const query = search.value.trim().toLowerCase();
        results.replaceChildren();
        search.removeAttribute("aria-activedescendant");
        matches = items.filter(item => item.label.toLowerCase().includes(query));
        let previous;
        for (const [i, item] of matches.entries()) {
            if (item.group !== previous) {
                const heading = document.createElement("h3");
                heading.textContent = previous = item.group;
                results.append(heading);
            }
            const button = document.createElement("button");
            button.id = "command-" + i;
            button.type = "button";
            button.tabIndex = -1;
            button.setAttribute("role", "option");
            button.setAttribute("aria-label", item.group + ", " + item.label);
            button.textContent = item.label;
            button.addEventListener("click", () => run(item));
            results.append(button);
        }
        if (!matches.length) results.textContent = "No matching commands or alerts.";
        focusOption(0);
    }
    function run(item) {
        if (!item || !palette.open) return;
        palette.close();
        if (selection() === targets && item.control.isConnected && !item.control.matches(":disabled") && !item.control.closest("[hidden]")) {
            item.control.click();
        }
    }
    function show() {
        if (document.querySelector("dialog[open]")) return;
        targets = selection();
        items = commands();
        search.value = "";
        palette.showModal();
        draw();
    }
    document.getElementById("show-commands").addEventListener("click", show);
    document.getElementById("close-commands").addEventListener("click", () => palette.close());
    search.addEventListener("input", draw);
    document.addEventListener("keydown", event => {
        if (event.isComposing || event.defaultPrevented) return;
        if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k" &&
            !event.altKey && !event.shiftKey && !event.target.isContentEditable &&
            !event.target.closest("input:not([type=checkbox]),textarea,select")) {
            event.preventDefault();
            if (!event.repeat) show();
        }
        if (!palette.open) return;
        event.stopImmediatePropagation();
        if (event.target !== search) return;
        if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            focusOption(active + (event.key === "ArrowDown" ? 1 : -1));
        } else if (event.key === "Enter") {
            event.preventDefault();
            if (!event.repeat) run(matches[active]);
        }
    }, true);

    document.addEventListener("datastar-fetch", event => {
        const {el, type} = event.detail;
        if (type !== "datastar-patch-elements" && type !== "error") return;
        palette.close();
        if (type === "datastar-patch-elements" && el === queue) queueMicrotask(restoreGroups);
    }, true);
})();
