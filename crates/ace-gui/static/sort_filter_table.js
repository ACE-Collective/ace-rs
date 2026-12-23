// A table that sorts by a column when its header is clicked and filters by any column from a second
// header row, over rows the page has already loaded: a header link sorts, a caret marks the order.
// The server's list pages filter there; these tables are loaded whole, so this filters here.
//
//     const table = SortFilterTable.create({
//         table: element,                 // an empty <table>; the header and body are built in it
//         columns: [{
//             key, label, title,
//             kind: "text" | "number" | "percent" | "age" | "choice",
//             value(row),                 // what it sorts and filters on: text, a number (a percent as
//                                         //   0..1), an ISO time for "age", the option for "choice"
//             filterText(row),            // optional: the text a "text" filter searches instead
//             sort(row),                  // optional: what it sorts on instead of value(row)
//             desc,                       // optional: sort high to low on the first click
//             render(row),                // the cell's content: a Node or text
//             nowrap,
//             className,                  // optional: a class on the column's header and cells
//         }],
//         defaultFilters: {key: "value"}, // optional: what the table opens with (a filter a user cleared is "")
//         emptyText: "...",
//         decorate(tr, row),              // optional: after a row is built (click handlers)
//         keep(row),                      // optional: a filter of the page's own, ahead of the columns'
//         onChange(state),                // optional: after the user sorts or filters
//         onRender(shown, total),         // optional: after every render
//     });
//     table.setRows(rows); table.setState({sort, desc, filters}); table.render(); table.state;
//
// Filters: text matches what contains it, any case, and !text what does not. A number filter is
// a comparison or a range: >50, <=10, =3, 20-80. A percent is in percent (>90 is over 90%). An age
// takes d, h, m or w, days by default: <1d is within a day, >7d older than a week. A row with no
// value passes no number filter. In any column, * keeps the rows that have a value and !* those that
// have none.
(function() {
    "use strict";

    const UNITS = {
        number: {"": 1},
        percent: {"": 1, "%": 1},
        age: {"": 24, d: 24, h: 1, m: 1 / 60, w: 168},
    };
    const RANGE = /^(\d+(?:\.\d+)?)\s*([a-z%]*)\s*(?:-|\.\.)\s*(\d+(?:\.\d+)?)\s*([a-z%]*)$/i;
    const COMPARE = /^(>=|<=|>|<|=)?\s*(\d+(?:\.\d+)?)\s*([a-z%]*)$/i;
    const PLACEHOLDER = {text: "filter", number: "e.g. >0", percent: "e.g. <90%", age: "e.g. <1d", choice: ""};
    const DEBOUNCE_MS = 150;

    function el(tag, attrs, children) {
        const node = document.createElement(tag);
        Object.entries(attrs || {}).forEach(function([key, value]) {
            if (key === "text") { node.textContent = value; }
            else if (key === "class") { node.className = value; }
            else { node.setAttribute(key, value); }
        });
        (children || []).forEach(function(child) {
            if (child === null || child === undefined) { return; }
            node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
        });
        return node;
    }

    // a number filter as a test, or null when it does not parse
    function numberTest(raw, kind) {
        const units = UNITS[kind];
        const scale = function(n, unit) {
            unit = (unit || "").toLowerCase();
            return unit in units ? n * units[unit] : NaN;
        };
        let m = raw.match(RANGE);
        if (m) {
            const lo = scale(+m[1], m[2] || m[4]), hi = scale(+m[3], m[4] || m[2]);
            if (isNaN(lo) || isNaN(hi)) { return null; }
            return function(v) { return v >= Math.min(lo, hi) && v <= Math.max(lo, hi); };
        }
        m = raw.match(COMPARE);
        if (!m) { return null; }
        const n = scale(+m[2], m[3]);
        if (isNaN(n)) { return null; }
        switch (m[1] || "=") {
            case ">": return function(v) { return v > n; };
            case "<": return function(v) { return v < n; };
            case ">=": return function(v) { return v >= n; };
            case "<=": return function(v) { return v <= n; };
            default: return function(v) { return Math.abs(v - n) < 1e-6; };
        }
    }

    function blank(v) { return v === null || v === undefined || v === ""; }

    function present(column, row) { return !blank((column.filterText || column.value)(row)); }

    // a row's value in the units its filter is written in
    function measure(column, row, now) {
        const v = column.value(row);
        if (blank(v)) { return null; }
        if (column.kind === "percent") { return v * 100; }
        if (column.kind === "age") { return (now - dhTime.ms(v)) / 3.6e6; }
        return +v;
    }

    function sortKey(column, row) {
        if (column.sort) { return column.sort(row); }
        const v = column.value(row);
        if (blank(v)) { return null; }
        return column.kind === "age" ? dhTime.ms(v) : v;
    }

    function compare(a, b) {
        if (typeof a === "number" && typeof b === "number") { return a - b; }
        return String(a).localeCompare(String(b), undefined, {numeric: true, sensitivity: "base"});
    }

    function create(options) {
        const columns = options.columns;
        const byKey = {};
        columns.forEach(function(c) { byKey[c.key] = c; });
        const state = {sort: null, desc: false, filters: {}};
        let rows = [];
        // one per column: typing in a second box must not drop what the first is waiting to apply
        const timers = {};

        const thead = el("thead");
        const headRow = el("tr");
        const filterRow = el("tr", {class: "sft-filters"});
        const tbody = el("tbody");
        thead.append(headRow, filterRow);
        options.table.replaceChildren(thead, tbody);
        const inputs = {};

        function changed() {
            render();
            if (options.onChange) { options.onChange(api.state); }
        }

        function renderHead() {
            headRow.replaceChildren();
            columns.forEach(function(column) {
                const th = el("th", Object.assign(column.title ? {title: column.title} : {}, column.className ? {class: column.className} : {}));
                const link = el("a", {href: "#", class: "text-reset text-decoration-none sft-sort", text: column.label});
                link.addEventListener("click", function(event) {
                    event.preventDefault();
                    if (state.sort === column.key) { state.desc = !state.desc; }
                    else { state.sort = column.key; state.desc = !!column.desc; }
                    renderHead();
                    changed();
                });
                th.appendChild(link);
                if (state.sort === column.key) {
                    th.setAttribute("aria-sort", state.desc ? "descending" : "ascending");
                    th.appendChild(el("span", {class: "ms-1", "aria-hidden": "true", text: state.desc ? "▼" : "▲"}));
                }
                headRow.appendChild(th);
            });
        }

        function buildFilters() {
            filterRow.replaceChildren();
            columns.forEach(function(column) {
                const label = "Filter " + column.label;
                let input;
                if (column.kind === "choice") {
                    input = el("select", {class: "form-select form-select-sm", "aria-label": label});
                    input.dataset.choice = "1";
                    input.addEventListener("change", function() { setFilter(column.key, input.value); changed(); });
                } else {
                    input = el("input", {type: "text", class: "form-control form-control-sm", placeholder: PLACEHOLDER[column.kind || "text"],
                        "aria-label": label, title: column.kind === "text" || !column.kind
                            ? "contains, any case; !text: does not contain"
                            : "a comparison or a range: >50, <=10, 20-80" + (column.kind === "age" ? "; in d, h, m or w (<1d: within a day)" : "")});
                    input.addEventListener("input", function() {
                        clearTimeout(timers[column.key]);
                        timers[column.key] = setTimeout(function() { setFilter(column.key, input.value); changed(); }, DEBOUNCE_MS);
                    });
                }
                inputs[column.key] = input;
                filterRow.appendChild(el("th", column.className ? {class: column.className} : {}, [input]));
            });
            fillChoices();
        }

        // a choice column offers the values its rows have
        function fillChoices() {
            columns.filter(function(c) { return c.kind === "choice"; }).forEach(function(column) {
                const input = inputs[column.key];
                const values = Array.from(new Set(rows.map(function(r) { return column.value(r); }).filter(function(v) { return !blank(v); })))
                    .sort(compare);
                const chosen = state.filters[column.key] || "";
                input.replaceChildren(el("option", {value: "", text: "any"}));
                if (chosen && values.indexOf(chosen) < 0) { values.push(chosen); }
                values.forEach(function(v) { input.appendChild(el("option", {value: String(v), text: String(v)})); });
                input.value = chosen;
            });
        }

        function setFilter(key, raw) {
            raw = (raw || "").trim();
            if (raw) { state.filters[key] = raw; } else { delete state.filters[key]; }
        }

        // a test per filtered column; a number filter that does not parse is marked and skipped
        function tests() {
            const now = Date.now();
            const found = [];
            Object.entries(state.filters).forEach(function([key, raw]) {
                const column = byKey[key];
                if (!column) { return; }
                const input = inputs[key];
                input.classList.remove("is-invalid");
                if (raw === "*" || raw === "!*") {
                    const want = raw === "*";
                    found.push(function(row) { return present(column, row) === want; });
                } else if (column.kind === "choice") {
                    found.push(function(row) { return String(column.value(row)) === raw; });
                } else if (column.kind === "number" || column.kind === "percent" || column.kind === "age") {
                    const test = numberTest(raw, column.kind);
                    input.classList.toggle("is-invalid", !test);
                    if (test) {
                        found.push(function(row) { const v = measure(column, row, now); return v !== null && test(v); });
                    }
                } else {
                    const negate = raw.startsWith("!");
                    const term = (negate ? raw.slice(1) : raw).toLowerCase();
                    if (!term) { return; }
                    const text = column.filterText || column.value;
                    found.push(function(row) {
                        const has = String(text(row) || "").toLowerCase().indexOf(term) >= 0;
                        return negate ? !has : has;
                    });
                }
            });
            return found;
        }

        function render() {
            const checks = tests();
            const kept = options.keep ? rows.filter(options.keep) : rows;
            let shown = kept.filter(function(row) { return checks.every(function(test) { return test(row); }); });
            const column = byKey[state.sort];
            if (column) {
                const keyed = shown.map(function(row, i) { return {row: row, key: sortKey(column, row), i: i}; });
                keyed.sort(function(a, b) {
                    // a row with no value goes last whichever way the column sorts
                    if (blank(a.key) || blank(b.key)) { return blank(a.key) - blank(b.key) || a.i - b.i; }
                    return (state.desc ? -1 : 1) * compare(a.key, b.key) || a.i - b.i;
                });
                shown = keyed.map(function(k) { return k.row; });
            }
            tbody.replaceChildren();
            if (!shown.length) {
                tbody.appendChild(el("tr", {}, [el("td", {colspan: String(columns.length), class: "text-muted",
                    text: kept.length && Object.keys(state.filters).length ? "No row matches these filters." : options.emptyText})]));
            }
            shown.forEach(function(row) {
                const tr = el("tr", {}, columns.map(function(c) {
                    const content = c.render(row);
                    const attrs = {class: "tm-wrap" + (c.nowrap ? " text-nowrap" : "") + (c.className ? " " + c.className : "")};
                    if (content instanceof Node) { return el("td", attrs, [content]); }
                    return el("td", Object.assign(attrs, {text: blank(content) ? "" : String(content)}));
                }));
                if (options.decorate) { options.decorate(tr, row); }
                tbody.appendChild(tr);
            });
            if (options.onRender) { options.onRender(shown.length, kept.length); }
        }

        const api = {
            get state() { return {sort: state.sort, desc: state.desc, filters: Object.assign({}, state.filters)}; },
            get filtered() { return Object.keys(state.filters).length > 0; },
            // the filters a URL has to name: those set, and any default changed or cleared ("")
            get changedFilters() {
                const out = Object.assign({}, state.filters);
                Object.entries(options.defaultFilters || {}).forEach(function([k, v]) {
                    if ((state.filters[k] || "") === v) { delete out[k]; } else if (!state.filters[k]) { out[k] = ""; }
                });
                return out;
            },
            setRows: function(next) { rows = next || []; fillChoices(); },
            setState: function(next) {
                state.sort = next && byKey[next.sort] ? next.sort : options.defaultSort || null;
                state.desc = next && byKey[next.sort] ? !!next.desc : !!options.defaultDesc;
                state.filters = {};
                const given = Object.assign({}, options.defaultFilters || {}, (next && next.filters) || {});
                Object.entries(given).forEach(function([k, v]) { if (byKey[k]) { setFilter(k, v); } });
                Object.entries(inputs).forEach(function([k, input]) {
                    input.value = state.filters[k] || "";
                    input.classList.remove("is-invalid");
                });
                fillChoices();
                renderHead();
            },
            // back to the defaultFilters
            clearFilters: function() { api.setState({sort: state.sort, desc: state.desc, filters: {}}); changed(); },
            render: render,
        };
        buildFilters();
        api.setState(null);
        return api;
    }

    window.SortFilterTable = {create: create};
})();
