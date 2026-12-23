// Signatures → Telemetry. Everything comes from /signatures/telemetry/api and is placed as text, never
// as markup: source ids, field names, values and context come from outside ACE.
// The view follows the URL hash: #source=<id> shows a source, #field=<text> a field search, none the
// list. The hash also keeps the list's tab (kind=catalog_event), the view's sort (sort=, desc=1) and
// column filters (f.<column>=), so a link opens the page as it was; changing them rewrites the hash
// without a reload.
(function() {
    "use strict";

    const API = "/signatures/telemetry/api";
    const STATUS = {
        no_data: {tone: "red", symbol: "✕", label: "No data"},
        field_missing: {tone: "red", symbol: "✕", label: "Field missing"},
        query_error: {tone: "grey", symbol: "?", label: "Query error"},
        insufficient_sample: {tone: "grey", symbol: "?", label: "Too few events"},
        delayed: {tone: "amber", symbol: "◷", label: "Delayed"},
        quiet: {tone: "blue", symbol: "◔", label: "Quiet"},
        healthy: {tone: "green", symbol: "✓", label: "Healthy"},
    };
    const SEVERITY = {critical: "red", warning: "amber", info: "blue"};
    // what a hunt does with a field: a changed match or observable field can break it
    const ROLE = {match: "red", observable: "amber", output: "grey"};
    const ORIGIN = {doc: "generated doc", check: "health check"};
    const MAX_HUNTS_SHOWN = 3;
    const MAX_EXAMPLES = 3;

    let sources = null;
    let current = null;
    // the view the hash names: "list", "field" or "source", and its argument
    let view = {name: "list", arg: ""};
    const tables = {};
    // the list's tabs: what each shows, and its name in the hash
    const KIND = {source: "sources", catalog_event: "sensor events"};
    let listKind = "source";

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

    function svg(tag, attrs, children) {
        const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
        Object.entries(attrs || {}).forEach(function([key, value]) {
            if (key === "text") { node.textContent = value; } else { node.setAttribute(key, value); }
        });
        (children || []).forEach(function(child) { node.appendChild(child); });
        return node;
    }

    function pill(text, tone, symbol) {
        return el("span", {class: "tm-pill tm-" + (tone || "grey")}, [symbol ? el("span", {"aria-hidden": "true", text: symbol}) : null, text]);
    }

    function healthPill(health) {
        if (!health || !health.status) { return el("span", {class: "text-muted", text: "not checked"}); }
        const s = STATUS[health.status] || {tone: "grey", symbol: "•", label: health.status.replace(/_/g, " ")};
        return pill(s.label, s.tone, s.symbol);
    }

    function when(iso) {
        if (!iso) { return el("span", {class: "text-muted", text: "—"}); }
        return el("span", {title: dhTime.stamp(iso), text: dhTime.ago(iso)});
    }

    function percent(value) {
        if (value === null || value === undefined) { return "—"; }
        return value > 0 && value < 0.01 ? "<1%" : Math.round(value * 100) + "%";
    }

    function population(value) {
        if (value === null || value === undefined) { return el("span", {class: "text-muted", text: "not measured"}); }
        const bar = el("div", {class: "tm-fill"});
        bar.style.width = Math.max(value * 100, value > 0 ? 2 : 0) + "%";
        return el("div", {class: "tm-pop", title: (value * 100).toFixed(1) + "% of sampled events carry it"}, [
            el("div", {class: "tm-track"}, [bar]),
            el("span", {text: percent(value)}),
        ]);
    }

    function hunts(uses) {
        uses = uses || [];
        if (!uses.length) { return el("span", {class: "text-muted", text: "—"}); }
        const box = el("div", {title: uses.map(function(u) { return u.hunt + (u.role ? " (" + u.role + ")" : ""); }).join("\n")});
        uses.slice(0, MAX_HUNTS_SHOWN).forEach(function(u) {
            box.appendChild(el("div", {class: "tm-meta"}, [u.role ? pill(u.role, ROLE[u.role]) : null, u.hunt]));
        });
        if (uses.length > MAX_HUNTS_SHOWN) { box.appendChild(el("div", {class: "tm-meta text-muted", text: "+" + (uses.length - MAX_HUNTS_SHOWN) + " more"})); }
        return box;
    }

    function examples(values) {
        const box = el("div", {class: "tm-examples"});
        (values || []).slice(0, MAX_EXAMPLES).forEach(function(v) { box.appendChild(el("code", {text: String(v)})); });
        return box;
    }

    function cell(content, attrs) {
        if (content instanceof Node) { return el("td", Object.assign({class: "tm-wrap"}, attrs || {}), [content]); }
        return el("td", Object.assign({class: "tm-wrap", text: content === null || content === undefined ? "" : String(content)}, attrs || {}));
    }


    function fill(body, rows, emptyText, columns) {
        body.replaceChildren();
        if (!rows.length) {
            body.appendChild(el("tr", {}, [el("td", {colspan: String(columns), class: "text-muted", text: emptyText})]));
            return;
        }
        rows.forEach(function(r) { body.appendChild(r); });
    }

    function sourceLink(id, label) {
        return el("a", {href: "#source=" + encodeURIComponent(id)}, [el("code", {text: label || id})]);
    }

    function showError(error) {
        const box = document.getElementById("tm_error");
        box.textContent = error.status === 503
            ? "The data health service has not loaded any telemetry yet."
            : "Could not load telemetry: " + error.message;
        box.classList.remove("d-none");
    }

    function show(view, crumb) {
        ["tm_list", "tm_fields", "tm_source"].forEach(function(id) {
            document.getElementById(id).classList.toggle("d-none", id !== view);
        });
        document.getElementById("tm_crumb_here").textContent = crumb || "";
        document.getElementById("tm_crumb_sep").classList.toggle("d-none", !crumb);
    }

    // --- the hash -----------------------------------------------------------------------------------

    function params() { return new URLSearchParams(window.location.hash.replace(/^#/, "")); }

    function tableState(p) {
        const filters = {};
        p.forEach(function(value, key) { if (key.startsWith("f.")) { filters[key.slice(2)] = value; } });
        return {sort: p.get("sort"), desc: p.get("desc") === "1", filters: filters};
    }

    // the hash for what is shown now; replaceState, so it neither reloads nor adds a history entry
    function writeHash() {
        const p = new URLSearchParams();
        if (view.name !== "list") { p.set(view.name, view.arg); }
        if (view.name === "list" && listKind !== "source") { p.set("kind", listKind); }
        const table = tables[view.name];
        if (table) {
            const state = table.state;
            if (state.sort && (state.sort !== table.defaultSort || state.desc !== !!table.defaultDesc)) {
                p.set("sort", state.sort);
                if (state.desc) { p.set("desc", "1"); }
            }
            Object.entries(table.changedFilters).forEach(function([key, value]) { p.set("f." + key, value); });
        }
        const text = p.toString();
        history.replaceState(null, "", window.location.pathname + window.location.search + (text ? "#" + text : ""));
    }

    function makeTable(name, element, options) {
        const table = SortFilterTable.create(Object.assign({table: document.getElementById(element), onChange: writeHash}, options));
        table.defaultSort = options.defaultSort;
        table.defaultDesc = options.defaultDesc;
        tables[name] = table;
        return table;
    }

    function plural(n, noun) { return n + " " + noun + (n === 1 ? "" : "s"); }

    function huntText(uses) {
        return (uses || []).map(function(u) { return u.hunt + (u.role ? " " + u.role : ""); }).join("\n");
    }

    const huntsColumn = {key: "hunts", label: "Hunts", kind: "text", desc: true,
        title: "Sorts by how many hunts read it; filters on hunt names and roles (match, observable, output)",
        value: function(r) { return (r.used_by || []).length || null; }, filterText: function(r) { return huntText(r.used_by); },
        render: function(r) { return hunts(r.used_by); }};

    // --- the list ---------------------------------------------------------------------------------

    function listTable() {
        if (tables.list) { return tables.list; }
        return makeTable("list", "tm_sources_table", {
            defaultSort: "source",
            emptyText: "No source matches.",
            keep: function(s) { return s.kind === listKind; },
            onRender: function(shown, total) {
                const note = document.getElementById("tm_list_note");
                const measured = sources.filter(function(s) { return s.kind === listKind && s.current; }).length;
                note.replaceChildren((shown === total ? "All " + total : shown + " of " + total) + " " + KIND[listKind] + " shown; " + measured + " measured.");
                if (Object.keys(tables.list.changedFilters).length) {
                    note.appendChild(document.createTextNode(" "));
                    const clear = el("a", {href: "#", text: "Reset filters"});
                    clear.addEventListener("click", function(e) { e.preventDefault(); tables.list.clearFilters(); });
                    note.appendChild(clear);
                }
            },
            columns: [
                {key: "backend", label: "Backend", kind: "choice", nowrap: true, className: "tm-choice-col",
                    value: function(s) { return s.backend; }, render: function(s) { return s.backend; }},
                {key: "source", label: "Source", kind: "text", className: "tm-source-col",
                    value: function(s) { return s.source_id; },
                    filterText: function(s) { return s.source_id + "\n" + ((s.meta && s.meta.summary) || ""); },
                    render: function(s) {
                        // the backend has its own column
                        const link = sourceLink(s.source_id, s.source_id.slice(s.backend.length + 1));
                        link.classList.add("tm-ellipsis");
                        link.title = s.source_id;
                        const name = el("div", {}, [link]);
                        if (s.kind === "catalog_event" && s.meta && s.meta.summary) { name.appendChild(el("div", {class: "tm-meta text-muted tm-ellipsis", title: s.meta.summary, text: s.meta.summary})); }
                        if (!s.in_docs) { name.appendChild(el("div", {class: "tm-meta text-muted", text: "no longer in the docs"})); }
                        return name;
                    }},
                {key: "health", label: "Health", kind: "choice", nowrap: true, className: "tm-choice-col",
                    value: function(s) { return s.health && s.health.status ? (STATUS[s.health.status] || {label: s.health.status}).label : "not checked"; },
                    sort: function(s) { const order = Object.keys(STATUS); return s.health && s.health.status ? order.indexOf(s.health.status) : order.length; },
                    render: function(s) { return healthPill(s.health); }},
                {key: "fields", label: "Fields", kind: "number", desc: true, nowrap: true, className: "tm-num-col",
                    value: function(s) { return s.current ? s.field_count : null; }, render: function(s) { return s.current ? s.field_count : ""; }},
                {key: "events", label: "Events", kind: "number", desc: true, nowrap: true, className: "tm-num-col",
                    value: function(s) { return s.current ? s.current.sample_count : null; }, render: function(s) { return s.current ? s.current.sample_count : ""; }},
                {key: "measured", label: "Measured", kind: "age", desc: true, nowrap: true,
                    value: function(s) { return s.current ? s.current.taken_at : null; },
                    render: function(s) {
                        if (s.current) { return el("div", {}, [when(s.current.taken_at), el("div", {class: "tm-meta text-muted", text: ORIGIN[s.current.origin] || s.current.origin})]); }
                        return el("span", {class: "text-muted", text: s.kind === "catalog_event" ? ((s.meta && s.meta.status) || "").replace(/_/g, " ") || "—" : "—"});
                    }},
                {key: "history", label: "History", kind: "number", desc: true, nowrap: true, title: "How many measurements are kept",
                    value: function(s) { return s.profile_count || null; },
                    render: function(s) { return s.profile_count ? plural(s.profile_count, "measurement") : ""; }},
                {key: "hunts", label: "Hunts", kind: "number", desc: true, title: "How many enabled hunts read a field of it",
                    value: function(s) { return s.hunt_count || null; },
                    render: function(s) { return s.hunt_count ? plural(s.hunt_count, "hunt") + " · " + plural(s.used_field_count, "field") : ""; }},
            ],
        });
    }

    function renderTabs() {
        document.querySelectorAll("#tm_kind_tabs button[data-kind]").forEach(function(tab) {
            const active = tab.dataset.kind === listKind;
            tab.classList.toggle("active", active);
            tab.setAttribute("aria-selected", active ? "true" : "false");
            const count = tab.querySelector(".badge");
            count.textContent = sources ? sources.filter(function(s) { return s.kind === tab.dataset.kind; }).length : "";
        });
    }

    function showList(p) {
        show("tm_list");
        listKind = p.get("kind") === "catalog_event" ? "catalog_event" : "source";
        const table = listTable();
        table.setState(tableState(p));
        renderTabs();
        if (sources) { table.setRows(sources); table.render(); return; }
        dhApi.get(API + "/sources").then(function(data) {
            sources = data.sources;
            renderTabs();
            table.setRows(sources);
            table.render();
        }).catch(showError);
    }

    // --- a field across every source --------------------------------------------------------------

    function searchTable() {
        if (tables.field) { return tables.field; }
        return makeTable("field", "tm_field_table", {
            defaultSort: "name",
            emptyText: "No field is named like that.",
            onRender: function(shown, total) {
                document.getElementById("tm_fields_note").textContent = (shown === total ? "" : shown + " of ") + plural(total, "field")
                    + " named like “" + view.arg + "” in the current measurements and the hunts.";
            },
            columns: [
                {key: "name", label: "Field", kind: "text", value: function(f) { return f.name; }, render: function(f) { return el("code", {text: f.name}); }},
                {key: "source", label: "Source", kind: "text", value: function(f) { return f.source_id; }, render: function(f) { return sourceLink(f.source_id); }},
                {key: "populated", label: "Populated", kind: "percent", desc: true, value: function(f) { return f.populated; }, render: function(f) { return population(f.populated); }},
                {key: "shape", label: "Shape", kind: "text", value: function(f) { return f.shape; }, render: function(f) { return f.shape || ""; }},
                {key: "examples", label: "Examples", kind: "text", value: function(f) { return (f.examples || []).join("\n"); }, render: function(f) { return examples(f.examples); }},
                huntsColumn,
            ],
        });
    }

    function showFieldSearch(q, p) {
        show("tm_fields", "Fields like “" + q + "”");
        document.getElementById("tm_field_q").value = q;
        const table = searchTable();
        table.setState(tableState(p));
        table.setRows([]);
        document.getElementById("tm_fields_note").textContent = "Searching…";
        dhApi.get(API + "/fields?q=" + encodeURIComponent(q)).then(function(data) {
            table.setRows(data.fields);
            table.render();
        }).catch(showError);
    }

    // --- one source --------------------------------------------------------------------------------

    function sparkline(measurements) {
        const width = 560, height = 96, left = 34, right = 10, top = 8, bottom = 20;
        const times = measurements.map(function(m) { return dhTime.ms(m.taken_at); });
        const t0 = Math.min.apply(null, times), t1 = Math.max.apply(null, times);
        const x = function(t) { return t1 === t0 ? (left + width - right) / 2 : left + (t - t0) / (t1 - t0) * (width - left - right); };
        const y = function(p) { return top + (1 - p) * (height - top - bottom); };
        const chart = svg("svg", {class: "tm-spark", width: String(width), height: String(height), role: "img",
            "aria-label": "Population in " + measurements.length + " measurements, from " + percent(measurements[0].populated)
                + " to " + percent(measurements[measurements.length - 1].populated)});
        [0, 1].forEach(function(p) {
            chart.appendChild(svg("line", {class: "tm-axis", x1: String(left), x2: String(width - right), y1: String(y(p)), y2: String(y(p))}));
            chart.appendChild(svg("text", {x: "0", y: String(y(p) + 3), text: p ? "100%" : "0%"}));
        });
        chart.appendChild(svg("path", {class: "tm-line", d: measurements.map(function(m, i) {
            return (i ? "L" : "M") + x(times[i]).toFixed(1) + " " + y(m.populated).toFixed(1);
        }).join(" ")}));
        measurements.forEach(function(m, i) {
            chart.appendChild(svg("circle", {class: "tm-dot" + (m.origin === "doc" ? " tm-doc" : ""), cx: x(times[i]).toFixed(1),
                cy: y(m.populated).toFixed(1), r: "3"}, [svg("title", {text: dhTime.stamp(m.taken_at) + ": "
                + percent(m.populated) + " of " + m.sample_count + " events (" + (ORIGIN[m.origin] || m.origin) + ")" + (m.present ? "" : ", not seen")})]));
        });
        chart.appendChild(svg("text", {x: String(left), y: String(height - 4), text: dhTime.day(t0)}));
        chart.appendChild(svg("text", {x: String(width - right), y: String(height - 4), "text-anchor": "end", text: dhTime.dayTime(t1)}));
        return chart;
    }

    function toggleHistory(tr, name) {
        const next = tr.nextSibling;
        if (next && next.classList && next.classList.contains("tm-history")) { next.remove(); return; }
        const td = el("td", {colspan: "7"}, [el("span", {class: "tm-meta text-muted", text: "loading…"})]);
        tr.parentNode.insertBefore(el("tr", {class: "tm-history"}, [td]), tr.nextSibling);
        dhApi.get(API + "/field-history?source_id=" + encodeURIComponent(current.source_id) + "&name=" + encodeURIComponent(name)).then(function(data) {
            const rows = data.measurements;
            const changes = rows.filter(function(m, i) { return i && (m.shape !== rows[i - 1].shape) && m.present && rows[i - 1].present; });
            td.replaceChildren.apply(td, [
                el("div", {class: "tm-meta mb-1"}, [el("strong", {text: name}), " in " + rows.length + " measurement" + (rows.length === 1 ? "" : "s")
                    + " (hollow: a generated doc; filled: a health check)"]),
                sparkline(rows),
                changes.length ? el("div", {class: "tm-meta mt-1"}, ["Shape changed: ", changes.map(function(m) {
                    return dhTime.dayTime(m.taken_at) + " → " + m.shape;
                }).join("; ")]) : null].filter(Boolean));
        }).catch(function(error) { td.replaceChildren(el("span", {class: "text-danger tm-meta", text: error.message})); });
    }

    function fieldsTable() {
        if (tables.source) { return tables.source; }
        return makeTable("source", "tm_source_fields_table", {
            defaultSort: "populated", defaultDesc: true,
            emptyText: "No measurement of this source yet.",
            onRender: function(shown, total) {
                document.getElementById("tm_source_fields_note").textContent = (shown === total ? plural(total, "field") : shown + " of " + plural(total, "field"))
                    + ". Select a field to see its population in every measurement.";
            },
            decorate: function(tr, f) {
                tr.classList.add("tm-clickable");
                tr.setAttribute("tabindex", "0");
                tr.title = "Show this field's history";
                const open = function() { toggleHistory(tr, f.name); };
                tr.addEventListener("click", function(e) { if (!e.target.closest("a")) { open(); } });
                tr.addEventListener("keydown", function(e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
            },
            columns: [
                {key: "name", label: "Field", kind: "text", value: function(f) { return f.name; },
                    render: function(f) {
                        const name = el("div", {}, [el("code", {text: f.name})]);
                        if (f.mixed_shapes) { name.appendChild(el("div", {class: "tm-meta text-muted", text: "mixed: " + Object.entries(f.mixed_shapes).map(function([k, v]) { return k + " " + percent(v); }).join(", ")})); }
                        return name;
                    }},
                {key: "populated", label: "Populated", kind: "percent", desc: true, value: function(f) { return f.populated; }, render: function(f) { return population(f.populated); }},
                {key: "shape", label: "Shape", kind: "text", value: function(f) { return f.shape; }, render: function(f) { return f.shape || ""; }},
                {key: "distinct", label: "Distinct", kind: "number", desc: true, nowrap: true,
                    value: function(f) { return f.distinct === undefined ? null : f.distinct; }, render: function(f) { return f.distinct === undefined || f.distinct === null ? "" : f.distinct; }},
                {key: "examples", label: "Examples", kind: "text",
                    value: function(f) { return shownValues(f).join("\n"); }, render: function(f) { return examples(shownValues(f)); }},
                {key: "purpose", label: "Purpose", kind: "text", value: function(f) { return f.purpose || ""; }, render: function(f) { return f.purpose || ""; }},
                huntsColumn,
            ],
        });
    }

    // a vocabulary when the doc has more of it than examples
    function shownValues(f) {
        return f.values && f.values.length > (f.examples || []).length ? f.values : (f.examples || []);
    }

    function renderSource(s) {
        current = s;
        document.getElementById("tm_source_id").textContent = s.source_id;
        const scope = [s.backend, s.query_scope].filter(Boolean).join(" · ");
        document.getElementById("tm_source_scope").textContent = scope + (s.doc_path ? " · doc " + s.doc_path : "");
        const context = document.getElementById("tm_source_context");
        context.replaceChildren();
        if (s.context) { context.textContent = s.context; }
        else if (s.meta && (s.meta.summary || s.meta.vendor_url)) {
            context.appendChild(el("div", {text: s.meta.summary || ""}));
            if (s.meta.platforms) { context.appendChild(el("div", {class: "text-muted", text: "Platforms: " + s.meta.platforms.join(", ")})); }
        } else { context.appendChild(el("span", {class: "text-muted", text: "No context written for this source."})); }

        const now = document.getElementById("tm_source_now");
        now.replaceChildren(el("div", {class: "mb-1"}, [healthPill(s.health), s.health_checked_at ? el("span", {class: "text-muted"}, [" last health check ", when(s.health_checked_at)]) : null]));
        ((s.health && s.health.findings) || []).forEach(function(f) {
            now.appendChild(el("div", {class: "mb-1"}, [pill(f.severity, SEVERITY[f.severity]), el("strong", {text: f.rule}), " — " + f.message]));
        });
        if (s.current) {
            now.appendChild(el("div", {}, ["Fields below are from the " + (ORIGIN[s.current.origin] || s.current.origin) + " measurement of ",
                when(s.current.taken_at), ", " + s.current.sample_count + " events."]));
        }
        // the URL comes from the catalog, so only a web link is followed
        if (s.meta && /^https?:\/\//i.test(s.meta.vendor_url || "")) { now.appendChild(el("div", {}, [el("a", {href: s.meta.vendor_url, target: "_blank", rel: "noopener noreferrer", text: "Vendor reference"})])); }

        const table = fieldsTable();
        table.setRows(s.fields);
        table.render();
        const unseen = s.unseen_used_fields || [];
        document.getElementById("tm_unseen_block").classList.toggle("d-none", !unseen.length);
        fill(document.getElementById("tm_source_unseen"), unseen.map(function(f) {
            return el("tr", {}, [cell(el("code", {text: f.name})), cell(f.purpose || ""), cell(hunts(f.used_by))]);
        }), "", 3);
        fill(document.getElementById("tm_source_profiles"), s.profiles.map(function(p) {
            return el("tr", {}, [cell(when(p.taken_at)), cell(ORIGIN[p.origin] || p.origin), cell(p.sample_count),
                cell(p.window_start ? dhTime.dayTime(p.window_start) + " – " + dhTime.dayTime(p.window_end) : "")]);
        }), "No measurement yet.", 4);
    }

    function showSource(id, p) {
        show("tm_source", id);
        const table = fieldsTable();
        table.setState(tableState(p));
        if (current && current.source_id === id) { table.render(); return; }
        table.setRows([]);
        table.render();
        dhApi.get(API + "/source?source_id=" + encodeURIComponent(id)).then(renderSource).catch(showError);
    }

    // --- routing -------------------------------------------------------------------------------------

    function route() {
        document.getElementById("tm_error").classList.add("d-none");
        const p = params();
        if (p.get("source")) { view = {name: "source", arg: p.get("source")}; showSource(view.arg, p); }
        else if (p.get("field")) { view = {name: "field", arg: p.get("field")}; showFieldSearch(view.arg, p); }
        else { view = {name: "list", arg: ""}; showList(p); }
    }

    document.addEventListener("DOMContentLoaded", function() {
        document.querySelectorAll("#tm_kind_tabs button[data-kind]").forEach(function(tab) {
            tab.addEventListener("click", function() {
                listKind = tab.dataset.kind;
                renderTabs();
                writeHash();
                if (sources) { tables.list.render(); }
            });
        });
        document.getElementById("tm_filters").addEventListener("submit", function(e) {
            e.preventDefault();
            const q = document.getElementById("tm_field_q").value.trim();
            if (q.length >= 2) { window.location.hash = "field=" + encodeURIComponent(q); }
        });
        document.getElementById("tm_crumb_home").addEventListener("click", function(e) { e.preventDefault(); window.location.hash = ""; });
        window.addEventListener("hashchange", route);
        route();
    });
})();
