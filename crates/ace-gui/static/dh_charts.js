// Charts for Signatures → Data Health, drawn as SVG in the theme's colours (static/data_health.css).
// Every label is placed as text, never markup: names come from outside ACE.
(function() {
    "use strict";

    const NS = "http://www.w3.org/2000/svg";
    const DAY_MS = 86400000;

    function svg(tag, attrs, children) {
        const node = document.createElementNS(NS, tag);
        Object.entries(attrs || {}).forEach(function([key, value]) {
            if (value === undefined || value === null) { return; }
            if (key === "text") { node.textContent = value; } else { node.setAttribute(key, String(value)); }
        });
        (children || []).forEach(function(child) { if (child) { node.appendChild(child); } });
        return node;
    }

    // --- one tooltip for every chart ---

    let tip = null;

    function tooltip() {
        if (!tip) {
            tip = document.createElement("div");
            tip.className = "dh-tip";
            tip.setAttribute("role", "tooltip");
            document.body.appendChild(tip);
        }
        return tip;
    }

    // lines: [text] or [[label, value]]; the first line is the title
    function showTip(event, lines) {
        const box = tooltip();
        box.replaceChildren();
        lines.forEach(function(line, i) {
            const row = document.createElement("div");
            if (Array.isArray(line)) {
                const label = document.createElement("span");
                label.className = "dh-tip-label";
                label.textContent = line[0];
                row.appendChild(label);
                row.appendChild(document.createTextNode(" " + line[1]));
            } else {
                row.textContent = line;
                if (i === 0) { row.className = "dh-tip-title"; }
            }
            box.appendChild(row);
        });
        box.style.display = "block";
        const pad = 14, w = box.offsetWidth, h = box.offsetHeight;
        let x = event.clientX + pad, y = event.clientY + pad;
        if (x + w > window.innerWidth - 8) { x = event.clientX - w - pad; }
        if (y + h > window.innerHeight - 8) { y = event.clientY - h - pad; }
        box.style.left = x + "px";
        box.style.top = y + "px";
    }

    function hideTip() { if (tip) { tip.style.display = "none"; } }

    function hover(node, lines) {
        node.addEventListener("mousemove", function(e) { showTip(e, typeof lines === "function" ? lines() : lines); });
        node.addEventListener("mouseleave", hideTip);
        return node;
    }

    function fmtTime(ms) { return dhTime.weekTime(ms); }

    function compact(n) {
        if (n === null || n === undefined) { return "—"; }
        if (n >= 1e6) { return (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M"; }
        if (n >= 1e4) { return Math.round(n / 1e3) + "k"; }
        return Number(n).toLocaleString();
    }

    function width(container, fallback) {
        return Math.max(320, Math.floor(container.getBoundingClientRect().width || fallback || 900));
    }

    // a hatch for "should have delivered and did not"
    function defs(id) {
        return svg("defs", {}, [
            svg("pattern", {id: id + "-gap", width: 5, height: 5, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)"}, [
                svg("rect", {width: 5, height: 5, class: "dh-hm-gap-bg"}),
                svg("line", {x1: 0, y1: 0, x2: 0, y2: 5, class: "dh-hm-gap-line"}),
            ]),
        ]);
    }

    // day boundaries (local midnight) between t0 and t1, for gridlines and labels
    function days(t0, t1) {
        const out = [];
        for (let d = dhTime.nextDay(t0); d < t1; d = dhTime.nextDay(d)) { out.push(d); }
        return out;
    }

    function dayTicks(group, x, t0, t1, y0, y1, labelY, every) {
        const ticks = days(t0, t1);
        const step = every || Math.max(1, Math.ceil(ticks.length / 10));
        ticks.forEach(function(t, i) {
            group.appendChild(svg("line", {x1: x(t), x2: x(t), y1: y0, y2: y1, class: "dh-grid"}));
            if (labelY !== null && i % step === 0) {
                group.appendChild(svg("text", {x: x(t) + 2, y: labelY, class: "dh-axis", text: dhTime.day(t)}));
            }
        });
    }

    // --- sender heatmap: one row per sender, one cell per slot -----------------------------

    const SENDER_TONE = {
        silent: "red", never_seen: "red", offline: "grey", degraded: "amber", new: "blue",
        quiet: "blue", reporting: "green", maintenance: "grey", decommissioned: "grey",
    };

    function cellClass(sender, i, slotMs, slots, lastMs, firstMs) {
        const t = slots[i];
        const after = lastMs && t + slotMs > lastMs && t > lastMs - slotMs;
        if (sender.status === "never_seen") { return "dh-hm-missing"; }
        if (firstMs && t + slotMs <= firstMs) { return null; }
        if (after || (lastMs && t > lastMs)) {
            return ["silent", "offline"].indexOf(sender.status) >= 0 ? "dh-hm-missing" : "dh-hm-idle";
        }
        return "dh-hm-idle";
    }

    // feed: one feed of /senders; opts: {rows: senders to draw, onSelect(sender), highlight}
    function heatmap(container, feed, opts) {
        opts = opts || {};
        const senders = opts.rows || feed.senders;
        const slots = feed.slots.map(function(s) { return dhTime.ms(s); });
        const slotMs = feed.slot_hours * 3600000;
        const W = width(container);
        const labelW = Math.min(230, Math.max(150, W * 0.2)), rightW = 120;
        const cellW = Math.max(3, (W - labelW - rightW) / Math.max(1, slots.length));
        const rowH = 16, top = 22;
        const H = top + senders.length * rowH + 4;
        const t0 = slots[0], t1 = slots[slots.length - 1] + slotMs;
        const x = function(t) { return labelW + (t - t0) / slotMs * cellW; };
        const id = "dhhm" + Math.random().toString(36).slice(2, 8);
        const root = svg("svg", {class: "dh-heatmap", width: W, height: H, viewBox: "0 0 " + W + " " + H, role: "img",
                                  "aria-label": feed.name + ": events per sender per " + feed.slot_hours + "-hour slot"});
        root.appendChild(defs(id));
        const grid = svg("g", {});
        dayTicks(grid, x, t0, t1, top - 4, H, 12);
        root.appendChild(grid);
        root.appendChild(svg("text", {x: W - rightW + 8, y: 12, class: "dh-axis", text: "last delivery"}));

        senders.forEach(function(s, r) {
            const y = top + r * rowH;
            if (!s) {
                // the line between what needs a look and the senders shown to compare it against
                root.appendChild(svg("line", {x1: 0, x2: W, y1: y + rowH / 2, y2: y + rowH / 2, class: "dh-divider"}));
                if (opts.dividerLabel) {
                    const label = svg("text", {x: labelW, y: y + rowH / 2 + 3.5, class: "dh-divider-label", text: opts.dividerLabel});
                    root.appendChild(svg("rect", {x: labelW - 4, y: y + 3, width: opts.dividerLabel.length * 5.6 + 8, height: rowH - 6, class: "dh-divider-bg"}));
                    root.appendChild(label);
                }
                return;
            }
            const row = svg("g", {class: "dh-hm-row" + (opts.highlight === s.sender ? " dh-hm-highlight" : "")
                + (["maintenance", "decommissioned"].indexOf(s.status) >= 0 ? " dh-hm-dim" : "")});
            row.appendChild(svg("rect", {x: 0, y: y, width: W, height: rowH, class: "dh-hm-band"}));
            const tone = SENDER_TONE[s.status] || "grey";
            row.appendChild(svg("circle", {cx: 7, cy: y + rowH / 2, r: 4, class: "dh-dot-" + tone}));
            const label = s.sender.length > 30 ? s.sender.slice(0, 29) + "…" : s.sender;
            row.appendChild(svg("text", {x: 16, y: y + rowH / 2 + 4, class: "dh-hm-label", text: label}));
            const series = s.series || [];
            const nonzero = series.filter(function(n) { return n > 0; }).sort(function(a, b) { return a - b; });
            const ref = nonzero.length ? nonzero[Math.floor(nonzero.length * 0.9)] : 1;
            const lastMs = s.last_seen ? dhTime.ms(s.last_seen) : null;
            const firstMs = s.first_seen ? dhTime.ms(s.first_seen) : null;
            slots.forEach(function(t, i) {
                const n = series[i] || 0;
                const cx = x(t), w = Math.max(1, cellW - (cellW > 5 ? 1 : 0));
                if (n > 0) {
                    const v = Math.min(1, n / ref);
                    row.appendChild(svg("rect", {x: cx, y: y + 2, width: w, height: rowH - 4, rx: 1.5, class: "dh-hm-on",
                                                 "fill-opacity": (0.28 + 0.72 * Math.sqrt(v)).toFixed(2)}));
                } else {
                    const cls = cellClass(s, i, slotMs, slots, lastMs, firstMs);
                    if (cls) {
                        row.appendChild(svg("rect", {x: cx, y: y + 2, width: w, height: rowH - 4, rx: 1.5, class: cls,
                                                     fill: cls === "dh-hm-missing" ? "url(#" + id + "-gap)" : null}));
                    }
                }
            });
            if (lastMs && ["silent", "offline"].indexOf(s.status) >= 0 && lastMs >= t0) {
                row.appendChild(svg("line", {x1: x(lastMs), x2: x(lastMs), y1: y + 1, y2: y + rowH - 1, class: "dh-hm-stop"}));
            }
            row.appendChild(svg("text", {x: W - rightW + 8, y: y + rowH / 2 + 4, class: "dh-hm-meta " + (tone === "red" ? "dh-text-red" : ""),
                                         text: s.last_seen ? dhTime.ago(s.last_seen) : "never"}));
            // one transparent strip over the cells, so a tooltip can name the slot under the pointer
            const hit = svg("rect", {x: labelW, y: y, width: Math.max(0, x(t1) - labelW), height: rowH, class: "dh-hit"});
            hit.addEventListener("mousemove", function(e) {
                const box = root.getBoundingClientRect();
                const px = (e.clientX - box.left) * (W / box.width);
                const i = Math.max(0, Math.min(slots.length - 1, Math.floor((px - labelW) / cellW)));
                showTip(e, [s.sender, ["slot", fmtTime(slots[i]) + " – " + dhTime.hm(slots[i] + slotMs)],
                            ["events", (series[i] || 0).toLocaleString()],
                            ["status", s.status.replace(/_/g, " ")],
                            ["last delivery", s.last_seen ? fmtTime(dhTime.ms(s.last_seen)) : "never in the window"]]);
            });
            hit.addEventListener("mouseleave", hideTip);
            if (opts.onSelect) { hit.addEventListener("click", function() { opts.onSelect(s); }); hit.classList.add("dh-clickable"); }
            row.appendChild(hit);
            const labelHit = hover(svg("rect", {x: 0, y: y, width: labelW, height: rowH, class: "dh-hit"}), function() {
                const lines = [s.sender, ["status", s.status.replace(/_/g, " ")], ["tier", s.tier]];
                if (s.per_hour !== null && s.per_hour !== undefined) { lines.push(["normally", rate(s.per_hour)]); }
                if (s.threshold_minutes) { lines.push(["news after", minutes(s.threshold_minutes) + " of silence"]); }
                if (s.note) { lines.push(s.note); }
                return lines;
            });
            if (opts.onSelect) { labelHit.addEventListener("click", function() { opts.onSelect(s); }); labelHit.classList.add("dh-clickable"); }
            row.appendChild(labelHit);
            root.appendChild(row);
        });
        container.replaceChildren(root);
        return root;
    }

    // --- how many senders delivered per slot, against how many the feed knows ------------------

    function reporting(container, feed) {
        const slots = feed.slots.map(function(s) { return dhTime.ms(s); });
        const slotMs = feed.slot_hours * 3600000;
        const series = feed.reporting_series || [];
        const known = feed.senders.filter(function(s) { return ["maintenance", "decommissioned", "never_seen"].indexOf(s.status) < 0; }).length;
        const W = width(container);
        const labelW = Math.min(230, Math.max(150, W * 0.2)), rightW = 120, H = 70, top = 6, bottom = 14;
        const cellW = (W - labelW - rightW) / Math.max(1, slots.length);
        const t0 = slots[0];
        const x = function(i) { return labelW + i * cellW + cellW / 2; };
        // the newest slot is still filling, so the line stops at the last full one
        const full = series.slice(0, Math.max(1, series.length - 1));
        // zoomed to the range the line covers, so two senders dropping out of 60 is a visible step
        const max = Math.max(1, known, Math.max.apply(null, full.concat([0])));
        const low = Math.max(0, Math.min.apply(null, full.concat([max])) - Math.max(2, Math.round(max * 0.05)));
        const y = function(v) { return top + (H - top - bottom) * (1 - (v - low) / Math.max(1, max - low)); };
        const root = svg("svg", {class: "dh-area", width: W, height: H, viewBox: "0 0 " + W + " " + H, role: "img",
                                  "aria-label": "Senders delivering per slot"});
        const grid = svg("g", {});
        dayTicks(grid, function(t) { return labelW + (t - t0) / slotMs * cellW; }, t0, slots[slots.length - 1] + slotMs, top, H - bottom, null);
        root.appendChild(grid);
        root.appendChild(svg("text", {x: 4, y: top + 10, class: "dh-axis", text: "senders delivering"}));
        root.appendChild(svg("text", {x: 4, y: top + 24, class: "dh-axis-strong", text: (series[series.length - 2] || 0) + " of " + known}));
        root.appendChild(svg("line", {x1: labelW, x2: W - rightW, y1: y(known), y2: y(known), class: "dh-known"}));
        root.appendChild(svg("text", {x: W - rightW + 8, y: y(known) + 4, class: "dh-axis", text: known + " known"}));
        root.appendChild(svg("text", {x: W - rightW + 8, y: y(low) + 2, class: "dh-axis", text: String(low)}));
        if (full.length) {
            const line = full.map(function(v, i) { return (i ? "L" : "M") + x(i).toFixed(1) + "," + y(v).toFixed(1); }).join(" ");
            root.appendChild(svg("path", {d: line + " L" + x(full.length - 1).toFixed(1) + "," + y(low) + " L" + x(0).toFixed(1) + "," + y(low) + " Z", class: "dh-area-fill"}));
            root.appendChild(svg("path", {d: line, class: "dh-area-line"}));
            const hit = svg("rect", {x: labelW, y: 0, width: cellW * slots.length, height: H, class: "dh-hit"});
            hit.addEventListener("mousemove", function(e) {
                const box = root.getBoundingClientRect();
                const px = (e.clientX - box.left) * (W / box.width);
                const i = Math.max(0, Math.min(slots.length - 1, Math.floor((px - labelW) / cellW)));
                showTip(e, [fmtTime(slots[i]) + " – " + dhTime.hm(slots[i] + slotMs),
                            ["delivering", (series[i] || 0) + " of " + known + (i === series.length - 1 ? " (slot still filling)" : "")]]);
            });
            hit.addEventListener("mouseleave", hideTip);
            root.appendChild(hit);
        }
        container.replaceChildren(root);
    }

    // --- every check of the last two weeks: what needed attention, and what was tracked -------

    const TREND_STATUSES = [
        {key: "no_data", label: "no data", cls: "dh-fill-red"},
        {key: "field_missing", label: "field missing", cls: "dh-fill-red2"},
        {key: "query_error", label: "query error", cls: "dh-fill-grey"},
        {key: "insufficient_sample", label: "too few events", cls: "dh-fill-grey2"},
        {key: "delayed", label: "delayed", cls: "dh-fill-amber"},
    ];

    function trend(container, runs) {
        container.replaceChildren();
        if (!runs || runs.length < 2) {
            const note = document.createElement("div");
            note.className = "text-muted dh-meta py-3 text-center";
            note.textContent = runs && runs.length ? "One check so far: the trend appears after the next one." : "No full check recorded yet.";
            container.appendChild(note);
            return;
        }
        const W = width(container), H = 150, left = 34, right = 12, top = 10, bottom = 22;
        const times = runs.map(function(r) { return dhTime.ms(r.checked_at); });
        const t1 = Date.now(), t0 = Math.min(times[0], t1 - 14 * DAY_MS);
        const x = function(t) { return left + (W - left - right) * (t - t0) / (t1 - t0); };
        const silentSenders = function(r) {
            return Object.values(r.feeds || {}).reduce(function(sum, f) {
                const c = f.counts || {};
                return sum + (c.silent || 0) + (c.never_seen || 0);
            }, 0);
        };
        const stacks = runs.map(function(r) {
            return TREND_STATUSES.reduce(function(sum, s) { return sum + ((r.summary || {})[s.key] || 0); }, 0);
        });
        const tracked = runs.map(function(r) { return ((r.open || {}).critical || 0) + ((r.open || {}).warning || 0); });
        const senders = runs.map(silentSenders);
        const max = Math.max(4, Math.max.apply(null, stacks.concat(tracked, senders)));
        const y = function(v) { return top + (H - top - bottom) * (1 - v / max); };
        const root = svg("svg", {class: "dh-trend", width: W, height: H, viewBox: "0 0 " + W + " " + H, role: "img",
                                  "aria-label": "Health checks over the last two weeks"});
        const grid = svg("g", {});
        [0, 0.5, 1].forEach(function(f) {
            const v = Math.round(max * f);
            grid.appendChild(svg("line", {x1: left, x2: W - right, y1: y(v), y2: y(v), class: "dh-grid"}));
            grid.appendChild(svg("text", {x: left - 6, y: y(v) + 4, "text-anchor": "end", class: "dh-axis", text: String(v)}));
        });
        dayTicks(grid, x, t0, t1, top, H - bottom, H - 6);
        root.appendChild(grid);
        // a bar per check, as wide as the gap to the next one allows
        const barW = Math.max(2, Math.min(14, (W - left - right) / Math.max(1, (t1 - t0) / (3 * 3600000)) * 0.7));
        runs.forEach(function(r, i) {
            let acc = 0;
            const g = svg("g", {});
            TREND_STATUSES.forEach(function(s) {
                const n = (r.summary || {})[s.key] || 0;
                if (!n) { return; }
                g.appendChild(svg("rect", {x: x(times[i]) - barW / 2, y: y(acc + n), width: barW, height: Math.max(1, y(acc) - y(acc + n)), class: s.cls, rx: 1}));
                acc += n;
            });
            root.appendChild(g);
        });
        const path = function(values) {
            return values.map(function(v, i) { return (i ? "L" : "M") + x(times[i]).toFixed(1) + "," + y(v).toFixed(1); }).join(" ");
        };
        root.appendChild(svg("path", {d: path(senders), class: "dh-line-senders"}));
        root.appendChild(svg("path", {d: path(tracked), class: "dh-line-tracked"}));
        runs.forEach(function(r, i) {
            root.appendChild(svg("circle", {cx: x(times[i]), cy: y(tracked[i]), r: 2.5, class: "dh-dot-tracked"}));
        });
        const hit = svg("rect", {x: left, y: 0, width: W - left - right, height: H, class: "dh-hit"});
        hit.addEventListener("mousemove", function(e) {
            const box = root.getBoundingClientRect();
            const px = (e.clientX - box.left) * (W / box.width);
            let best = 0;
            times.forEach(function(t, i) { if (Math.abs(x(t) - px) < Math.abs(x(times[best]) - px)) { best = i; } });
            const r = runs[best], lines = ["Check " + fmtTime(times[best])];
            TREND_STATUSES.forEach(function(s) { if ((r.summary || {})[s.key]) { lines.push([s.label, r.summary[s.key]]); } });
            lines.push(["tracked findings", tracked[best] + " (" + ((r.open || {}).critical || 0) + " critical)"]);
            lines.push(["senders silent or missing", senders[best]]);
            lines.push(["sources checked", r.sources_checked]);
            showTip(e, lines);
        });
        hit.addEventListener("mouseleave", hideTip);
        root.appendChild(hit);
        container.appendChild(root);
    }

    // --- findings as bars from when they opened to when they resolved ---------------------------

    function timeline(container, findings, opts) {
        opts = opts || {};
        container.replaceChildren();
        const t1 = Date.now();
        const earliest = findings.reduce(function(m, f) { return Math.min(m, dhTime.ms(f.first_seen)); }, t1);
        // fitted to the bars: at least three days, at most two weeks
        const t0 = Math.max(t1 - 14 * DAY_MS, Math.min(t1 - 3 * DAY_MS, earliest - (t1 - earliest) * 0.05));
        const rows = findings.filter(function(f) {
            const end = f.resolved_at ? dhTime.ms(f.resolved_at) : t1;
            return end >= t0;
        }).slice(0, opts.max || 40);
        if (!rows.length) { return false; }
        const W = width(container), rowH = 18, top = 18, labelW = Math.min(300, W * 0.3);
        const H = top + rows.length * rowH + 4;
        const x = function(t) { return labelW + (W - labelW - 10) * (Math.max(t0, t) - t0) / (t1 - t0); };
        const root = svg("svg", {class: "dh-timeline", width: W, height: H, viewBox: "0 0 " + W + " " + H, role: "img",
                                  "aria-label": "When each finding opened and resolved"});
        const grid = svg("g", {});
        dayTicks(grid, x, t0, t1, top - 4, H, 12);
        root.appendChild(grid);
        rows.forEach(function(f, r) {
            const y = top + r * rowH;
            const start = dhTime.ms(f.first_seen), end = f.resolved_at ? dhTime.ms(f.resolved_at) : t1;
            const tone = {critical: "red", warning: "amber", info: "blue"}[f.severity] || "grey";
            const name = f.sender ? f.sender + " · " + (f.feed_name || f.source_id) : f.source_id;
            root.appendChild(svg("text", {x: 0, y: y + 13, class: "dh-hm-label", text: (name.length > 44 ? name.slice(0, 43) + "…" : name)}));
            const bar = svg("rect", {x: x(start), y: y + 3, width: Math.max(3, x(end) - x(start)), height: rowH - 6, rx: 3,
                                     class: "dh-bar-" + tone + (f.resolved_at ? " dh-bar-resolved" : "")});
            root.appendChild(bar);
            if (!f.resolved_at) { root.appendChild(svg("circle", {cx: x(end), cy: y + rowH / 2, r: 3.5, class: "dh-dot-" + tone})); }
            hover(bar, [f.rule.replace(/_/g, " "), ["subject", name], ["opened", fmtTime(start)],
                        [f.resolved_at ? "resolved" : "still open", f.resolved_at ? fmtTime(end) : dhTime.span(t1 - start)],
                        f.message.length > 160 ? f.message.slice(0, 159) + "…" : f.message]);
        });
        container.appendChild(root);
        return true;
    }

    // --- one source's status over the recent checks --------------------------------------------

    const STRIP_TONE = {healthy: "green", quiet: "blue", delayed: "amber", no_data: "red", field_missing: "red",
                        query_error: "grey", insufficient_sample: "grey"};

    // statuses: [{checked_at, status}] oldest first
    function strip(statuses) {
        const n = statuses.length, w = 5, gap = 1;
        const root = svg("svg", {class: "dh-strip", width: n * (w + gap), height: 12, role: "img",
                                  "aria-label": "status over the last " + n + " checks"});
        statuses.forEach(function(s, i) {
            const cell = svg("rect", {x: i * (w + gap), y: 1, width: w, height: 10, rx: 1, class: "dh-strip-" + (STRIP_TONE[s.status] || "grey")});
            hover(cell, [fmtTime(dhTime.ms(s.checked_at)), ["status", (s.status || "not checked").replace(/_/g, " ")]]);
            root.appendChild(cell);
        });
        return root;
    }

    function rate(perHour) {
        if (perHour >= 1) { return compact(Math.round(perHour)) + "/hour"; }
        if (perHour * 24 >= 1) { return Math.round(perHour * 24) + "/day"; }
        return (perHour * 24 * 7).toFixed(1) + "/week";
    }

    function minutes(m) {
        if (m < 120) { return Math.round(m) + " min"; }
        if (m < 2880) { return Math.round(m / 60) + " h"; }
        return (m / 1440).toFixed(1).replace(/\.0$/, "") + " d";
    }

    window.dhCharts = {heatmap: heatmap, reporting: reporting, trend: trend, timeline: timeline, strip: strip,
                       hover: hover, rate: rate, minutes: minutes, compact: compact, SENDER_TONE: SENDER_TONE};
})();
