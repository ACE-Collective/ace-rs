// Signatures → Data Health. Everything comes from /signatures/data-health/api and is placed as text,
// never as markup: source ids, messages, hunt names and changelogs come from outside ACE.
(function() {
    "use strict";

    const API = "/signatures/data-health/api";
    const TUNING_PAGE = "/signatures/tuning/";
    const SUPPRESS_DAYS = 14;
    // a tone (colour) and a symbol (shape) for each, so neither alone carries the meaning
    const SEVERITY = {
        critical: {tone: "red", symbol: "✕", label: "Critical"},
        warning: {tone: "amber", symbol: "▲", label: "Warning"},
        info: {tone: "blue", symbol: "i", label: "Info"},
    };
    const STATUS = {
        no_data: {tone: "red", symbol: "✕", label: "No data"},
        field_missing: {tone: "red", symbol: "✕", label: "Field missing"},
        query_error: {tone: "grey", symbol: "?", label: "Query error"},
        insufficient_sample: {tone: "grey", symbol: "?", label: "Too few events"},
        delayed: {tone: "amber", symbol: "◷", label: "Delayed"},
        quiet: {tone: "blue", symbol: "◔", label: "Quiet"},
        healthy: {tone: "green", symbol: "✓", label: "Healthy"},
    };
    // what a hunt does with a field: a changed match or observable field can break it
    const ROLE = {
        match: {tone: "red", label: "match"},
        observable: {tone: "amber", label: "observable"},
        output: {tone: "grey", label: "output"},
    };
    const POLL_MS = 3000;
    const MAX_HUNTS_SHOWN = 4;

    let sources = [];
    let verifications = {};
    let tuningSent = {};
    let suppressions = [];
    let suppressedFindings = new Set();
    let senderFeeds = null;
    let runs = [];
    let selectedFeed = null;
    let highlightSender = null;
    let openSender = null;
    let lastFindings = [];
    const SENDER_STATUS = {
        silent: {tone: "red", symbol: "✕", label: "Silent"},
        never_seen: {tone: "red", symbol: "✕", label: "Never seen"},
        degraded: {tone: "amber", symbol: "▲", label: "Degraded"},
        offline: {tone: "grey", symbol: "⏻", label: "Host offline"},
        new: {tone: "blue", symbol: "+", label: "New"},
        quiet: {tone: "blue", symbol: "◔", label: "Quiet"},
        reporting: {tone: "green", symbol: "✓", label: "Reporting"},
        maintenance: {tone: "grey", symbol: "⏸", label: "Maintenance"},
        decommissioned: {tone: "grey", symbol: "–", label: "Decommissioned"},
    };
    const FEED_STATUS = {
        outage: {tone: "red", symbol: "✕", label: "Outage"},
        query_error: {tone: "grey", symbol: "?", label: "Query error"},
        degraded: {tone: "amber", symbol: "▲", label: "Needs attention"},
        ok: {tone: "green", symbol: "✓", label: "OK"},
    };
    const SENDERS_SHOWN = 12;
    // findings a change to a hunt can fix; a silent source is a pipeline problem
    const TUNABLE_RULES = ["hunt_field_missing", "hunt_field_format_changed", "hunt_field_population_drop"];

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

    function pill(text, tone, symbol) {
        return el("span", {class: "dh-pill dh-" + (tone || "grey")}, [
            el("span", {class: "dh-symbol", "aria-hidden": "true", text: symbol || "•"}), text]);
    }

    function severityPill(severity) {
        const s = SEVERITY[severity] || {tone: "grey", symbol: "•", label: severity || "none"};
        return pill(s.label, s.tone, s.symbol);
    }

    function statusPill(status) {
        const s = STATUS[status] || {tone: "grey", symbol: "•", label: String(status).replace(/_/g, " ")};
        return pill(s.label, s.tone, s.symbol);
    }

    function when(iso) {
        if (!iso) { return el("span", {class: "text-muted", text: "—"}); }
        return el("span", {title: dhTime.stamp(iso), text: dhTime.ago(iso)});
    }

    function duration(seconds) {
        if (seconds === undefined || seconds === null) { return ""; }
        return seconds >= 120 ? Math.round(seconds / 60) + " min" : seconds + " s";
    }

    function row(cells) {
        return el("tr", {}, cells.map(function(cell) {
            return cell instanceof Node ? el("td", {class: "dh-wrap"}, [cell]) : el("td", {class: "dh-wrap", text: cell === undefined || cell === null ? "" : String(cell)});
        }));
    }

    // asOf: when what the row shows was measured, so an older re-check is not shown under it as current
    // kind: the verification kind, when the table holds more than one
    function targeted(tr, target, asOf, kind) {
        tr.setAttribute("data-target", target);
        if (kind) { tr.setAttribute("data-kind", kind); }
        if (asOf) { tr.setAttribute("data-as-of", asOf); }
        return tr;
    }

    function fill(id, rows, emptyText, columns) {
        const body = document.getElementById(id);
        body.replaceChildren();
        if (!rows.length) {
            body.appendChild(el("tr", {}, [el("td", {colspan: String(columns), class: "text-muted", text: emptyText})]));
            return;
        }
        rows.forEach(function(r) { body.appendChild(r); });
    }

    function hunts(names, total) {
        names = names || [];
        total = total === undefined ? names.length : total;
        if (!total) { return el("span", {class: "text-muted", text: "none"}); }
        const shown = names.slice(0, MAX_HUNTS_SHOWN).join(", ");
        const more = total - Math.min(names.length, MAX_HUNTS_SHOWN);
        return el("span", {title: names.join("\n"), text: shown + (more > 0 ? " +" + more + " more" : "")});
    }

    function count(id, value, tone) {
        const badge = document.getElementById(id);
        badge.textContent = value || "";
        badge.className = "badge " + (tone || "tone-neutral");
    }

    // --- jobs and the last check --------------------------------------------------------------

    function jobCard(box, job) {
        box.replaceChildren();
        box.classList.remove("text-muted");
        if (!job || !job.last_started) {
            box.appendChild(el("div", {class: "text-muted", text: "Has not run yet."}));
            return;
        }
        const failing = job.failing_since;
        box.appendChild(el("div", {}, [
            failing ? pill("Failing", "red", "✕") : (job.outcome === "ok" ? pill("OK", "green", "✓") : pill(job.outcome || "running", "grey", "?")),
            " last ran ", when(job.last_started), job.duration_seconds !== null && job.duration_seconds !== undefined ? " in " + duration(job.duration_seconds) : "",
        ]));
        if (job.next_due) {
            box.appendChild(el("div", {}, ["Next run ", when(job.next_due), job.interval_minutes ? " (every " + job.interval_minutes + " min)" : ""]));
        }
        if (failing) {
            box.appendChild(el("div", {class: "text-danger"}, ["Failing since ", when(failing), ": " + (job.last_failure || "")]));
        }
    }

    // the health check's job is "check"; each platform's parser watch is "parsers:<platform>"
    function jobCards(jobs) {
        jobCard(document.getElementById("dh_job_check"), jobs.check);
        const box = document.getElementById("dh_job_parsers");
        box.replaceChildren();
        box.classList.remove("text-muted");
        const names = Object.keys(jobs).filter(function(n) { return n.startsWith("parsers:"); }).sort();
        if (!names.length) {
            box.appendChild(el("div", {class: "text-muted", text: "No parser watch is configured."}));
            return;
        }
        names.forEach(function(name, i) {
            box.appendChild(el("div", {class: "fw-semibold" + (i ? " mt-2" : ""), text: name.slice("parsers:".length) + " parser watch"}));
            const inner = el("div");
            box.appendChild(inner);
            jobCard(inner, jobs[name]);
        });
    }

    function summaryCard(health) {
        const box = document.getElementById("dh_summary");
        box.replaceChildren();
        box.classList.remove("text-muted");
        if (!health) {
            box.appendChild(el("div", {class: "text-muted", text: "No health check has completed yet."}));
            return;
        }
        const summary = health.summary || {};
        // worst first; a status no source is in is left out
        const shown = Object.keys(STATUS).filter(function(status) { return summary[status]; });
        const total = shown.reduce(function(sum, status) { return sum + summary[status]; }, 0);
        const tiles = el("div", {class: "dh-tiles"});
        const bar = el("div", {class: "dh-bar", role: "img"});
        shown.forEach(function(status) {
            const s = STATUS[status], n = summary[status];
            tiles.appendChild(el("div", {class: "dh-tile dh-" + s.tone}, [
                el("b", {text: String(n)}),
                el("span", {}, [el("span", {"aria-hidden": "true", text: s.symbol + " "}), s.label.toLowerCase()]),
            ]));
            const segment = el("i", {class: "dh-seg-" + status, title: n + " " + s.label.toLowerCase()});
            segment.style.width = (100 * n / total) + "%";
            bar.appendChild(segment);
        });
        bar.setAttribute("aria-label", shown.map(function(status) {
            return summary[status] + " " + STATUS[status].label.toLowerCase();
        }).join(", "));
        box.appendChild(tiles);
        box.appendChild(bar);
        const alerts = health.alerts || {};
        box.appendChild(el("div", {class: "text-muted", text: "Findings: " + (alerts.critical || 0) + " critical · " +
            (alerts.warning || 0) + " warning · " + (alerts.info || 0) + " info"}));
        box.appendChild(el("div", {class: "text-muted"}, [health.sources_checked + " sources, checked ", when(health.checked_at)]));
    }

    // --- findings -----------------------------------------------------------------------------

    function subject(f) {
        if (!f.sender && !f.feed) { return el("code", {text: f.source_id}); }
        const box = el("div", {}, [f.sender ? el("code", {text: f.sender}) : el("strong", {text: f.feed_name || f.source_id})]);
        const line = el("div", {class: "text-muted dh-meta"}, [(f.sender ? (f.feed_name || f.source_id) + " · " : "every sender · ") + (f.tier || "") + " tier "]);
        if (f.feed) {
            const link = el("a", {href: "#", text: "timeline"});
            link.addEventListener("click", function(e) { e.preventDefault(); showSender(f.feed, f.sender); });
            line.appendChild(link);
        }
        box.appendChild(line);
        return box;
    }

    // suppressions.yaml silences a finding: it is still tracked, but sent nowhere
    function severityCell(f) {
        const box = el("div", {}, [severityPill(f.severity)]);
        if (suppressedFindings.has(f.id)) {
            const s = suppressions.find(function(s) { return s.source === f.source_id && (!s.rule || s.rule === f.rule); });
            const why = s ? "until " + s.until + ": " + s.reason + (s.ticket ? " (" + s.ticket + ")" : "") : "by suppressions.yaml";
            box.appendChild(el("div", {class: "mt-1", title: why}, [pill("Silenced", "grey", "⊘")]));
        }
        return box;
    }

    function findingRow(f, extra) {
        return row([
            severityCell(f),
            subject(f),
            el("span", {}, [el("strong", {text: f.rule}), " — " + f.message]),
            f.feed ? el("span", {class: "text-muted", text: "—"}) : hunts(f.hunts, f.hunt_count),
        ].concat(extra));
    }

    function suppressionSnippet(f) {
        const until = new Date(Date.now() + SUPPRESS_DAYS * 86400000).toISOString().slice(0, 10);
        // a JSON string is a YAML double-quoted scalar
        const q = function(value) { return JSON.stringify(String(value)); };
        return "suppressions:\n"
            + "  - source: " + q(f.source_id) + "\n"
            + "    rule: " + q(f.rule) + "\n"
            + "    until: " + q(until) + "\n"
            + "    reason: " + q("why this is expected") + "\n"
            + "    ticket: " + q("ticket id") + "\n";
    }

    // shown under the finding's row; it writes nothing
    function silenceRow(tr, columns, f) {
        for (let next = tr.nextSibling; next && !next.hasAttribute("data-target"); next = next.nextSibling) {
            if (next.classList.contains("dh-silence")) { next.remove(); return; }
        }
        const cell = el("td", {colspan: String(columns)}, [
            el("div", {class: "dh-meta mb-1"}, [
                "To silence this finding, add this entry under ", el("code", {text: "suppressions:"}), " in ",
                el("code", {text: "analyst_data/data_health/suppressions.yaml"}),
                " in the signatures repository, with a real reason and ticket. Nothing is written from here."
                    + (f.feed ? " It silences this rule for every sender of the feed." : ""),
            ]),
            el("pre", {class: "dh-snippet", text: suppressionSnippet(f)}),
        ]);
        tr.parentNode.insertBefore(el("tr", {class: "dh-silence"}, [cell]), tr.nextSibling);
    }

    function renderFindings(data) {
        const open = data.findings.open, pending = data.findings.pending, resolved = data.findings.resolved;
        count("dh_count_findings", open.length);
        document.getElementById("dh_findings_note").textContent =
            "Findings at " + (data.track_severity || "the tracked") + " severity and above are tracked from one run to the next. " +
            "Every finding of the last check, at any severity, is on the Sources tab.";
        fill("dh_findings", open.map(function(f) {
            const actions = el("div", {class: "d-flex flex-column gap-1"},
                               f.feed ? [] : [verifyButton("source", f.source_id, "Re-check now", 7)]);
            if (TUNABLE_RULES.indexOf(f.rule) >= 0 && (f.hunt_refs || []).length) {
                const send = el("button", {type: "button", class: "btn-sm text-nowrap", text: "Send to tuning queue…"});
                send.addEventListener("click", function() { tuningRow(send.closest("tr"), 7, f); });
                actions.appendChild(send);
            }
            if (!suppressedFindings.has(f.id)) {
                const silence = el("button", {type: "button", class: "btn-sm text-nowrap", text: "Silence…"});
                silence.addEventListener("click", function() { silenceRow(silence.closest("tr"), 7, f); });
                actions.appendChild(silence);
            }
            return targeted(findingRow(f, [when(f.first_seen), when(f.last_seen), actions]), f.source_id, f.last_seen);
        }), "Nothing open.", 7);
        attachVerifications(document.getElementById("dh_findings"), "source", 7);
        document.getElementById("dh_pending_block").classList.toggle("d-none", !pending.length);
        fill("dh_pending", pending.map(function(f) {
            return row([severityCell(f), subject(f),
                        el("span", {}, [el("strong", {text: f.rule}), " — " + f.message]), when(f.first_seen)]);
        }), "", 4);
        count("dh_count_resolved", resolved.length);
        fill("dh_resolved", resolved.map(function(f) {
            return row([severityPill(f.severity), subject(f),
                        el("span", {}, [el("strong", {text: f.rule}), " — " + f.message]), when(f.first_seen), when(f.resolved_at)]);
        }), "Nothing resolved in the last 30 days.", 5);
        // open first, newest first, then what closed in the last week
        const weekAgo = Date.now() - 7 * 86400000;
        const bars = open.slice().sort(function(a, b) { return dhTime.ms(b.first_seen) - dhTime.ms(a.first_seen); })
            .concat(resolved.filter(function(f) { return dhTime.ms(f.resolved_at) > weekAgo; }));
        // shown before drawing: a hidden block has no width to draw in
        const block = document.getElementById("dh_timeline_block");
        block.classList.remove("d-none");
        const drawn = dhCharts.timeline(document.getElementById("dh_timeline"), bars, {max: 15});
        block.classList.toggle("d-none", !drawn);
        lastFindings = bars;
    }

    function rolePill(role) {
        const r = ROLE[role] || {tone: "grey", label: role};
        return el("span", {class: "dh-pill dh-" + r.tone, text: r.label});
    }

    // --- send to tuning queue ---

    function sentLabel(entry) {
        return el("span", {class: "dh-meta text-nowrap"}, [
            pill("In tuning queue", "green", "✓"), " ",
            el("a", {href: TUNING_PAGE + encodeURIComponent(entry.item_id), text: "item #" + entry.item_id}),
        ]);
    }

    function tuningButton(kind, problemId, hunt) {
        const key = kind + ":" + problemId + ":" + hunt.uuid;
        if (tuningSent[key]) { return sentLabel(tuningSent[key]); }
        if (!hunt.uuid) { return el("span", {}); }
        const holder = el("span", {});
        const button = el("button", {type: "button", class: "btn-sm text-nowrap py-0", text: "Send to tuning queue"});
        button.addEventListener("click", function() {
            button.disabled = true;
            dhApi.post(API + "/tuning-requests", {kind: kind, problem_id: problemId, hunt_uuid: hunt.uuid}).then(function(entry) {
                tuningSent[key] = entry;
                holder.replaceChildren(sentLabel(entry));
            }).catch(function(error) {
                button.disabled = false;
                holder.appendChild(el("span", {class: "text-danger dh-meta", text: " " + error.message}));
            });
        });
        holder.appendChild(button);
        return holder;
    }

    function tuningRow(tr, columns, finding) {
        const cell = resultRow(tr, columns);
        cell.replaceChildren(el("div", {class: "dh-meta mb-1", text: "Send a hunt that reads this source to the tuning queue, with this finding as the evidence:"}));
        (finding.hunt_refs || []).forEach(function(hunt) {
            cell.appendChild(el("div", {class: "d-flex gap-2 align-items-center mb-1"}, [
                tuningButton("finding", finding.id, hunt), el("span", {text: hunt.name}), el("code", {class: "dh-meta", text: hunt.path || ""}),
            ]));
        });
    }

    // --- parsers ---

    function replayBlock(replayed, huntList, changeId) {
        const box = el("div", {class: "dh-meta"});
        if (replayed) {
            const fields = replayed.fields || [];
            const datasets = Object.entries(replayed.datasets || {}).map(function([d, n]) { return d + " " + n; }).join(", ");
            const how = replayed.pinned_at
                ? "Re-read " + replayed.events + " events pinned before the change (" + datasets + "): "
                : "Replayed " + replayed.events + " recent events (" + datasets + ") through both versions: ";
            box.appendChild(el("div", {text: how +
                (fields.length ? fields.length + " field(s) parse differently" : "every field parses the same") +
                (replayed.dropped_events ? "; " + replayed.dropped_events + " event(s) no longer parsed" : "") + "."}));
            if (fields.length) {
                const table = el("table", {class: "table dh-replay mt-1 mb-1"}, [
                    el("thead", {}, [el("tr", {}, ["Field", "Change", "Events", "Example", "Datasets"].map(function(h) { return el("th", {text: h}); }))]),
                ]);
                const body = el("tbody");
                fields.slice(0, 25).forEach(function(f) {
                    // a field can be removed on some events and changed on others: show every kind
                    const kinds = ["removed", "changed", "added"].filter(function(k) { return f[k]; });
                    const value = function(v) { return v === null || v === undefined ? "∅" : JSON.stringify(v); };
                    body.appendChild(row([el("code", {text: f.field}), kinds.join(", "),
                                          kinds.map(function(k) { return f[k] + " " + k; }).join(", "),
                                          el("code", {text: value(f.old) + " → " + value(f.new)}), (f.datasets || []).join(", ")]));
                });
                table.appendChild(body);
                box.appendChild(table);
            }
        }
        const affected = (huntList || []).filter(function(h) { return (h.at_risk || []).length; });
        affected.forEach(function(h) {
            const line = el("div", {class: "mb-1"}, [el("strong", {text: h.name}), ": "]);
            h.at_risk.forEach(function(a, i) {
                if (i) { line.appendChild(document.createTextNode(", ")); }
                line.appendChild(el("code", {text: a.field}));
                line.appendChild(document.createTextNode(" " + a.change + " "));
                line.appendChild(rolePill(a.role));
            });
            if (changeId) {
                line.appendChild(document.createTextNode(" "));
                line.appendChild(tuningButton("parser", changeId, h));
            }
            box.appendChild(line);
        });
        const others = (huntList || []).length - affected.length;
        if (others > 0) {
            box.appendChild(el("div", {class: "text-muted", text: others + " other hunt(s) read these repositories but use no changed field."}));
        }
        return box;
    }

    function platformPill(platform) {
        return el("span", {class: "dh-pill dh-grey", text: platform});
    }

    function isReplayable(c) { return c.kind === "updated" || c.kind === "edited"; }

    function changeDescription(c) {
        if (isReplayable(c)) {
            const parts = [el("div", {text: (c.old_version || "?") + " → " + (c.new_version || "?") + (c.kind === "edited" ? " (definition edited, same version)" : "")})];
            if (c.events_on_new_version !== null && c.events_on_new_version !== undefined) {
                parts.push(el("div", {class: "text-muted dh-meta", text: Number(c.events_on_new_version).toLocaleString() + " events on the new version in the hour before detection"}));
            }
            if (c.verified_by === "replay" && c.replay) {
                const fields = c.replay.fields || [];
                parts.push(el("div", {class: "dh-meta", text: (c.replay.pinned_at ? "Re-read " + c.replay.events + " pinned events: " : "Replayed " + c.replay.events + " events: ") +
                    (fields.length ? fields.length + " field(s) parse differently" : "every field parses the same")}));
            } else {
                parts.push(el("div", {class: "dh-meta text-warning", text: "Not replayed (" + (c.replay_error || "unknown") + "); judged from the definition text"}));
            }
            if ((c.index_time_changed || []).length) {
                parts.push(el("div", {class: "dh-meta", text: "Index-time settings changed (events indexed from now on): " + c.index_time_changed.join(", ")}));
            }
            if (c.changelog) {
                parts.push(el("details", {}, [el("summary", {class: "dh-meta", text: "changelog"}), el("div", {class: "dh-meta", text: c.changelog})]));
            }
            return el("div", {}, parts);
        }
        const label = {added: "now watched", removed: "uninstalled", unwatched: "no longer connected or seen"}[c.kind] || c.kind;
        return el("span", {text: label + (c.version ? " (" + c.version + ")" : "")});
    }

    function atRisk(c) {
        const box = el("div", {});
        if (isReplayable(c)) { box.appendChild(replayBlock(c.replay, c.hunts, c.id)); }
        if (!box.textContent) { box.appendChild(el("span", {class: "text-muted", text: "none"})); }
        return box;
    }

    // --- verify impact: queue a fresh check, poll it, show the result under the row ---

    function verifyKey(kind, target) { return kind + ":" + target; }

    function resultRow(tr, columns) {
        let sub = tr.nextSibling;
        if (!sub || !sub.classList || !sub.classList.contains("dh-verify")) {
            sub = el("tr", {class: "dh-verify"}, [el("td", {colspan: String(columns)})]);
            tr.parentNode.insertBefore(sub, tr.nextSibling);
        }
        return sub.firstChild;
    }

    function renderVerification(cell, record) {
        cell.replaceChildren();
        const head = el("div", {class: "dh-meta mb-1"});
        if (record.status === "queued" || record.status === "running") {
            head.appendChild(el("span", {class: "spinner me-1", role: "status"}));
            head.appendChild(document.createTextNode(record.status === "queued" ? "Queued…" : "Checking now…"));
            cell.appendChild(head);
            return;
        }
        if (record.status === "failed") {
            cell.appendChild(el("div", {class: "text-danger dh-meta", text: "The check failed: " + (record.error || "unknown error")}));
            return;
        }
        head.appendChild(el("strong", {text: "Checked "}));
        head.appendChild(when(record.finished_at));
        head.appendChild(document.createTextNode(record.requested_by ? " for " + record.requested_by : ""));
        cell.appendChild(head);
        const result = record.result || {};
        if (record.kind === "parser") {
            const v = result.verification || result;
            cell.appendChild(el("div", {class: "mb-1"}, [severityPill(v.severity), " " + v.parser + " " + v.old_version + " → " + v.new_version]));
            cell.appendChild(replayBlock(v.replay, v.hunts));
            return;
        }
        (result.sources || []).forEach(function(source) {
            const line = el("div", {class: "mb-1"}, [statusPill(source.status), " " + source.sample_count + " events in " + windowText(source.lookback_minutes)]);
            if (source.last_seen) { line.appendChild(document.createTextNode("; last event ")); line.appendChild(when(source.last_seen)); }
            if (source.event_lag_minutes !== null && source.event_lag_minutes !== undefined) { line.appendChild(document.createTextNode("; " + lagText(source.event_lag_minutes))); }
            cell.appendChild(line);
            (source.findings || []).forEach(function(f) {
                cell.appendChild(el("div", {class: "dh-meta"}, [severityPill(f.severity), " ", el("strong", {text: f.rule}), " — " + f.message]));
            });
            if (!(source.findings || []).length) { cell.appendChild(el("div", {class: "dh-meta text-muted", text: "No findings now."})); }
        });
    }

    // the cell each open check is shown in, by check id: a table re-rendered while it runs moves it
    const polling = {};

    function poll(id) {
        dhApi.get(API + "/verifications/" + encodeURIComponent(id)).then(function(record) {
            verifications[verifyKey(record.kind, record.target)] = record;
            renderVerification(polling[id], record);
            if (record.status === "queued" || record.status === "running") {
                setTimeout(function() { poll(id); }, POLL_MS);
                return;
            }
            delete polling[id];
            // a source re-check settles that source's findings and row: show them, and the totals
            if (record.kind === "source" && record.status === "done") { loadDashboard(); loadSources(); }
        }).catch(function(error) {
            polling[id].replaceChildren(el("div", {class: "text-danger dh-meta", text: "Could not read the check: " + error.message}));
            delete polling[id];
        });
    }

    function showVerification(tr, columns, record) {
        const cell = resultRow(tr, columns);
        renderVerification(cell, record);
        if (record.status === "queued" || record.status === "running") {
            const started = record.id in polling;
            polling[record.id] = cell;
            if (!started) { setTimeout(function() { poll(record.id); }, POLL_MS); }
        }
    }

    function verifyButton(kind, target, label, columns) {
        const button = el("button", {type: "button", class: "btn-sm text-nowrap", text: label});
        button.addEventListener("click", function() {
            const tr = button.closest("tr");
            button.disabled = true;
            dhApi.post(API + "/verifications", {kind: kind, target: target}).then(function(record) {
                verifications[verifyKey(kind, target)] = record;
                showVerification(tr, columns, record);
            }).catch(function(error) {
                resultRow(tr, columns).replaceChildren(el("div", {class: "text-danger dh-meta", text: error.message}));
            }).finally(function() { button.disabled = false; });
        });
        return button;
    }

    // after the rows exist: the last check of each target, while it runs, and once finished only if
    // it is newer than what the row shows (a later scheduled check supersedes it)
    function attachVerifications(body, kind, columns) {
        Array.from(body.querySelectorAll("tr[data-target]")).forEach(function(tr) {
            const record = verifications[verifyKey(tr.getAttribute("data-kind") || kind, tr.getAttribute("data-target"))];
            if (record && !superseded(record, tr.getAttribute("data-as-of"))) { showVerification(tr, columns, record); }
        });
    }

    function superseded(record, asOf) {
        if (record.status === "queued" || record.status === "running" || !asOf || !record.finished_at) { return false; }
        return dhTime.ms(record.finished_at) < dhTime.ms(asOf);
    }

    function windowText(minutes) {
        return minutes >= 120 ? Math.round(minutes / 60) + " h" : minutes + " min";
    }

    // a delayed source's newest events are stamped this long before they arrived
    function lagText(minutes) {
        const span = minutes >= 120 ? Math.round(minutes / 60) + "h" : Math.round(minutes) + "m";
        return "stamped ~" + span + " before delivery";
    }

    function rate(perHour) {
        if (perHour === null || perHour === undefined) { return ""; }
        if (perHour >= 1) { return "~" + Math.round(perHour).toLocaleString() + "/hour"; }
        if (perHour * 24 >= 1) { return "~" + Math.round(perHour * 24) + "/day"; }
        return "~" + (perHour * 24 * 7).toFixed(1) + "/week";
    }

    function diffButton(c) {
        if (!c.has_diff) { return el("span", {}); }
        const button = el("button", {type: "button", class: "btn-sm text-nowrap", text: "diff"});
        button.addEventListener("click", function() { showDiff(c); });
        return button;
    }

    function showDiff(c) {
        const body = document.getElementById("dh_diff_body");
        document.getElementById("dh_diff_title").textContent = c.parser + " " + (c.old_version || "") + " → " + (c.new_version || "");
        body.replaceChildren(document.createTextNode("loading…"));
        document.getElementById("dh_diff_modal").showModal();
        dhApi.text(API + "/parsers/changes/" + encodeURIComponent(c.id) + "/diff")
            .then(function(text) {
                body.replaceChildren();
                text.split("\n").forEach(function(line) {
                    let cls = "";
                    if (line.startsWith("@@")) { cls = "hunk"; }
                    else if (line.startsWith("+") && !line.startsWith("+++")) { cls = "add"; }
                    else if (line.startsWith("-") && !line.startsWith("---")) { cls = "del"; }
                    body.appendChild(el("span", {class: cls, text: line + "\n"}));
                });
            })
            .catch(function(error) { body.replaceChildren(document.createTextNode("Could not load the diff: " + error.message)); });
    }

    function renderParsers(data) {
        const changes = data.parser_changes;
        const warnings = changes.filter(function(c) { return c.severity === "warning"; }).length;
        count("dh_count_changes", changes.length, warnings ? "tone-warn" : "tone-neutral");
        // only a parser's newest change can be replayed again: the state keeps the version it replaced
        const newest = {};
        changes.forEach(function(c) {
            const key = c.platform + "/" + c.parser;
            if (!(key in newest) && isReplayable(c)) { newest[key] = c.id; }
        });
        fill("dh_changes", changes.map(function(c) {
            const target = c.platform + "/" + c.parser;
            const latest = newest[target] === c.id;
            const actions = el("div", {class: "d-flex flex-column gap-1"}, [diffButton(c)]);
            if (latest) { actions.appendChild(verifyButton("parser", target, "Verify impact", 6)); }
            const tr = row([when(c.detected_at),
                            el("span", {}, [severityPill(c.severity), " ", el("strong", {text: c.parser}), " ", platformPill(c.platform)]),
                            changeDescription(c), (c.repos || []).join(", "), atRisk(c), actions]);
            return latest ? targeted(tr, target, c.detected_at, "parser") : tr;
        }), "No parser change in the last 90 days.", 6);
        attachVerifications(document.getElementById("dh_changes"), "parser", 6);

        const p = data.parsers || {platforms: {}, watched: []};
        const note = document.getElementById("dh_parsers_note");
        note.replaceChildren();
        Object.keys(p.platforms || {}).sort().forEach(function(platform) {
            const info = p.platforms[platform];
            note.appendChild(el("div", {}, [el("strong", {text: platform}), ": versions checked ", when(info.checked_at),
                                            ", repositories from the census ", when(info.census_checked_at), "."]));
            (info.errors || []).forEach(function(e) { note.appendChild(el("div", {class: "text-danger", text: platform + ": " + e})); });
        });
        fill("dh_parsers", (p.watched || []).map(function(w) {
            // an extension's events carry its base parser's version, so an older version is only
            // "still parsing" when the current one is in the data too
            const seen = w.versions_seen || [];
            const stale = seen.filter(function(v) { return v !== w.version; });
            const versions = el("span", {}, [seen.join(", ") || "—"]);
            if (stale.length && seen.indexOf(w.version) >= 0) { versions.appendChild(el("span", {class: "text-muted dh-meta", text: " (older version still parsing)"})); }
            return row([platformPill(w.platform), el("strong", {text: w.name}), w.version || "—",
                        (w.parser_type || "—") + (w.connected ? ", connected" : ""),
                        (w.repos || []).join(", ") || "—", versions, when(w.last_seen)]);
        }), "The parser watch has not run yet.", 7);
    }

    // --- sources ---

    function renderSources() {
        const status = document.getElementById("dh_source_status").value;
        const q = document.getElementById("dh_source_q").value.trim().toLowerCase();
        const shown = sources.filter(function(s) {
            if (status === "problems" && (s.status === "healthy" || s.status === "quiet" || s.status === "delayed" || s.status === "insufficient_sample") && !(s.findings || []).some(function(f) { return f.severity !== "info"; })) { return false; }
            if (status && status !== "problems" && s.status !== status) { return false; }
            if (q && (s.source_id + " " + (s.dependent_hunts || []).join(" ")).toLowerCase().indexOf(q) < 0) { return false; }
            return true;
        });
        document.getElementById("dh_sources_note").textContent = shown.length + " of " + sources.length + " sources";
        fill("dh_sources", shown.map(function(s) {
            const findings = el("div", {});
            (s.findings || []).forEach(function(f) {
                findings.appendChild(el("div", {class: "mb-1"}, [severityPill(f.severity), " ", el("strong", {text: f.rule}), " — " + f.message]));
            });
            (s.errors || []).forEach(function(e) { findings.appendChild(el("div", {class: "text-danger dh-meta", text: e})); });
            const events = el("div", {text: String(s.sample_count)});
            if (s.last_seen) {
                events.appendChild(el("div", {class: "text-muted dh-meta"}, ["last ", when(s.last_seen), s.per_hour !== null && s.per_hour !== undefined ? ", normally " + rate(s.per_hour) : ""]));
            }
            if (s.event_lag_minutes !== null && s.event_lag_minutes !== undefined) {
                events.appendChild(el("div", {class: "text-muted dh-meta", text: lagText(s.event_lag_minutes)}));
            }
            if (s.pipe && s.pipe_alive !== null && s.pipe_alive !== undefined) {
                events.appendChild(el("div", {class: "dh-meta " + (s.pipe_alive ? "text-muted" : "text-danger"),
                    text: "pipe " + s.pipe + (s.pipe_alive ? " delivering" : " silent")}));
            }
            const state = el("div", {}, [statusPill(s.status)]);
            if (s.type === "alert") {
                state.appendChild(el("div", {class: "mt-1"}, [el("span", {class: "dh-pill dh-grey", title: "Carries detections another product raised: silence usually means nothing happened, so it is judged by its pipe", text: "alert"})]));
            }
            return targeted(row([state,
                        el("div", {}, [el("code", {text: s.source_id}), el("div", {class: "text-muted dh-meta", text: s.query_scope || ""})]),
                        runs.length ? dhCharts.strip(statusesOf(s.source_id)) : el("span", {class: "text-muted", text: "—"}),
                        events, windowText(s.lookback_minutes),
                        hunts(s.dependent_hunts), findings, verifyButton("source", s.source_id, "Re-check now", 8)]), s.source_id, s.checked_at);
        }), "No source matches.", 8);
        attachVerifications(document.getElementById("dh_sources"), "source", 8);
    }

    // --- senders ---

    function senderPill(status) {
        const s = SENDER_STATUS[status] || {tone: "grey", symbol: "•", label: String(status).replace(/_/g, " ")};
        return pill(s.label, s.tone, s.symbol);
    }

    function feedTone(feed) {
        if (feed.severity === "critical" || feed.status === "outage") { return "red"; }
        if (feed.severity === "warning" || feed.status === "degraded") { return "amber"; }
        if (feed.status === "query_error") { return "grey"; }
        return "green";
    }

    function feedCounts(feed) {
        const c = feed.counts || {};
        const known = Object.keys(c).reduce(function(sum, k) {
            return sum + (["maintenance", "decommissioned"].indexOf(k) >= 0 ? 0 : c[k] || 0);
        }, 0);
        const down = (c.silent || 0) + (c.never_seen || 0);
        return {known: known, down: down, delivering: known - down - (c.offline || 0)};
    }

    function sendersCard(data) {
        const box = document.getElementById("dh_senders_summary");
        box.replaceChildren();
        box.classList.remove("text-muted");
        if (!data) {
            box.appendChild(el("div", {class: "text-muted", text: "No check with a sender census has completed yet."}));
            return;
        }
        const s = data.summary || {};
        const tiles = el("div", {class: "dh-tiles"});
        [["silent", "red", "✕", (s.silent || 0) + (s.never_seen || 0), "silent or missing"],
         ["degraded", "amber", "▲", s.degraded || 0, "degraded"],
         ["reporting", "green", "✓", (s.reporting || 0) + (s.quiet || 0) + (s.new || 0), "delivering"]].forEach(function(t) {
            tiles.appendChild(el("div", {class: "dh-tile dh-" + (t[3] ? t[1] : "grey")}, [
                el("b", {text: String(t[3])}), el("span", {}, [el("span", {"aria-hidden": "true", text: t[2] + " "}), t[4]])]));
        });
        box.appendChild(tiles);
        const list = el("div", {class: "mt-2"});
        const rank = {red: 0, amber: 1, grey: 2, green: 3};
        (data.feeds || []).slice().sort(function(a, b) { return rank[feedTone(a)] - rank[feedTone(b)]; }).forEach(function(feed) {
            const n = feedCounts(feed);
            const link = el("a", {href: "#", class: "d-flex justify-content-between text-decoration-none text-body", title: "Show " + feed.name}, [
                el("span", {}, [el("span", {class: "dh-chip-dot dh-chip-inline dh-chip-" + feedTone(feed)}), feed.name]),
                el("span", {class: n.down ? "text-danger fw-semibold" : "text-muted", text: n.delivering + "/" + n.known}),
            ]);
            link.addEventListener("click", function(e) { e.preventDefault(); showSender(feed.feed_id, null); });
            list.appendChild(link);
        });
        box.appendChild(list);
        box.appendChild(el("div", {class: "text-muted mt-1"}, ["counted ", when(data.checked_at)]));
    }

    function showSender(feedId, sender) {
        selectedFeed = feedId;
        highlightSender = sender || null;
        openSender = sender || null;
        setCollapsed(feedId, false);
        showTab("dh_tab_senders");
        const card = document.getElementById("dh_feed_" + feedId);
        if (card) { card.scrollIntoView({behavior: "smooth", block: "start"}); }
    }

    function senderDetail(feed, s) {
        const box = el("div", {class: "dh-sender-detail"});
        const head = el("div", {class: "d-flex flex-wrap align-items-center gap-2 mb-1"}, [
            el("code", {class: "fs-6", text: s.sender}), senderPill(s.status), el("span", {class: "dh-pill dh-grey", text: s.tier + " tier"})]);
        box.appendChild(head);
        const facts = [];
        if (s.last_seen) { facts.push(["last delivery", when(s.last_seen)]); } else { facts.push(["last delivery", "not in the window"]); }
        if (s.per_hour !== null && s.per_hour !== undefined) { facts.push(["normally", dhCharts.rate(s.per_hour)]); }
        if (s.threshold_minutes) { facts.push(["news after", dhCharts.minutes(s.threshold_minutes) + " of silence"]); }
        if (s.coverage !== null && s.coverage !== undefined) { facts.push(["delivered in", Math.round(s.coverage * 100) + "% of its slots"]); }
        if (s.usual_gap_hours) { facts.push(["usual gap", s.usual_gap_hours + " h"]); }
        if (s.recent_events !== null && s.recent_events !== undefined) {
            facts.push(["last day", s.recent_events.toLocaleString() + (s.expected_recent ? " (normally ~" + s.expected_recent.toLocaleString() + ")" : "")]);
        }
        if (s.lag_minutes !== null && s.lag_minutes !== undefined && Math.abs(s.lag_minutes) >= 5) { facts.push(["arrives", dhCharts.minutes(Math.abs(s.lag_minutes)) + (s.lag_minutes > 0 ? " after" : " before") + " its timestamps"]); }
        if (s.first_seen) { facts.push(["first seen", when(s.first_seen)]); }
        if (s.witness) {
            facts.push([s.witness.name, s.witness.alive === true ? "host up" : s.witness.alive === false ? "host not heard from" : s.witness.member ? "unknown" : "does not list it"]);
        }
        const dl = el("div", {class: "d-flex flex-wrap gap-3"});
        facts.forEach(function(f) { dl.appendChild(el("div", {}, [el("span", {class: "text-muted", text: f[0] + ": "}), f[1] instanceof Node ? f[1] : String(f[1])])); });
        box.appendChild(dl);
        const values = Object.keys(s.content || {});
        if (values.length) {
            const chips = el("div", {class: "mt-1"}, [el("span", {class: "text-muted", text: (feed.content_field || "content") + " in the last day: "})]);
            values.forEach(function(v) {
                const c = s.content[v];
                chips.appendChild(el("span", {class: "dh-content-chip" + (c.missing ? " dh-missing" : ""),
                    title: c.present_days + " of " + c.baseline_days + " days before, ~" + c.daily + "/day",
                    text: v + " " + (c.missing ? "✕ none" : Number(c.recent).toLocaleString())}));
            });
            box.appendChild(chips);
        }
        if (s.note) { box.appendChild(el("div", {class: "text-muted mt-1", text: s.note})); }
        (s.findings || []).forEach(function(f) {
            box.appendChild(el("div", {class: "mt-1"}, [severityPill(f.severity), " ", el("strong", {text: f.rule}), " — " + f.message]));
        });
        return box;
    }

    // a sender needs a look when it is in a problem state or carries a finding above info
    function needsLook(s) {
        return ["silent", "never_seen", "degraded", "offline"].indexOf(s.status) >= 0
            || (s.severity && s.severity !== "info");
    }

    // a feed opens on its own only when something in it needs a look; the analyst's choice is kept
    const COLLAPSE_KEY = "dh_senders_collapsed";
    const collapsedChoice = JSON.parse(localStorage.getItem(COLLAPSE_KEY) || "{}");
    const showAllHealthy = {};
    const HEALTHY_SHOWN = 3;

    function isCollapsed(feed) {
        if (feed.feed_id in collapsedChoice) { return collapsedChoice[feed.feed_id]; }
        return !(feed.findings || []).some(function(f) { return f.severity !== "info"; })
            && !(feed.senders || []).some(needsLook);
    }

    function setCollapsed(feedId, value) {
        collapsedChoice[feedId] = value;
        localStorage.setItem(COLLAPSE_KEY, JSON.stringify(collapsedChoice));
    }

    function feedCard(feed, q) {
        const collapsed = isCollapsed(feed) && !q;
        const card = el("div", {class: "dh-feed-card" + (collapsed ? " dh-collapsed" : ""), id: "dh_feed_" + feed.feed_id});
        const fs = FEED_STATUS[feed.status] || FEED_STATUS.ok;
        const n = feedCounts(feed);
        const toggle = el("button", {type: "button", class: "dh-collapse-toggle", "aria-expanded": String(!collapsed),
                                     title: collapsed ? "Show this feed" : "Fold this feed"}, [
            el("span", {class: "dh-chevron", "aria-hidden": "true", text: collapsed ? "▶" : "▼"}), el("h3", {text: feed.name})]);
        toggle.addEventListener("click", function() { setCollapsed(feed.feed_id, !collapsed); renderSenders(); });
        const head = el("div", {class: "dh-feed-head"}, [toggle, pill(fs.label, fs.tone, fs.symbol),
            el("span", {class: "dh-kv fw-semibold" + (n.down ? " text-danger" : ""), text: n.delivering + " of " + n.known + " delivering"}),
            el("span", {class: "dh-pill dh-grey", text: feed.tier + " tier"})]);
        if (!collapsed) {
            head.appendChild(el("span", {class: "dh-kv"}, ["key ", el("code", {text: feed.key}), (feed.normalize || []).length ? " (" + feed.normalize.join(", ") + ")" : ""]));
            head.appendChild(el("span", {class: "dh-kv"}, [el("code", {text: feed.scope})]));
            head.appendChild(el("span", {class: "dh-kv", text: feed.window_days + " days in " + feed.slot_hours + "-hour slots" + (feed.duration_seconds ? ", counted in " + Math.round(feed.duration_seconds) + " s" : "")}));
        }
        card.appendChild(head);
        const tiles = el("div", {class: "dh-mini-tiles"});
        Object.keys(SENDER_STATUS).forEach(function(status) {
            const number = (feed.counts || {})[status];
            if (!number) { return; }
            const s = SENDER_STATUS[status];
            tiles.appendChild(el("div", {class: "dh-tile dh-" + s.tone}, [el("b", {text: String(number)}), el("span", {text: s.label.toLowerCase()})]));
        });
        card.appendChild(tiles);
        if (collapsed) { return card; }
        if (feed.witness) {
            const w = feed.witness;
            card.appendChild(el("div", {class: "dh-kv mb-1", text: "Witness: " + w.name + " lists " + w.members + " host(s), " + w.alive + " up now"
                + ((w.errors || []).length ? " — " + w.errors.join("; ") : "") + ". A silent sender whose host is up is a logging fault; one whose host is down is offline, not an alert."}));
        }
        (feed.findings || []).forEach(function(f) {
            card.appendChild(el("div", {class: "mb-1"}, [severityPill(f.severity), " ", el("strong", {text: f.rule}), " — " + f.message]));
        });
        (feed.errors || []).forEach(function(e) { card.appendChild(el("div", {class: "text-danger dh-meta", text: e})); });
        if (!(feed.senders || []).length) {
            card.appendChild(el("div", {class: "text-muted dh-meta", text: "No sender counted."}));
            return card;
        }
        const area = el("div", {class: "dh-chart"});
        card.appendChild(area);
        // what needs a look, then a few that are fine to compare it against; the rest folded away
        const matching = feed.senders.filter(function(s) { return !q || s.sender.toLowerCase().indexOf(q) >= 0; });
        const look = matching.filter(needsLook);
        // the comparison rows are the steadiest senders, not the quiet or new ones
        const steady = {reporting: 0, quiet: 1, new: 2};
        const fine = matching.filter(function(s) { return !needsLook(s); }).sort(function(a, b) {
            const ra = a.status in steady ? steady[a.status] : 3, rb = b.status in steady ? steady[b.status] : 3;
            return ra - rb || (b.coverage || 0) - (a.coverage || 0) || (b.events || 0) - (a.events || 0);
        });
        const everything = q || showAllHealthy[feed.feed_id];
        const keep = everything ? fine.length : (look.length ? HEALTHY_SHOWN : Math.min(HEALTHY_SHOWN * 2, SENDERS_SHOWN));
        // the open sender stays in view even when it is one of the folded ones
        const opened = fine.findIndex(function(s) { return s.sender === openSender; });
        let rows = look.concat(fine.slice(0, keep));
        if (opened >= keep) { rows.push(fine[opened]); }
        const hidden = fine.length - rows.length + look.length;
        if (look.length && rows.length > look.length) {
            rows = rows.slice();
            rows.splice(look.length, 0, null);
        }
        const map = el("div", {class: "dh-chart mt-1"});
        card.appendChild(map);
        const detail = el("div", {});
        card.appendChild(detail);
        const more = el("div", {class: "mt-1 dh-meta"});
        if (hidden > 0) {
            const link = el("a", {href: "#", text: "Show the other " + hidden + " sender(s) that are fine"});
            link.addEventListener("click", function(e) { e.preventDefault(); showAllHealthy[feed.feed_id] = true; renderSenders(); });
            more.appendChild(link);
        } else if (showAllHealthy[feed.feed_id] && fine.length > HEALTHY_SHOWN && !q) {
            const link = el("a", {href: "#", text: "Show only what needs a look"});
            link.addEventListener("click", function(e) { e.preventDefault(); showAllHealthy[feed.feed_id] = false; renderSenders(); });
            more.appendChild(link);
        }
        card.appendChild(more);
        const select = function(s) {
            openSender = openSender === s.sender ? null : s.sender;
            highlightSender = openSender;
            draw();
        };
        function draw() {
            dhCharts.reporting(area, feed);
            dhCharts.heatmap(map, feed, {rows: rows, onSelect: select, highlight: highlightSender,
                                         dividerLabel: (fine.length ? "fine, for comparison" : "")});
            detail.replaceChildren();
            const s = rows.find(function(r) { return r && r.sender === openSender; });
            if (s) { detail.appendChild(senderDetail(feed, s)); }
        }
        // drawn once the card is in the page, so the charts know their width
        card.draw = draw;
        return card;
    }

    function renderSenders() {
        const holder = document.getElementById("dh_feeds");
        const chips = document.getElementById("dh_feed_chips");
        const note = document.getElementById("dh_senders_note");
        if (!senderFeeds) { return; }
        const feeds = senderFeeds.feeds || [];
        if (!feeds.length) { note.textContent = "No feed is configured in senders.yaml."; holder.replaceChildren(); return; }
        chips.replaceChildren();
        const all = el("button", {type: "button", class: "dh-feed-chip" + (selectedFeed ? "" : " active")}, ["All feeds"]);
        all.addEventListener("click", function() { selectedFeed = null; highlightSender = openSender = null; renderSenders(); });
        chips.appendChild(all);
        feeds.forEach(function(feed) {
            const n = feedCounts(feed);
            const chip = el("button", {type: "button", class: "dh-feed-chip" + (selectedFeed === feed.feed_id ? " active" : ""), title: feed.name}, [
                el("span", {class: "dh-chip-dot dh-chip-" + feedTone(feed)}), feed.name, el("b", {text: n.delivering + "/" + n.known})]);
            chip.addEventListener("click", function() { selectedFeed = feed.feed_id; highlightSender = openSender = null; renderSenders(); });
            chips.appendChild(chip);
        });
        const q = document.getElementById("dh_sender_q").value.trim().toLowerCase();
        const shown = feeds.filter(function(f) { return !selectedFeed || f.feed_id === selectedFeed; })
            .filter(function(f) { return !q || (f.senders || []).some(function(s) { return s.sender.toLowerCase().indexOf(q) >= 0; }); });
        // the worst feeds first when all are shown
        const rank = {red: 0, amber: 1, grey: 2, green: 3};
        shown.sort(function(a, b) { return rank[feedTone(a)] - rank[feedTone(b)]; });
        note.replaceChildren("Counted ", when(senderFeeds.checked_at), " by the last full check.");
        holder.replaceChildren();
        const cards = shown.map(function(feed) { return feedCard(feed, q); });
        cards.forEach(function(card) { holder.appendChild(card); });
        cards.forEach(function(card) { if (card.draw) { card.draw(); } });
        if (!shown.length) { holder.appendChild(el("div", {class: "text-muted", text: "No sender matches."})); }
    }

    function loadSenders() {
        dhApi.get(API + "/senders").then(function(data) {
            senderFeeds = data;
            // the badge counts what needs a person: senders at warning or worse, coloured by the worst
            const flagged = (data.feeds || []).reduce(function(acc, f) {
                (f.senders || []).forEach(function(s) { if (s.severity === "critical" || s.severity === "warning") { acc.push(s.severity); } });
                (f.findings || []).forEach(function(x) { if (x.severity !== "info") { acc.push(x.severity); } });
                return acc;
            }, []);
            count("dh_count_senders", flagged.length, flagged.indexOf("critical") >= 0 ? "tone-bad" : flagged.length ? "tone-warn" : "tone-neutral");
            renderSenders();
        }).catch(function(error) {
            document.getElementById("dh_senders_note").textContent = error.status === 404
                ? "No check with a sender census has completed yet." : "Could not load senders: " + error.message;
        });
    }

    // --- trends ---

    function statusesOf(sourceId) {
        return runs.slice(-24).map(function(r) {
            return {checked_at: r.checked_at, status: (r.sources || {})[sourceId] || "healthy"};
        });
    }

    function loadHistory() {
        dhApi.get(API + "/history").then(function(data) {
            runs = data.runs || [];
            dhCharts.trend(document.getElementById("dh_trend"), runs);
            if (sources.length) { renderSources(); }
        }).catch(function(error) {
            document.getElementById("dh_trend").textContent = "Could not load the check history: " + error.message;
        });
    }

    function drawTimeline() {
        if (lastFindings.length) { dhCharts.timeline(document.getElementById("dh_timeline"), lastFindings, {max: 15}); }
    }

    function isShown(id) { return !document.getElementById(id).classList.contains("d-none"); }

    function showTab(id) {
        document.querySelectorAll(".dh-tabs button[data-tab]").forEach(function(button) {
            const active = button.dataset.tab === id;
            button.classList.toggle("active", active);
            button.setAttribute("aria-selected", String(active));
            document.getElementById(button.dataset.tab).classList.toggle("d-none", !active);
        });
        // a hidden tab has no width: draw its charts when it is shown
        if (id === "dh_tab_senders") { renderSenders(); }
        if (id === "dh_tab_findings") { drawTimeline(); }
    }

    let resizeTimer = null;
    window.addEventListener("resize", function() {
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(function() {
            dhCharts.trend(document.getElementById("dh_trend"), runs);
            if (isShown("dh_tab_senders")) { renderSenders(); }
            if (isShown("dh_tab_findings")) { drawTimeline(); }
        }, 200);
    });

    function showError(error) {
        const box = document.getElementById("dh_error");
        box.textContent = "Could not load data health: " + error.message;
        box.classList.remove("d-none");
    }

    function loadDashboard() {
        dhApi.get(API + "/dashboard").then(function(data) {
            verifications = data.verifications || {};
            tuningSent = data.tuning_sent || {};
            const routing = data.routing || {};
            suppressions = routing.suppressions || [];
            suppressedFindings = new Set(routing.suppressed_findings || []);
            jobCards(data.jobs || {});
            summaryCard(data.health);
            sendersCard(data.senders);
            renderFindings(data);
            renderParsers(data);
        }).catch(showError);
    }

    function loadSources() {
        dhApi.get(API + "/sources").then(function(data) {
            sources = data.sources;
            count("dh_count_sources", sources.length);
            renderSources();
        }).catch(function(error) {
            document.getElementById("dh_sources_note").textContent = error.status === 404 ? "No health check has completed yet." : "Could not load sources: " + error.message;
        });
    }

    document.addEventListener("DOMContentLoaded", function() {
        loadDashboard();
        loadSources();
        loadSenders();
        loadHistory();
        document.querySelectorAll(".dh-tabs button[data-tab]").forEach(function(button) {
            button.addEventListener("click", function() { showTab(button.dataset.tab); });
        });
        document.getElementById("dh_diff_close").addEventListener("click", function() { document.getElementById("dh_diff_modal").close(); });
        document.getElementById("dh_source_status").addEventListener("change", renderSources);
        document.getElementById("dh_source_q").addEventListener("input", renderSources);
        document.getElementById("dh_source_filters").addEventListener("submit", function(e) { e.preventDefault(); });
        ["dh_senders_expand", "dh_senders_fold"].forEach(function(id) {
            document.getElementById(id).addEventListener("click", function() {
                ((senderFeeds && senderFeeds.feeds) || []).forEach(function(f) { setCollapsed(f.feed_id, id === "dh_senders_fold"); });
                renderSenders();
            });
        });
        document.getElementById("dh_sender_q").addEventListener("input", renderSenders);
    });
})();
