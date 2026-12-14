// A command names one alert by firing ace-disposition on its row, with a selectable
// disposition in detail. Only the bulk button reads the checked boxes.
(() => {
    const dialog = document.getElementById("disposition-dialog");
    const review = document.getElementById("disposition-review");
    if (!review) return;
    const cursor = document.getElementById("cursor");
    const comment = review.elements.comment;
    const confirm = review.elements.confirm;
    const list = review.querySelector("ul");
    const warning = review.querySelector("[role=alert]");
    let current, submitting = false;

    function resetSubmission() {
        submitting = false;
        confirm.disabled = false;
    }
    window.addEventListener("pageshow", event => {
        if (event.persisted && submitting) resetSubmission();
    });

    function hidden(name, value) {
        const field = document.createElement("input");
        field.type = "hidden";
        field.name = name;
        field.value = value;
        list.append(field);
    }

    function pinOptions(reviewed, decision) {
        review.querySelector(".pin-options")?.remove();
        confirm.removeAttribute("formaction");
        comment.required = false;
        const label = review.querySelector('label[for="review-comment"]');
        label.textContent = "Comment (optional)";
        const template = reviewed && document.querySelector("#preview-content template[data-pin-choices]");
        if (!template || !template.dataset.pinChoices.split(" ").includes(decision)) return;
        comment.after(template.content.cloneNode(true));
        const options = review.querySelector(".pin-options");
        const pin = options.querySelector("input");
        options.addEventListener("change", () => {
            pin.value = options.querySelector("select").value;
            comment.required = pin.checked;
            label.textContent = pin.checked ? "Comment (required to pin)" : "Comment (optional)";
            // An older server would silently discard the pin on its existing route.
            if (pin.checked) confirm.formAction = "/alerts/disposition/recognition/pin";
            else confirm.removeAttribute("formaction");
        });
    }

    function open(source, decision, single) {
        const options = source?.elements.disposition?.options;
        if (dialog.open || document.getElementById("alert-preview")?.open || !options ||
            !Array.from(options).some(option => option.value === decision)) return;
        const selection = () => Array.from(source.elements).filter(field =>
            field.name === "alert" && !field.matches(":disabled") && (single ? field.value === single : field.checked));
        const targets = selection();
        if (!targets.length) {
            source.elements.disposition.setCustomValidity("Select at least one alert to review.");
            source.elements.disposition.reportValidity();
            source.elements.disposition.setCustomValidity("");
            return;
        }
        const versions = new Set(targets.map(field => field.dataset.version));
        const evidence = () => document.querySelector("#preview-content [data-evidence]")?.dataset.evidence;
        const reviewed = source === cursor ? evidence() : null;
        current = () => {
            if (reviewed && reviewed !== evidence()) return false;
            const rows = selection();
            return (single || source.elements.disposition.value === decision) &&
                rows.length === versions.size && rows.every(row => versions.has(row.dataset.version));
        };
        list.replaceChildren();
        if (reviewed) hidden("evidence", reviewed);
        pinOptions(reviewed, decision);
        for (const field of targets) {
            const item = document.createElement("li");
            const id = document.createElement("code");
            id.textContent = field.value;
            item.append(field.dataset.title, id);
            list.append(item);
            hidden("alert", field.value);
            hidden("review", field.dataset.version);
        }
        // A shortcut on a row never inherits the bulk form's draft or tuning request.
        const rowShortcut = single && targets[0].type === "checkbox";
        if (!rowShortcut) {
            for (const [name, value] of new FormData(source)) {
                if (["request_signature_tuning", "tune_listed", "tune_signature"].includes(name))
                    hidden(name, value);
            }
        }
        review.elements.next.value = source.elements.next.value;
        review.elements.disposition.value = decision;
        comment.value = rowShortcut ? "" : source.elements.comment?.value ?? "";
        confirm.value = decision;
        confirm.textContent = "Confirm " + decision + " for " + targets.length +
            (targets.length === 1 ? " alert" : " alerts");
        warning.textContent = reviewed ?
            "The alert or its evidence changed. Cancel and review it again before deciding." :
            "The selection changed. Copy your draft, cancel and review the alerts again.";
        warning.hidden = true;
        resetSubmission();
        dialog.showModal();
        review.dispatchEvent(new CustomEvent("ace-review", {detail: source}));
        comment.focus();
    }

    function changed() {
        if (!dialog?.open || submitting || current()) return false;
        pinOptions(false);
        warning.hidden = false;
        confirm.disabled = true;
        return true;
    }
    review.addEventListener("ace-refresh", changed);

    document.addEventListener("submit", event => {
        const source = event.target;
        const button = event.submitter;
        if (source === review) {
            if (button !== confirm || submitting) {
                event.preventDefault();
            } else if (changed()) {
                event.preventDefault();
                comment.focus();
            } else {
                submitting = true;
                // The submitter's name must reach the server before we disable it.
                review.addEventListener("formdata", () => { confirm.disabled = true; }, {once: true});
            }
            return;
        }
        if (!dialog || source.closest(".bulk-result")) return;
        if ((button?.getAttribute("formaction") || source.getAttribute("action")) !== "/alerts/disposition/review") return;
        event.preventDefault();
        if (!button) return;
        open(source, source.elements.disposition.value, source.querySelector('input[type=hidden][name=alert]')?.value);
    });

    if (!dialog) {
        comment.focus();
        document.addEventListener("keydown", event => {
            if (event.key === "Escape") review.querySelector("a").click();
        });
        return;
    }

    review.querySelector("a").addEventListener("click", event => {
        event.preventDefault();
        dialog.close();
    });

    function command(target, decision) {
        if (cursor) {
            if (!cursor.hidden && !cursor.querySelector("fieldset").disabled)
                open(cursor, decision, cursor.elements.alert.value);
            return;
        }
        const field = target.closest("tr")?.querySelector("input[name=alert][data-version]") ||
            document.querySelector("form.disposition input[name=alert]");
        if (field) open(field.form, decision, field.value);
    }
    document.addEventListener("ace-disposition", event => command(event.target, event.detail));
    let openingShortcut = false;
    document.addEventListener("keyup", event => {
        if (event.key.toLowerCase() === "f") openingShortcut = false;
    });
    document.addEventListener("keydown", event => {
        // Focus moves to the comment before the browser inserts the printable key.
        if (event.repeat && openingShortcut && event.key.toLowerCase() === "f") {
            event.preventDefault();
            return;
        }
        if (dialog.open) {
            if (event.repeat && (event.key === "Enter" || event.key === " ")) event.preventDefault();
            return;
        }
        if (event.key !== "f" || event.ctrlKey || event.altKey || event.metaKey || event.shiftKey ||
            event.repeat || event.isComposing || event.target.isContentEditable ||
            event.target.closest("textarea, select, input:not([type=checkbox])")) return;
        command(event.target, "FALSE_POSITIVE");
        if (dialog.open) {
            openingShortcut = true;
            event.preventDefault();
        }
    });
})();
