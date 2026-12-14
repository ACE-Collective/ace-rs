"""Review a saved queue in Triage with a delayed response and a live refresh."""
import workspace_visual as visual
from browser_fixture import open_fixture

page = open_fixture(9222)
read, wait = page.evaluate, page.wait


def key(name):
    codes = {"Tab": 9, "Enter": 13, "Escape": 27, " ": 32}
    for event in ["keyDown", "keyUp"]:
        page.call("Input.dispatchKeyEvent", type=event, key=name, windowsVirtualKeyCode=codes.get(name, 0))


def tab_to(selector):
    for _ in range(80):
        if read(f'document.activeElement.matches("{selector}")'):
            return
        key("Tab")
    raise AssertionError(f"unreachable by Tab: {selector}")


def ready(i):
    wait(f"preview {i}", f'''document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[i]}" &&
        !document.querySelector("#cursor fieldset").disabled''')
    assert read('document.querySelector("[data-preview][aria-current]").dataset.preview') == ids[i]


def layout_matches():
    return read('''(() => {
        const find = selector => document.querySelector(selector);
        const box = selector => find(selector).getBoundingClientRect();
        const current = "tr:has([aria-current])";
        return box(".bench-views").right <= box("#alert-page").left &&
            box("#alert-page").right <= box("#preview-content").left &&
            Math.abs(box("#alert-page").left - 232) <= 1 &&
            Math.abs(box("#alert-page").width - 458) < 3 &&
            Math.abs(box(current).height - 59) < 5 &&
            getComputedStyle(find(current)).backgroundColor === "rgb(238, 242, 255)" &&
            getComputedStyle(find(current + " td")).boxShadow.includes("rgb(79, 70, 229)") &&
            getComputedStyle(find("#preview-content h2")).fontSize === "16px" &&
            getComputedStyle(find("#cursor button.primary")).backgroundColor === "rgb(79, 70, 229)";
    })()''')


visual.viewport(page)
page.open("/?f=description:Mail&sort=alert_date&dir=desc&workspace=classic")
read('document.querySelector("[data-switch=triage]").click()')
wait("trial", 'document.body?.dataset.renderer === "triage" && document.readyState === "complete"')
read('document.querySelector(".save-filter input[name=name]").value = "Mail"; document.querySelector(".save-filter").requestSubmit()')
wait("saved view", 'document.querySelector(".bench-views a:last-child")?.textContent.trim() === "Mail"')
tab_to(".bench-views a:last-child")
read("window.before = true")
key("Enter")
wait("reopened saved view", '!window.before && document.readyState === "complete" && location.search.includes("Mail")')
ids = read('Array.from(document.querySelectorAll("[data-preview]"), a => a.dataset.preview)')
assert len(ids) == 10
assert read('document.querySelector(".bench-views [aria-current]")?.textContent.trim()') == "Mail"
key("j")
ready(0)
# Delay delivery after the server completes its first request.
read('''const send = window.fetch;
    window.fetch = async (...args) => {
        if (!String(args[0]).includes("/preview?")) return send(...args);
        window.fetch = send;
        const response = await send(...args);
        const body = await response.text();
        response.text = () => new Promise(resolve => {
            window.release = () => { resolve(body); queueMicrotask(() => window.released = true); };
        });
        return response;
    }''')
key("j")
wait("held response", 'typeof window.release === "function"')
key("f")
assert not read('document.querySelector("#disposition-dialog").open')
key("j")
ready(2)
read("window.release()")
wait("late response", "window.released")
ready(2)
key("k")
ready(1)
assert read("document.activeElement.dataset.preview") == ids[1]
assert "First message" in read('document.querySelector("#preview-content").innerText')
read(f'''document.querySelector('input[form=bulk][value="{ids[3]}"]').click();
    document.documentElement.dataset.theme = "light";
    document.querySelector("#alert-list .count").remove();
    document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"))''')
wait("queue refreshed", '!!document.querySelector("#alert-list .count")')
ready(1)
assert read('document.querySelector("input[form=bulk]:checked").value') == ids[3]
assert layout_matches()
for theme, color in [("dark", "rgb(129, 140, 248)"), ("jd", "rgb(0, 0, 192)"),
                     ("halloween", "rgb(255, 138, 60)"), ("system", "rgb(79, 70, 229)")]:
    read(f'document.documentElement.dataset.theme = "{theme}"')
    colors = read('''(() => {
        const css = getComputedStyle(document.querySelector("#cursor .primary"));
        return [css.color, css.backgroundColor];
    })()''')
    assert colors[1] == color and visual.contrast(colors) >= 4.5, (theme, colors)
read('document.documentElement.dataset.theme = "light"')
visual.capture(page, "triage-queue")
read('document.querySelector("link[href*=triage]").disabled = true')
assert not layout_matches()
read('document.querySelector("link[href*=triage]").disabled = false')
wait("stylesheet restored", 'getComputedStyle(document.querySelector("#cursor .primary")).backgroundColor === "rgb(79, 70, 229)"')
assert layout_matches()
tab_to("#preview-content h2 a")
key("f")
assert read("document.activeElement.id") == "review-comment"
assert read('document.querySelector("#disposition-review [name=alert]").value') == ids[1]
key("Escape")
assert not read('document.querySelector("#disposition-dialog").open')
ready(1)
key("f")
page.call("Input.insertText", text="Shortcut")
visual.capture(page, "triage-draft")
tab_to("#disposition-review [name=confirm]")
key(" ")
ready(2)
assert read("document.activeElement.dataset.preview") == ids[2]
# Leave room to move the list without scrolling the selected alert out of view.
page.call("Emulation.setDeviceMetricsOverride", width=1440, height=620, deviceScaleFactor=1, mobile=False)
top = read('document.querySelector("#alert-page").scrollTop = 75; document.querySelector("#alert-page").scrollTop')
assert top > 0
queue = read("location.href")
key("Enter")
wait("investigation", 'document.querySelector("#alert-tree .result[data-module=lookup]") && document.readyState === "complete"')
visual.viewport(page)
visual.capture(page, "triage-investigation")
tab_to("#alert-tree .result a.summary")
key("Enter")
wait("result", 'document.querySelector(".failure-message")?.innerText.includes("Domain lookup failed")')
assert read('document.body.dataset.renderer') == "triage"
assert read('document.querySelector("#alert-tree .result a[aria-current]")?.pathname === location.pathname')
visual.capture(page, "triage-result")
result = read("location.pathname + location.search")
page.call("Emulation.setDeviceMetricsOverride", width=1440, height=620, deviceScaleFactor=1, mobile=False)
tab_to("#bench-tabs > a")
key("Enter")
wait("original queue", f'location.href === "{queue}" && document.readyState === "complete"')
ready(2)
wait("queue scroll position", f'document.querySelector("#alert-page").scrollTop === {top}')
key("f")
tab_to("#disposition-review [name=confirm]")
key(" ")
ready(3)
visual.viewport(page, 1050)
wait("collapsed sidebar", '!document.querySelector("#triage-views").open')
assert read('document.querySelector("#alert-page").getBoundingClientRect().right <= document.querySelector("#alert-preview").getBoundingClientRect().left')
for _ in range(3):
    key("j")
ready(6)
visual.narrow(page, "triage")

# Remove the restored row before the queue scripts run, as if the alert left the view.
key("Enter")
wait("second investigation", '!!document.querySelector("#alert-tree") && document.readyState === "complete"')
page.call("Page.addScriptToEvaluateOnNewDocument", source=f"""
document.addEventListener("readystatechange", () => {{
    if (document.readyState === "interactive") document.getElementById("alert-row-{ids[6]}")?.remove();
}});
""")
tab_to("#bench-tabs > a")
key("Enter")
wait("missing row", 'document.querySelector("#bench-warning")?.textContent.includes("left the queue")')
key("j")
ready(0)
key("f")
tab_to("#disposition-review [name=confirm]")
key(" ")
wait("next preview", 'document.querySelector("#preview-content h2 a") && !document.querySelector("#cursor fieldset").disabled && !document.querySelector("#disposition-dialog").open')

# Add preceding rows before the deferred scripts select the result.
page.call("Page.addScriptToEvaluateOnNewDocument", source="""
document.addEventListener("readystatechange", () => {
    if (document.readyState !== "interactive") return;
    const tree = document.querySelector(".result-page #alert-tree > ul");
    if (!tree) return;
    for (let i = 0; i < 100; i++) {
        const row = document.createElement("li");
        row.className = "observable";
        row.textContent = "fqdn: test-" + i + ".example.org";
        tree.prepend(row);
    }
});
""")


def visible(selector):
    return read(f'''(() => {{
        const el = document.querySelector("{selector}");
        const box = el.getBoundingClientRect();
        return el.contains(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2));
    }})()''')


for width, font in [(1440, 16), (390, 24)]:
    visual.viewport(page, width)
    page.call("Page.setFontSizes", fontSizes={"standard": font})
    page.open(result)
    assert read('document.querySelectorAll("#alert-tree .observable").length') > 100
    if width == 1440:
        assert visible("#alert-tree a[aria-current]")
    assert visible(".result-page h3") and visible(".failure-message")
    visual.capture(page, f"triage-deep-{width}")
    tab_to("#alert-tree a[aria-current]")
    tab_to("#bench-tabs > a")
