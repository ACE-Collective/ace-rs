"""Compare activity, the event sequence and the handoff on synthetic alerts."""
import sys
from browser_fixture import open_fixture
from workspace_visual import viewport, capture

sender, upload = sys.argv[3:]
page = open_fixture(9619)
read, wait = page.evaluate, page.wait
viewport(page)
page.open("/?workspace=classic&f=disposition:OPEN")
assert read("document.querySelectorAll('[data-preview]').length") == 5
capture(page, "base-desktop")
viewport(page, 390)
page.call("Page.setFontSizes", fontSizes={"standard": 24})
capture(page, "base-narrow")
viewport(page)
page.call("Page.setFontSizes", fontSizes={"standard": 16})
page.call("Emulation.setTimezoneOverride", timezoneId="America/New_York")
path = "/?workspace=pulse&f=disposition:OPEN"
page.open(path)
assert read("document.querySelectorAll('#plot .point').length") == 5


def click(selector):
    read(f"document.querySelector('{selector}').click()")


def shots(name):
    for width, size, kind in [(1440,16,"desktop"), (390,24,"narrow")]:
        viewport(page, width)
        page.call("Page.setFontSizes", fontSizes={"standard": size})
        assert read("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), name
        read("scrollTo(0,0)")
        capture(page, name + "-" + kind)
    viewport(page)
    page.call("Page.setFontSizes", fontSizes={"standard": 16})


read("""window.confirm = message => { sessionStorage.switchWarning = message; return true; }""")
click('[data-switch="classic"]')
wait("switched to Classic", 'document.body?.dataset.renderer === "classic"')
assert not read("sessionStorage.switchWarning")
page.open(path)
click("#show-handoff")
read("""window.confirm = message => { window.warning = message; return false; };
    document.querySelector("#notes").value = "Keep this draft" """)
click('[data-switch="classic"]')
assert "unsaved edits" in read("window.warning")
assert read('document.querySelector("#notes").value') == "Keep this draft"
click("#show-activity")

click('[data-hours="6"]')
shots("activity")


def drag(start, end):
    x, y, width = read('''(() => {
        const box = document.querySelector("#plot").getBoundingClientRect();
        return [box.left, box.top + 5, box.width];
    })()''')
    for event, fraction in [("mousePressed", start), ("mouseMoved", end), ("mouseReleased", end)]:
        # The rightmost pixel inside the plot must also work as the starting point.
        offset = width - 0.5 if fraction == 1 else width * fraction
        page.call("Input.dispatchMouseEvent", type=event, button="left", clickCount=1,
                  x=x + offset, y=y, buttons=int(event!="mouseReleased"))


drag(3.5/6, 4.5/6)
visible = '[...document.querySelectorAll(".feed tr:not([hidden]) [data-preview]")].map(a => a.dataset.preview)'
assert read(visible) == [upload, sender], read(visible)
assert not read('document.querySelector(".feed :checked")')
shots("range")

# Reload and the next poll both restore the same page filter and UTC range.
def reload_page():
    read("window.oldPulse = true")
    page.call("Page.reload")
    wait("reloaded", "document.readyState === 'complete' && !window.oldPulse")


reload_page()
assert read(visible) == [upload, sender], read(visible)
read('''document.querySelector(".feed").dataset.stale = "yes";
    document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"))''')
wait("fresh queue", '!document.querySelector(".feed[data-stale]")')
assert read(visible) == [upload, sender], read(visible)
assert read("location.search") == path[1:]


def check_chart():
    assert read('getComputedStyle(document.querySelector(".chart")).backgroundColor') == "rgb(34, 34, 48)"
    assert read('''(() => {
        const box = selector => document.querySelector(selector).getBoundingClientRect();
        const plot = box("#plot"), band = box("#band");
        return Math.abs(band.width - plot.width/6) < 1 && box(".chart").bottom < box(".feed").top &&
            Math.abs(band.left - plot.left - plot.width*3.5/6) < 1;
    })()''')


check_chart()
read('document.querySelector("link[href*=pulse]").disabled = true')
try:
    check_chart()
except AssertionError:
    pass
else:
    raise AssertionError("The chart still passed without the Pulse stylesheet")
read('document.querySelector("link[href*=pulse]").disabled = false')
check_chart()
for theme, ink in [("light", "rgb(33, 33, 43)"), ("dark", "rgb(243, 242, 237)"),
                   ("jd", "rgb(0, 0, 0)"), ("system", "rgb(33, 33, 43)"),
                   ("halloween", "rgb(244, 233, 216)")]:
    read(f'document.documentElement.dataset.theme = "{theme}"')
    assert read("getComputedStyle(document.body).color") == ink, theme
read('document.documentElement.dataset.theme = "light"')


def check_saved_range():
    assert read(visible) == [upload, sender], read(visible)
    assert read("document.querySelectorAll('#plot .point:enabled').length") == 2
    assert read("document.querySelector('#band').checkVisibility()")


# A later event can push the saved range outside the moving preset.
read("""document.querySelector(".feed tr").dataset.at = Date.parse("2026-11-01T13:00:00Z");
    document.dispatchEvent(new CustomEvent("datastar-fetch", {detail: {
        el: document.querySelector("#alert-page"), type: "datastar-patch-elements"
    }}))""")
check_saved_range()
# Restore the same dates with a preset that now starts at 06:00.
read("history.replaceState(null, '', location.hash.replace('pulse=6,', 'pulse=2,'))")
reload_page()
check_saved_range()
click('[data-hours="0"]')
read("""document.querySelector(".feed tr").dataset.at = Date.parse("2026-11-01T08:00:20Z");
    document.querySelector(".feed tr:last-child").dataset.at = Date.parse("2026-11-01T05:00:40Z");
    window.dispatchEvent(new Event("resize"))""")
for start, end in [(0, 1), (1, 0)]:
    drag(start, end)
    assert len(read(visible)) == 5, read(visible)
    assert read('document.querySelector("#clear-range").textContent') == (
        "2026-11-01 05:00:40 – 2026-11-01 08:00:20 UTC ×")
    click("#clear-range")
reload_page()
click("#dates summary")
read('''document.querySelector("[name=start]").value = "2026-11-01T05:30";
    document.querySelector("[name=end]").value = "2026-11-01T06:30";
    document.querySelector("#window button").focus()''')
for event in ["keyDown", "keyUp"]:
    page.call("Input.dispatchKeyEvent", type=event, key="Enter", code="Enter", windowsVirtualKeyCode=13,
              text="\r" if event == "keyDown" else "")
assert read(visible) == [upload, sender], read(visible)
assert not read('document.querySelector(".feed :checked")')
for alert in [sender, upload]:
    click(f'[data-compare][value="{alert}"]')
click("#combine")
assert read('document.querySelector("#sequence").checkVisibility()')
wait("sequence", 'document.querySelectorAll("#events li").length === 4')
assert read('[...document.querySelectorAll("#events a")].map(a=>a.pathname)') == [
    "/alerts/"+id for id in [sender, upload, upload, sender]]
for i in [1,2]:
    click(f"#events li:nth-child({i}) button")
assert read('[...document.querySelectorAll("#target option")].map(el=>el.label)') == [
    f"{sender} · New sender domain", f"{upload} · Scheduled upload"]
shots("sequence")
click("#show-handoff")
wait("preview", 'document.querySelectorAll("#pins li").length === 2')
shots("handoff")

# Store identifiers only, then ask the server for the wording again.
assert not read('JSON.stringify(sessionStorage).includes("Scheduled upload")')
reload_page()
click("#show-handoff")
wait("restored pins", 'document.querySelectorAll("#pins li").length === 2')
page.call("Browser.grantPermissions", origin=page.gui,
          permissions=["clipboardReadWrite", "clipboardSanitizedWrite"])
read('document.querySelector("#notes").value = "Check both sources."')
click("#copy")
wait("copy", 'document.querySelector("#feedback").textContent === "Handoff copied."')
expected = (f"Shift handoff · alice\n\nCheck both sources.\n\n"
            f"2026-11-01 05:55:00 UTC · Event · New sender domain\n{page.gui}/alerts/{sender}\n\n"
            f"2026-11-01 06:05:00 UTC · Event · Scheduled upload\n{page.gui}/alerts/{upload}")
clipboard = page.call("Runtime.evaluate", expression="navigator.clipboard.readText()", awaitPromise=True)
assert clipboard["result"].get("value") == expected, clipboard
read('navigator.clipboard.writeText = async () => {throw Error("denied")}')
click("#copy")
wait("clipboard failure", 'document.querySelector("#feedback").textContent.includes("Clipboard unavailable")')

# Release the real review measurement after previewing the handoff. The
# fixture revokes read access on receipt, between preview and copy.
read("""const send = window.fetch;
    const release = new Promise(resolve => window.releaseReview = resolve);
    window.fetch = async (url, options) => {
        if (String(url).startsWith("/workspace/metrics")) {
            if (options.body.includes("Check both sources.") || options.body.includes("Scheduled upload")) {
                window.leak = true;
            }
            await release;
        }
        return send(url, options);
    }""")
click("#show-activity")
for alert in [sender, upload]:
    click(f'[data-compare][value="{alert}"]')
version = read(f"""document.querySelector('[data-compare][value="{upload}"]').dataset.version""")
click("#combine")
wait("review ready", 'document.querySelector("#cursor .primary").checkVisibility()')


def target(index):
    read(f'''document.querySelector("#target").selectedIndex = {index};
        document.querySelector("#target").dispatchEvent(new Event("change"))''')


read('''window.confirm = () => false;
    document.querySelector("#cursor textarea").value = "First draft"''')
target(1)
assert read('document.querySelector("#target").value') == sender
assert read('document.querySelector("#cursor textarea").value') == "First draft"
read('window.confirm = () => true')
target(1)
assert read('document.querySelector("#cursor textarea").value') == ""
read('document.querySelector("#cursor textarea").value = "Check both sources."')
click("#cursor .primary")
assert read('document.querySelector("#disposition-dialog").open')
assert read('[...document.querySelectorAll("#disposition-review [name=alert]")].map(el=>el.value)') == [upload]
assert read('[...document.querySelectorAll("#disposition-review [name=review]")].map(el=>el.value)') == [version]
assert read('document.querySelector("#disposition-review li").textContent') == "Scheduled upload" + upload
assert read('document.querySelector("#review-comment").value') == "Check both sources."
click("#disposition-review a")
target(0)
# Simulate a poll that changes only the other alert while this sequence is open.
read(f'''document.querySelector('[data-compare][value="{upload}"]').dataset.version = "changed";
    document.dispatchEvent(new CustomEvent("datastar-fetch", {{detail: {{
        el: document.querySelector("#alert-page"), type: "datastar-patch-elements"
    }}}}))''')
assert read('document.querySelector("#cursor .primary").matches(":enabled")')
target(1)
assert read('document.querySelector("#cursor .primary").matches(":disabled")')
assert read('document.querySelector("#feedback").textContent.includes("selection changed")')
click("#show-handoff")
wait("before revocation", 'document.querySelectorAll("#pins li").length === 2')
read("releaseReview()")
wait("read revoked", '''(() => {
    if (window.revoked) return true;
    fetch("/alerts/list?workspace=pulse").then(r => window.revoked = r.status === 403);
})()''')
read("window.copies = []; navigator.clipboard.writeText = async text => copies.push(text)")
click("#copy")
wait("pins purged", 'document.querySelector("#feedback").textContent.includes("Access lost")')
assert read('!document.querySelector("#pins li") && document.querySelector("#copy").disabled')
assert read("copies.length") == 0
assert read('document.querySelector("#notes").value') == ""
assert read('document.querySelector("#show-handoff b").textContent') == "0"
assert not read("window.leak")
