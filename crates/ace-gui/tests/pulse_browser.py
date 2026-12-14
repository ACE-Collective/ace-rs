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


click('[data-hours="6"]')
shots("activity")
x, y, width = read('''(() => {
    const box = document.querySelector("#plot").getBoundingClientRect();
    return [box.left, box.top + 5, box.width];
})()''')
for event, hour in [("mousePressed", 3.5), ("mouseMoved", 4.5), ("mouseReleased", 4.5)]:
    page.call("Input.dispatchMouseEvent", type=event, button="left", clickCount=1,
              x=x + width*hour/6, y=y, buttons=int(event!="mouseReleased"))
visible = '[...document.querySelectorAll(".feed tr:not([hidden]) [data-preview]")].map(a => a.dataset.preview)'
assert read(visible) == [upload, sender], read(visible)
assert not read('document.querySelector(".feed :checked")')
shots("range")

# Reload and the next poll both restore the same page filter and UTC range.
read("window.oldPulse = true")
page.call("Page.reload")
wait("reloaded", "document.readyState === 'complete' && !window.oldPulse")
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
click("#clear-range")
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
shots("sequence")
click("#show-handoff")
wait("preview", 'document.querySelectorAll("#pins li").length === 2')
shots("handoff")

# Store identifiers only, then ask the server for the wording again.
assert not read('JSON.stringify(sessionStorage).includes("Scheduled upload")')
read("window.oldPulse = true")
page.call("Page.reload")
wait("fresh Pulse", "document.readyState === 'complete' && !window.oldPulse")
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
click(f'[data-compare][value="{sender}"]')
click("#combine")
wait("review ready", 'document.querySelector("#cursor .primary").checkVisibility()')
read('document.querySelector("#cursor textarea").value = "Check both sources."')
click("#cursor .primary")
assert read('document.querySelector("#disposition-dialog").open')
assert read('document.querySelector("#disposition-review [name=alert]").value') == sender
assert read('document.querySelector("#review-comment").value') == "Check both sources."
click("#disposition-review a")
read('document.querySelector("#cursor textarea").value = ""')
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
