"""Change a pin, then remove one, between preview and copy."""
import sys
from browser_fixture import open_fixture

first, second = sys.argv[3:]
page = open_fixture(9619)
read, wait = page.evaluate, page.wait
page.open("/?workspace=pulse")
read("""window.copies = [];
    navigator.clipboard.writeText = async text => copies.push(text);
    const send = window.fetch;
    window.fetch = async (url, options) => {
        if (String(url).startsWith("/workspace/metrics")) await window.release;
        return send(url, options);
    }""")


def click(selector):
    read(f"document.querySelector('{selector}').click()")


for alert in [first, second]:
    click(f'[data-compare][value="{alert}"]')
for index in [0, 1]:
    # Hold the review measurement until the preview is visible. Its receipt
    # tells the test server to update the evidence.
    read("window.release = new Promise(resolve => window.releaseReview = resolve)")
    click("#combine")
    wait("combined", 'document.querySelectorAll("#events li").length === 4')
    if index == 0:
        assert read('[...document.querySelectorAll("#target option")].map(o=>o.label)') == [
            f"{id} · Scheduled upload" for id in [first, second]]
        for i in [1, 2]:
            click(f"#events li:nth-child({i}) button")
    else:
        read('''document.querySelector("#target").selectedIndex = 1;
            document.querySelector("#target").dispatchEvent(new Event("change"))''')
    click("#cursor .primary")
    assert read('document.querySelector("#disposition-dialog").open')
    click("#disposition-review a")
    click("#show-handoff")
    wait("preview", 'document.querySelectorAll("#pins li").length === 2')
    if index == 0:
        assert not read('document.querySelector("#pins").innerText.includes("Updated upload")')
    read("window.changed = false; window.copies = []; releaseReview()")
    check = 'text.includes("Updated upload")' if index == 0 else f'!text.includes("{second}")'
    wait("changed source", f'''(() => {{
        if (window.changed) return true;
        fetch("/alerts/list?workspace=pulse").then(r => r.text()).then(text => {{
            window.changed = text.includes("{first}") && {check};
        }});
    }})()''')
    click("#copy")
    wait("copy checked", 'document.querySelector("#feedback").textContent !== "Checking sources…"')
    assert read("copies") == []
    assert read('document.querySelector("#feedback").textContent.includes("Evidence changed")')
    assert read('document.querySelector("#show-handoff b").textContent') == str(2-index)
    assert read('document.querySelectorAll("#pins li").length') == 2-index
    assert read('document.querySelector("#pins").innerText.includes("Updated upload")')
    expected = (f"Shift handoff · alice\n\n"
                f"2026-11-01 05:55:00 UTC · Event · Updated upload\n{page.gui}/alerts/{first}")
    if index == 0:
        expected += f"\n\n2026-11-01 06:05:00 UTC · Event · Scheduled upload\n{page.gui}/alerts/{second}"
    click("#copy")
    wait("confirmed copy", 'document.querySelector("#feedback").textContent === "Handoff copied."')
    assert read("copies") == [expected]
    click("#show-activity")
