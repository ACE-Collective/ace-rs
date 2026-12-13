"""Exercise Workbench through the pinned Chromium used by workspace_browser.py."""
import runpy
import sys
from pathlib import Path

shots = runpy.run_path(str(Path(__file__).resolve().parents[3] / "tools/help-screenshots/run"))
page = shots["open_browser"](gui=sys.argv[1], port=9222, password=sys.argv[2])
read, wait = page.evaluate, page.wait


def key(name):
    page.call("Input.dispatchKeyEvent", type="keyDown", key=name)
    page.call("Input.dispatchKeyEvent", type="keyUp", key=name)


def click(selector):
    read(f"document.querySelector('{selector}').click()")


page.open("/?f=description:Mail&sort=alert_date&dir=desc&workspace=classic")
ids = read('[...document.querySelectorAll("[data-preview]")].map(a => a.dataset.preview)')
click('[data-switch="workbench"]')
wait("switch", 'document.body?.dataset.renderer === "workbench" && document.readyState === "complete"')
assert ids == read('[...document.querySelectorAll("[data-preview]")].map(a => a.dataset.preview)')
key("j")
assert read('document.querySelector("#alert-preview").dataset.alert') == ids[0]


def ready(i):
    wait(f"preview {i}", f'''document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[i]}" &&
             !document.querySelector("#cursor fieldset").disabled''')


def confirm():
    click('#disposition-review button[name=confirm]')
    wait("confirmation result", '!document.querySelector("#disposition-dialog")?.open')


def tick(i):
    click(f'input[form=bulk][value="{ids[i]}"]')


ready(0)
if sys.argv[3] == "denied":
    key("f")
    read('document.querySelector("#review-comment").value = "Denied"')
    confirm()
    assert read('document.querySelector("#cursor textarea").value') == "Denied"
    assert ids[0] in read('document.querySelector("#bench-status").innerText')
    ready(0)
    sys.exit()

key("j")
ready(1)
read('document.documentElement.dataset.theme = "light"')
light = read('getComputedStyle(document.querySelector("#alert-preview")).backgroundColor')
read('document.documentElement.dataset.theme = "dark"')
assert read('getComputedStyle(document.querySelector("#alert-preview")).backgroundColor') != light
page.call("Emulation.setDeviceMetricsOverride", width=390, height=860, deviceScaleFactor=1, mobile=False)
assert read("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
read('document.querySelector(".bench").scrollIntoView()')
page.call("Emulation.setDeviceMetricsOverride", width=1280, height=900, deviceScaleFactor=1, mobile=False)
assert "First message" in read('document.querySelector("#preview-content").innerText')
read('document.querySelector("#cursor textarea").focus(); document.querySelector("#cursor textarea").value = "Mine"')
for name in ["f", "k", "j", "Enter"]:
    key(name)
assert not read('document.querySelector("#disposition-dialog").open')
ready(1)
click('#cursor button[formaction^="/alerts/comment"]')
wait("saved comment", 'document.querySelector("#preview-content")?.textContent.includes("Mine")')
click('#cursor button[name=owner]')
wait("saved owner", 'document.querySelector("#preview-content .meta")?.textContent.includes("alice")')
tick(0)
tick(3)
read('document.querySelector("#bulk-comment").value = "Checked"; document.querySelector("input[form=bulk]").focus()')
key("f")
assert read('document.querySelector("#disposition-review [name=alert]").value') == ids[1]
assert read('document.querySelector("#review-comment").value') == ""
click("#disposition-review a")
assert not read('document.querySelector("#disposition-dialog").open')
ready(1)
key("f")
read('document.querySelector("#review-comment").value = "Shortcut"')
confirm()
ready(2)
read('document.querySelector(".bench-bulk").open = true; document.querySelector("#bulk-disposition").value = "REVIEWED"')
click("#bulk button.primary")
assert read('Array.from(document.querySelectorAll("#disposition-review [name=alert]"), e => e.value)') == [ids[0], ids[3]]
assert read('document.querySelector("#review-comment").value') == "Checked"
confirm()
assert ids[0] in read('document.querySelector("#bench-status .done").innerText')
assert ids[3] in read('document.querySelector("#bench-status .left-alone").innerText')
ready(2)

# Only hold back delivery of a real preview. Resolve it after a different alert has rendered.
read('''window.original = window.fetch;
    window.fetch = async (...args) => {
        if (!String(args[0]).includes("/preview?")) return original(...args);
        window.fetch = original;
        const response = await original(...args);
        const body = await response.text();
        response.text = () => new Promise(resolve => {
            window.release = () => { resolve(body); queueMicrotask(() => window.released = true); };
        });
        return response;
    }; document.activeElement.blur()''')
key("k")
wait("held preview", 'typeof window.release === "function"')
key("j")
ready(2)
read("window.release()")
wait("late response", "window.released")
assert read('document.querySelector("#preview-content h2 a").pathname') == "/alerts/" + ids[2]
key("Enter")
wait("Classic investigation", f'location.pathname === "/alerts/{ids[2]}" && document.body?.dataset.renderer === "classic"')

# Save the view in Workbench, reopen it from the saved links, then exercise live changes
# from another request. Changing ownership adds and removes real rows above the cursor.
page.open("/?f=owner:None&workspace=workbench")
read('document.querySelector(".save-filter input[name=name]").value = "Unowned"; document.querySelector(".save-filter").requestSubmit()')
wait("saved filters", 'document.querySelector(".saved-filters li:last-child a")?.textContent === "Unowned"')
read('window.wasHere = true; document.querySelector(".saved-filters li:last-child a").click()')
wait("unowned queue", 'document.readyState === "complete" && !window.wasHere && document.body?.dataset.renderer === "workbench"')
assert not read(f'document.getElementById("alert-row-{ids[1]}")')


def change_owner(i, take):
    read(f'''fetch("/alerts/owner", {{method:"POST", body:new URLSearchParams({{
            alert:"{ids[i]}", owner:"{"me" if take else "assign"}"
        }})}}).then(r => {{
            if (!r.ok) throw new Error(r.status);
            document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"));
        }})''')
    wait("queue membership", f'!!document.getElementById("alert-row-{ids[i]}") === {str(not take).lower()}')


# Limit the queue height so it can scroll in both directions.
page.call("Emulation.setDeviceMetricsOverride", width=390, height=860, deviceScaleFactor=1, mobile=False)
click(f'[data-preview="{ids[6]}"]')
ready(6)
position = 'Math.round(document.querySelector("[data-preview][aria-current]").getBoundingClientRect().top)'
read('document.querySelector("#cursor textarea").value = "Draft"; document.querySelector("#cursor textarea").focus()')
before = read(position)
change_owner(2, True)
assert read(position) == before, (before, read(position))
assert read('document.activeElement.name') == "comment"
change_owner(2, False)
assert read(position) == before, (before, read(position))
assert read('document.querySelector("#cursor textarea").value') == "Draft"
assert read('document.activeElement.name') == "comment"
read('document.activeElement.blur()')
key("f")
assert read('document.querySelector("#review-comment").value') == "Draft"
read('document.querySelector("#review-comment").value = "Edited"')
change_owner(6, True)
assert read('document.querySelector("#disposition-review [name=confirm]").disabled')
assert read('document.querySelector("#review-comment").value') == "Edited"
assert not read('document.querySelector("#disposition-review [role=alert]").hidden')
click("#disposition-review a")
assert "left the queue" in read('document.querySelector("#bench-warning").textContent')
wait("edited draft", 'document.querySelector("#cursor textarea").value === "Edited"')
tick(2)
read('document.querySelector("input[form=bulk]:checked").focus()')
key("f")
assert not read('document.querySelector("#disposition-dialog").open')
