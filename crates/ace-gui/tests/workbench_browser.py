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


def hold(path, name, *, drop=False):
    # Delay only delivery. The real server has already handled the request.
    read(f'''{{const send = window.fetch;
        window.fetch = async (...args) => {{
            if (!String(args[0]).includes("{path}")) return send(...args);
            window.fetch = send;
            const response = await send(...args);
            await new Promise((resolve, reject) => window.{name} = {"reject" if drop else "resolve"});
            return response;
        }};
    }}''')


def save_comment():
    tick(0)
    hold("/alerts/comment", "releaseComment")
    click('#cursor button[formaction^="/alerts/comment"]')
    wait("comment held", 'typeof window.releaseComment === "function"')
    click("#bulk button.primary")
    assert not read('document.querySelector("#disposition-dialog").open')
    read("releaseComment()")
    wait("bulk available", '!document.querySelector("#bulk button.primary").disabled')
    tick(0)


ready(0)
if sys.argv[3] == "denied":
    read('document.querySelector("#cursor textarea").value = "Denied"')
    save_comment()
    assert read('document.querySelector("#cursor textarea").value') == "Denied"
    key("f")
    read('document.querySelector("#review-comment").value = "Denied"')
    confirm()
    assert read('document.querySelector("#cursor textarea").value') == "Denied"
    assert ids[0] in read('document.querySelector("#bench-status").innerText')
    ready(0)
    sys.exit()

if sys.argv[3] == "lost":
    key("f")
    read('document.querySelector("#review-comment").value = "Check first"')
    hold("/alerts/disposition/", "dropDecision", drop=True)
    click('#disposition-review button[name=confirm]')
    wait("committed response", 'typeof window.dropDecision === "function"')
    read("dropDecision(new TypeError('lost response'))")
    wait("dialog closed", '!document.querySelector("#disposition-dialog").open')
    wait("refreshed decision", 'document.querySelector("#bench-warning").textContent.includes("changed")')
    assert "Could not verify" in read('document.querySelector("#bench-status").innerText')
    assert read('document.querySelector("#cursor textarea").value') == "Check first"
    assert read('document.querySelector("[data-preview][aria-current]").dataset.preview') == ids[0]
    sys.exit()

if sys.argv[3] == "event":
    click(f'[data-preview="{ids[5]}"]')
    ready(5)
    read('document.querySelector(".bench-bulk").open = true; document.querySelector("#bulk-disposition").value = "REVIEWED"')
    tick(3)
    tick(7)
    click("#bulk button.primary")
    click("#disposition-review a")
    click("#bulk button.primary")
    confirm()
    assert ids[3] in read('document.querySelector("#bench-status .left-alone").innerText')
    tick(3)
    tick(8)
    tick(9)
    click("#bulk button.primary")
    confirm()
    assert read('document.querySelectorAll("#bench-status .done a").length') == 2
    ready(5)
    read('document.querySelector("#cursor select").value = "REVIEWED"')
    click("#cursor button.primary")
    confirm()
    ready(6)
    assert read('document.querySelector("#bench-status .save-to-event [name=alert]")?.value') == ids[5]
    assert ids[5] in read('document.querySelector("#bench-status").innerText')
    tick(4)
    tick(6)
    click("#bulk button.primary")
    confirm()
    wait("completed preview", 'document.querySelector("#bench-warning").textContent.includes("changed")')
    assert read('document.querySelector("#cursor fieldset").disabled')

    hold("/preview?", "dropPreview", drop=True)
    click(f'[data-preview="{ids[2]}"]')
    wait("held preview", 'typeof window.dropPreview === "function"')
    read("dropPreview(new TypeError('lost preview'))")
    wait("retry offered", '!document.querySelector("#preview-retry").hidden')
    assert read('document.querySelector("#cursor fieldset").disabled')
    click("#preview-retry")
    ready(2)

    # A second decision changes the version without removing the visible row.
    key("f")
    read('''const form = document.querySelector("#disposition-review");
        const body = new URLSearchParams(new FormData(form, form.elements.confirm));
        form.elements.comment.value = "Updated draft";
        fetch(form.action, {method: "POST", body}).then(response => {
            if (!response.ok) throw new Error(response.status);
            document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"));
        })''')
    wait("changed row", f'''(() => {{
        const row = document.querySelector('input[form=bulk][value="{ids[2]}"]');
        return row && row.dataset.version !== document.querySelector("#cursor [name=alert]").dataset.version;
    }})()''')
    assert "changed" in read('document.querySelector("#bench-warning").textContent')
    assert read('document.querySelector("#disposition-review [name=confirm]").disabled')
    click("#disposition-review a")
    wait("preserved draft", 'document.querySelector("#cursor textarea").value === "Updated draft"')
    click(f'[data-preview="{ids[2]}"]')
    ready(2)
    key("f")
    assert read('document.querySelector("#review-comment").value') == "Updated draft"
    assert not read('document.querySelector("#disposition-review [name=confirm]").disabled')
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
save_comment()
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
hold("/preview?", "releasePreview")
click(f'[data-preview="{ids[2]}"]')
wait("held preview", 'typeof window.releasePreview === "function"')
read('document.querySelector(".bench-bulk").open = true; document.querySelector("#bulk-disposition").value = "REVIEWED"')
click("#bulk button.primary")
assert read('Array.from(document.querySelectorAll("#disposition-review [name=alert]"), e => e.value)') == [ids[0], ids[3]]
assert read('document.querySelector("#review-comment").value') == "Checked"
read('window.previousVersion = document.querySelector("input[form=bulk]:checked").dataset.version')
hold("/alerts/disposition/", "releaseBulk")
click('#disposition-review button[name=confirm]')
wait("held decision", 'typeof window.releaseBulk === "function"')
read("releasePreview()")
wait("preview during save", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[2]}"')
assert read('document.querySelector("#cursor fieldset").disabled')
read("releaseBulk()")
wait("bulk result", '!document.querySelector("#disposition-dialog").open')
assert not read('document.querySelector("#cursor fieldset").disabled')
assert ids[0] in read('document.querySelector("#bench-status .done").innerText')
assert ids[3] in read('document.querySelector("#bench-status .left-alone").innerText')
assert not read('document.querySelector(".save-to-event")')
wait("completed row refreshed", f'''document.querySelector('input[form=bulk][value="{ids[0]}"]').dataset.version !== previousVersion''')
click("#bulk button.primary")
assert read('Array.from(document.querySelectorAll("#disposition-review [name=alert]"), e => e.value)') == [ids[3]]
assert read('document.querySelector("#review-comment").value') == "Checked"
click("#disposition-review a")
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
assert read('document.querySelector("#cursor fieldset").disabled')
wait("edited draft", 'document.querySelector("#cursor textarea").value === "Edited"')
tick(2)
read('document.querySelector("input[form=bulk]:checked").focus()')
key("f")
assert not read('document.querySelector("#disposition-dialog").open')
