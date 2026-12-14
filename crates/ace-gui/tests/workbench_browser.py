"""Exercise Workbench through the pinned Chromium used by workspace_browser.py."""
import sys

import workspace_visual as visual
from browser_fixture import open_fixture

page = open_fixture(9222)
read, wait = page.evaluate, page.wait


def key(name):
    page.call("Input.dispatchKeyEvent", type="keyDown", key=name)
    page.call("Input.dispatchKeyEvent", type="keyUp", key=name)


def click(selector):
    read(f"document.querySelector('{selector}').click()")


page.open("/?f=description:Mail&sort=alert_date&dir=desc&workspace=classic")
ids = read('[...document.querySelectorAll("[data-preview]")].map(a => a.dataset.preview)')
if sys.argv[3] == "allowed":
    visual.viewport(page)
    visual.classic(page)
    visual.capture(page, "classic")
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


def has_edge(i):
    # The checked cell can cover a shadow on its row. Compare the painted
    # edge with the adjacent padding while the comment has focus.
    x, y = read(f'''(() => {{
        const cell = document.getElementById("alert-row-{ids[i]}").cells[0];
        cell.scrollIntoView({{block:"center"}});
        const box = cell.getBoundingClientRect();
        return [Math.round(box.left + scrollX), Math.round(box.top + scrollY + box.height / 2)];
    }})()''')

    def pixel(offset):
        clip = dict(x=x + offset, y=y, width=1, height=1, scale=1)
        return page.call("Page.captureScreenshot", format="png", clip=clip)["data"]

    return pixel(1) != pixel(6)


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
    click("#investigate")
    wait("refused stream warning", 'document.querySelector("#bench-live")?.hidden === false')
    assert "Live updates stopped" in read('document.querySelector("#bench-live").innerText')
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
    visual.viewport(page)
    tick(4)
    tick(6)
    read('document.querySelector("#cursor textarea").focus()')
    assert read('document.activeElement.name') == "comment"
    assert read('document.querySelectorAll("#alert-list tr:has(:checked)").length') == 2
    assert has_edge(6) and not has_edge(4)
    visual.capture(page, "checked")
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
visual.palette(page, "workbench")
tick(3)
assert read('getComputedStyle(document.querySelector("tr:has(:checked)")).backgroundColor !== getComputedStyle(document.querySelector("tr:has([aria-current])")).backgroundColor')
visual.capture(page, "queue")
tick(3)
read('document.documentElement.dataset.theme = "light"')
light = read('getComputedStyle(document.querySelector("#alert-preview")).backgroundColor')
read('document.documentElement.dataset.theme = "dark"')
assert read('getComputedStyle(document.querySelector("#alert-preview")).backgroundColor') != light
page.call("Emulation.setDeviceMetricsOverride", width=390, height=860, deviceScaleFactor=1, mobile=False)
assert read("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
read('document.querySelector(".bench").scrollIntoView()')
visual.viewport(page)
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

def investigation(i):
    wait(f"Workbench investigation {i}", f'''location.pathname === "/alerts/{ids[i]}" &&
        document.body?.dataset.renderer === "workbench" && document.readyState === "complete" &&
        document.querySelector("#bench-tabs [aria-current]")?.title === "{ids[i]}"''')


def tab(i):
    return f'#bench-tabs a[title="{ids[i]}"]'


queue_scroll = read('document.querySelector("#alert-page").scrollTop = 80; document.querySelector("#alert-page").scrollTop')
assert queue_scroll > 0
queue_url = read("location.href")
read("window.beforeQueue = true")
click("#bench-tabs > a")
wait("current queue", '!window.beforeQueue && document.readyState === "complete"')
assert read("location.href") == queue_url, read("location.href")
ready(2)
assert read('document.querySelector("#alert-page").scrollTop') == queue_scroll
key("Enter")
investigation(2)
visual.capture(page, "investigation")
click("#alert-tree .result[data-module=lookup] a.summary")
wait("failed result", 'document.querySelector(".failure-message")?.innerText.includes("Domain lookup failed")')
visual.capture(page, "result")
result = read("location.href")
assert "/results/" in result
assert read('document.querySelectorAll("#bench-tabs button").length') == 1
click("#bench-tabs > a")
ready(2)
assert read("location.href") == queue_url
assert read('document.querySelector("#alert-page").scrollTop') == queue_scroll
assert not read('document.querySelector("input[form=bulk]:checked")')
click(f'[data-preview="{ids[1]}"]')
ready(1)
click("#investigate")
investigation(1)
assert read('document.querySelectorAll("#bench-tabs button").length') == 2
hold("/related", "dropComparison", drop=True)
click('.bench-evidence a[href="#related"]')
wait("held comparison", 'typeof window.dropComparison === "function"')
read("dropComparison(new TypeError('lost comparison'))")
wait("failed comparison", 'document.querySelector("#related").innerText.includes("Comparison unavailable")')
assert "Reopen this panel to retry" in read('document.querySelector("#related").innerText')
click("#related summary")
click("#related summary")
wait("linked domain", 'document.querySelector("#related[open]")?.innerText.includes("billing.example.com")')
assert ids[2] in read('document.querySelector("#related").innerText')
assert not read('document.querySelector("#related input:checked")')
click("#related a")
investigation(2)
# Only one stream fits. The second investigation has to release its stream
# before this one can see a change made through a separate request.
read(f'''fetch("/alerts/owner", {{method:"POST", body:new URLSearchParams({{
        alert:"{ids[2]}", owner:"me"
    }})}})''')
wait("streamed result", 'document.querySelector("#alert-tree [data-module=dns] a")?.textContent.includes("New DNS result")')
assert read('getComputedStyle(document.querySelector("#alert-tree [data-module=dns]")).backgroundColor') == read('getComputedStyle(document.querySelector("#alert-tree [data-module=lookup]")).backgroundColor') != "rgba(0, 0, 0, 0)"
wait("live ownership change", 'document.querySelector("#owner-notice")?.innerText.includes("alice")')
read(f'''fetch("/alerts/owner", {{method:"POST", body:new URLSearchParams({{
        alert:"{ids[2]}", owner:"assign"
    }})}}).then(r => window.restored = r.ok)''')
wait("released ownership", "window.restored")
assert read('document.querySelectorAll("#bench-tabs button").length') == 2
click("#alert-tree .result[data-module=lookup] a.summary")
wait("same result", f'location.href === "{result}" && document.readyState === "complete"')
click(".analysis-view details summary")
raw = 'document.querySelector(".analysis-view details pre")'
assert read(f"{raw}.scrollTop = 250; {raw}.scrollTop") == 250
click(tab(1))
investigation(1)
wait("restored evidence", 'document.querySelector("#related[open]")?.innerText.includes("billing.example.com")')
click(tab(2))
wait("result tab", f'location.href === "{result}" && !!document.querySelector(".failure-message")')
assert read('document.querySelector(".analysis-view details").open')
wait("raw response position", f"{raw}.scrollTop === 250")
read("history.back()")
investigation(1)
read("window.preReload = true")
page.call("Page.reload")
wait("fresh page", "!window.preReload")
investigation(1)
wait("reloaded comparison", 'document.querySelector("#related[open]")?.innerText.includes("billing.example.com")')
click(tab(2) + " + button")
assert read('document.querySelectorAll("#bench-tabs button").length') == 1
click("#bench-tabs button")
ready(1)
assert read('document.querySelectorAll("#bench-tabs button").length') == 0
assert read("location.href") == queue_url

# Save the view in Workbench, reopen it from the saved links, then exercise live changes
# from another request. Changing ownership adds and removes real rows above the cursor.
page.open("/?f=owner:None&workspace=workbench")
read('document.querySelector(".save-filter input[name=name]").value = "Unowned"; document.querySelector(".save-filter").requestSubmit()')
wait("saved filters", 'document.querySelector(".saved-filters li:last-child a")?.textContent === "Unowned"')


def open_view(name):
    assert read(f'''(() => {{
        const links = [...document.querySelectorAll('nav[aria-label="Saved views"] a')];
        const link = links.find(a => a.textContent.trim() === "{name}");
        if (!link?.offsetHeight) return false;
        window.wasHere = true;
        link.click();
        return true;
    }})()'''), name
    wait(name, 'document.readyState === "complete" && !window.wasHere && document.body?.dataset.renderer === "workbench"')


open_view("All alerts")
assert read(f'document.getElementById("alert-row-{ids[1]}")?.offsetHeight')
open_view("Unowned")
assert read(f'document.getElementById("alert-row-{ids[1]}") === null')
assert read(f'document.getElementById("alert-row-{ids[6]}")?.offsetHeight')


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
visual.narrow(page, "workbench")
visual.viewport(page, 390)
# Center the row after zooming back out so there is room to remove a whole row above it.
read('document.querySelector("[data-preview][aria-current]").scrollIntoView({block:"center"})')
position = 'Math.round(document.querySelector("[data-preview][aria-current]").getBoundingClientRect().top)'
read('document.querySelector("#cursor textarea").value = "Draft"; document.querySelector("#cursor textarea").focus()')
before = read(position)
change_owner(2, True)
assert read('getComputedStyle(document.querySelector("tr:has([aria-current]) td:first-child")).boxShadow.includes("inset")')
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

page.open("/alerts/" + ids[2] + "?workspace=workbench")
investigation(2)
read(f'''fetch("/alerts/owner", {{method:"POST", body:new URLSearchParams({{
        alert:"{ids[2]}", owner:"me"
    }})}})''')
wait("live stream before logout", 'document.querySelector("#owner-notice")?.innerText.includes("alice")')
read('fetch("/logout", {method:"POST"})')
wait("session expiry", 'document.querySelector("#workspace-notice")?.innerText.includes("Session expired")')
assert read('document.querySelector("#workspace-notice a").href === location.href')
