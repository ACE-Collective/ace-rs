"""Console uses the same server actions as the other trials, even after the list changes."""
import sys

import workspace_visual as visual
from browser_fixture import open_fixture

page = open_fixture(9222)
read, wait = page.evaluate, page.wait
visual.viewport(page)
queue = "/?f=description:Mail&sort=alert_date&dir=desc&workspace=console"
page.open(queue)
ids = read('Array.from(document.querySelectorAll("[data-preview]"), a => a.dataset.preview)')
assert len(ids) == 10


def key(name, modifiers=0):
    page.call("Input.dispatchKeyEvent", type="keyDown", key=name, modifiers=modifiers)
    page.call("Input.dispatchKeyEvent", type="keyUp", key=name)


def click(selector):
    read(f"document.querySelector('{selector}').click()")


def tick(i):
    click(f'input[form=bulk][value="{ids[i]}"]')


def palette():
    key("k", 2)
    assert read('document.activeElement.id') == "command-search"


def search(text):
    page.call("Input.insertText", text=text)


def checked():
    return read('Array.from(document.querySelectorAll("#alert-list input[name=alert]:checked"), b => b.value)')


def capture(scene, narrow_target=None):
    visual.capture(page, scene + "-desktop")
    visual.viewport(page, 390)
    page.call("Page.setFontSizes", fontSizes={"standard": 24})
    assert read("getComputedStyle(document.documentElement).fontSize") == "24px"
    assert read("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), scene
    if scene == "queue":
        assert read('''Array.from(document.querySelectorAll(".console-list thead th")).every(th =>
            th.querySelector("a") ? th.offsetWidth > 0 : th.offsetWidth === 0)''')
    if narrow_target:
        read(f'document.querySelector("{narrow_target}").scrollIntoView({{block:"center"}})')
    visual.capture(page, scene + "-narrow")
    page.call("Page.setFontSizes", fontSizes={"standard": 16})
    visual.viewport(page)
    read("scrollTo(0,0)")


def style(expression):
    assert read(expression), expression
    read('document.querySelector("link[href*=console]").disabled = true')
    assert not read(expression), "The Console check passed without its stylesheet"
    read('document.querySelector("link[href*=console]").disabled = false')
    wait("restored stylesheet", expression)


def row_style():
    for theme, accent in [("light", "rgb(20, 99, 216)"), ("dark", "rgb(78, 161, 255)"),
                          ("jd", "rgb(0, 0, 192)"), ("halloween", "rgb(255, 138, 60)"),
                          ("system", "rgb(20, 99, 216)")]:
        read(f'document.documentElement.dataset.theme = "{theme}"')
        colors = read('''(() => {
            const button = getComputedStyle(document.querySelector("#cursor button.primary"));
            return [button.color, button.backgroundColor];
        })()''')
        assert colors[1] == accent and visual.contrast(colors) >= 4.5, (theme, colors)
    read('document.documentElement.dataset.theme = "light"')
    style('''(() => {
        const current = document.querySelector("tr:has([data-preview][aria-current])");
        const checked = document.querySelector("tr:has(input:checked)");
        const title = current.querySelector("[data-preview]");
        const header = document.querySelector("[data-rule]").closest("tr");
        return current.offsetHeight === 30 && header.offsetHeight <= 34 &&
            getComputedStyle(title).fontSize === "12.5px" &&
            getComputedStyle(current.cells[0]).boxShadow.includes("rgb(20, 99, 216)") &&
            getComputedStyle(checked).backgroundColor !== getComputedStyle(current).backgroundColor &&
            current.getBoundingClientRect().right <= document.querySelector("#alert-preview").getBoundingClientRect().left;
    })()''')


if sys.argv[3] == "analyst":
    page.open(queue + "&common=1&expand=" + min(ids[1:3]))
    for control in [".commonality-group-check", ".commonality-menu button[data-ids]"]:
        click("[data-rule]")
        assert read('document.querySelector("[data-rule]").ariaExpanded') == "false"
        click(control)
        assert checked() == ids[1:3]
        assert read('new FormData(document.querySelector("#bulk")).getAll("alert")') == ids[1:3]
        assert read('Array.from(document.querySelectorAll("tr:not([hidden]) input[name=alert]:checked"), b => b.value)') == ids[1:3]
        assert read('document.querySelector("#checked-count").textContent') == "2 checked"
        click(".commonality-group-check")
        assert checked() == []
    page.open(queue)


assert checked() == []
click("[data-rule]")
assert read('document.querySelector("[data-rule]").ariaExpanded') == "false"
assert read('document.querySelectorAll("[data-preview]")[0].offsetWidth') == 0
key("j")
assert read('document.activeElement.dataset.preview') == ids[4]
click("[data-rule]")
assert checked() == []
palette()
if sys.argv[3] == "reader":
    labels = read('document.querySelector("#command-list").textContent')
    assert "Review disposition" not in labels and "Take ownership" not in labels
    assert not read('document.querySelector("#bulk, #cursor button.primary, #cursor button[name=owner]")')
    sys.exit()

search("new sender")
key("Enter")
wait("selected sender", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[1]}"')
tick(3)
assert read('document.getElementById("checked-count").textContent') == "1 checked"
capture("queue", "[data-rule]")
read('document.querySelector("#show-commands").focus()')
click("#show-commands")
capture("palette")
style('''document.querySelector("#commands").offsetWidth === 640 &&
    getComputedStyle(document.querySelector("[role=option][aria-selected=true]")).boxShadow.includes("rgb(20, 99, 216)")''')
assert "1 checked" in read('document.querySelector("#command-list h3").textContent')
key("ArrowDown")
assert read('document.querySelector("#command-list [aria-selected=true]").textContent') == "Take ownership"
key("ArrowUp")
search("review dispo")
# An update invalidates even a keyboard-highlighted command.
read('document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"))')
wait("palette invalidated", '!document.querySelector("#commands").open')
assert checked() == [ids[3]]
assert read('document.querySelector("#checked-count").textContent') == "1 checked"
row_style()
assert not read('document.querySelector("#disposition-dialog").open')
assert read("document.activeElement.id") == "show-commands"
read('document.querySelector("#cursor textarea").focus()')
search("Keep this draft")
for name in ["j", "k", "f", "Enter"]:
    key(name)
key("k", 2)
assert read('document.activeElement.value') == "Keep this draft"
assert not read('document.querySelector("dialog[open]")')
read('document.activeElement.value = ""; document.activeElement.blur()')


def investigation(i):
    wait("investigation", f'''location.pathname === "/alerts/{ids[i]}" &&
        document.body?.dataset.renderer === "console" && document.readyState === "complete"''')


def back():
    click("#bench-tabs > a")
    wait("queue", 'document.querySelector("#alert-page") && document.readyState === "complete"')


tick(3)
palette()
search("Take ownership")
click("#command-list button")
wait("owned preview", 'document.querySelector("#preview-content .meta")?.textContent.includes("alice")')
click("#investigate")
investigation(1)
back()
click(f'[data-preview="{ids[2]}"]')
wait("ready", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[2]}"')
click("#investigate")
investigation(2)
assert read('document.querySelectorAll("#bench-tabs span").length') == 2
assert read('document.querySelector("#bench-tabs [aria-current]").pathname') == "/alerts/" + ids[2]
capture("tree", "#observable-table")
palette()
search(ids[1][:8])
key("Enter")
investigation(1)
click(f'#bench-tabs a[href*="{ids[2]}"]')
investigation(2)
read('''const kind = document.querySelector("#observable-type");
    kind.selectedIndex = 1;
    kind.dispatchEvent(new Event("change"))''')
read('''const domainLink = document.querySelector("#observable-table tbody a");
    domainLink.focus()''')
assert read("document.activeElement === domainLink")
read(f'''fetch("/alerts/owner", {{method:"POST", body:new URLSearchParams({{
    alert:"{ids[2]}", owner:"me"
}})}})''')
wait("ownership request", 'document.querySelector("#owner-notice")?.textContent.includes("alice")')
wait("new observable in the same stream", 'document.querySelector("#observable-table")?.textContent.includes("192.0.2.10")')
assert read("document.activeElement === domainLink")
style('''(() => {
    const tree = document.querySelector("#alert-tree");
    const table = document.querySelector("#observable-table");
    const active = document.querySelector("#bench-tabs [aria-current]");
    return getComputedStyle(active).boxShadow.includes("rgb(20, 99, 216)") &&
        tree.getBoundingClientRect().right <= table.getBoundingClientRect().left &&
        getComputedStyle(table.querySelector("a")).color === "rgb(20, 99, 216)";
})()''')


def visible_values():
    return read('''Array.from(document.querySelectorAll("#observable-table tbody tr:not([hidden]) a"),
        a => a.textContent)''')


assert read('document.querySelector("#observable-type").value') == "fqdn"
assert visible_values() == ["billing.example.com"]
visual.capture(page, "live")
read('''const type = document.querySelector("#observable-type");
    type.selectedIndex = 2;
    type.dispatchEvent(new Event("change"))''')
assert visible_values() == ["192.0.2.10"]
read('''const ip = document.querySelector("#observable-table tr:not([hidden]) td a");
    document.querySelector(ip.hash).remove()''')
wait("removed branch", 'document.querySelector("#observable-type").options.length === 2')
assert read('document.querySelector("#observable-type").value') == ""
assert visible_values() == ["billing.example.com"]
back()
wait("cursor ready", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[2]}"')
assert checked() == []
tick(0)
tick(3)
read('document.querySelector("#bulk-disposition").value = "REVIEWED"')
palette()
search("Review disposition")
key("Enter")
assert read('document.querySelector("#disposition-dialog").open')
search("Checked")
wait("late match after review opened", '''(() => {
    if (document.querySelector("[data-rule]")?.textContent.includes("5 on this page")) return true;
    document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"));
})()''')
assert checked() == [ids[0], ids[3]]
assert read('Array.from(document.querySelectorAll("#disposition-review [name=alert]"), b => b.value)') == checked()
assert read('document.querySelector("#review-comment").value') == "Checked"
capture("decision")
click('#disposition-review button[name=confirm]')
wait("partial save", '!!document.querySelector("#bench-status .left-alone")')
assert ids[0] in read('document.querySelector("#bench-status .done").innerText')
assert ids[3] in read('document.querySelector("#bench-status .left-alone").innerText')
assert checked() == [ids[3]]

click("details.bench-bulk summary")
click("#bulk button.primary")
assert read('Array.from(document.querySelectorAll("#disposition-review [name=alert]"), b => b.value)') == [ids[3]]
click("#disposition-review a")
assert not read('document.querySelector("#disposition-dialog").open')

# Keep the preview outside both groups. Only the checked row can prevent collapse.
tick(3)
click(f'[data-preview="{ids[8]}"]')
wait("another preview", f'document.querySelector("[data-preview][aria-current]")?.dataset.preview === "{ids[8]}"')
tick(3)
assert checked() == [ids[3]]
click("[data-rule=mail-delivery]")
assert read(f'document.getElementById("alert-row-{ids[3]}").offsetWidth') > 0
click("[data-rule=account-activity]")
assert read('document.querySelector("[data-rule=account-activity]").ariaExpanded') == "false"
read(f'''document.querySelector('input[form=bulk][value="{ids[7]}"]')
    .dispatchEvent(new MouseEvent("click", {{bubbles: true, shiftKey: true}}))''')
assert checked() == [ids[3], ids[4], ids[7]], checked()
click("#bulk button.primary")
assert read('Array.from(document.querySelectorAll("#disposition-review [name=alert]"), b => b.value)') == checked()
click("#disposition-review a")
