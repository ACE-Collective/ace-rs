"""Exercise test-only renderers on the GUI's throwaway database. From the repository root run

    image=$(docker compose --profile e2e config --images browser | grep '^chromedp/headless-shell:')
    browser=$(docker run -d --rm --network "container:$(docker compose ps -q dev)" \
        --entrypoint /headless-shell/headless-shell "$image" --no-sandbox \
        --remote-debugging-address=127.0.0.1 --remote-debugging-port=9222)
    docker compose exec -T dev cargo test --locked -p ace-gui --test gui workspace_browser -- --ignored
    docker stop "$browser"
"""

import json
import runpy
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

shots = runpy.run_path(str(Path(__file__).resolve().parents[3] / "tools/help-screenshots/run"))


def tab():
    return shots["open_browser"](gui=sys.argv[1], port=9222, password=sys.argv[2])


page = tab()
read = page.evaluate
wait = page.wait
checked = 'document.querySelector("#alert-list input[name=alert]:checked")?.value'


def switched(name):
    wait(name, f'document.readyState === "complete" && document.body?.dataset.workspace === "{name}"')


def switch(name, discard=None):
    # The prompt itself is synchronous. Record whether the page asked before navigating.
    warning = read(f"""window.confirm = message => {{ window.warning = message; return {json.dumps(discard)} }};
        document.querySelector("#workspace-menu").open = true;
        document.querySelector('[data-switch="{name}"]').click(); window.warning""")
    if discard is None:
        assert not warning, warning
    if discard is False:
        assert warning
    else:
        switched(name)


def reload_page():
    read("window.oldDocument = true; location.reload()")
    wait("reload", '!window.oldDocument && document.readyState === "complete"')


page.open("/?workspace=legacy")
assert "Compact is being retired" in read('document.querySelector("#workspace-notice").textContent')
assert not read('document.getElementById("workspace-default")')
switch("classic")

# A stale tab refreshes its list and preview with an ID the server no longer has.
read('document.body.dataset.workspace = "gone"; document.querySelector("#alert-page").dataset.refresh = "/alerts/list?workspace=gone"')
# Allow two of the queue's 30-second refresh periods.
wait("stale poll", 'document.querySelector("#workspace-notice").textContent.includes("workspace is unavailable")', within=60)
read('document.querySelector("[data-preview]").click()')
wait("stale preview", 'document.querySelector("#preview-content").textContent.includes("workspace is unavailable")')
assert read('document.querySelectorAll("#workspace-notice").length') == 1
read('document.querySelector("#alert-preview").close()')

page.open("/?f=description:Invoice&sort=description&dir=asc&size=1")
read('document.querySelector("a[rel=next]").click()')
wait("page two", 'location.search.includes("after=") && document.readyState === "complete"')
query = read("location.search")
alert = read('document.querySelector("input[name=alert]").value')
read('document.querySelector("input[name=alert]").click(); document.querySelector("#bulk-comment").value = "draft"')
switch("compact", False)
assert read('document.querySelector("#bulk-comment").value') == "draft"
switch("compact", True)
read('document.querySelector("[data-preview]").click()')
wait("compact preview", f'document.querySelector("#alert-preview")?.open && document.querySelector("#preview-content aside")?.textContent === "{alert}"')
read('document.querySelector("#alert-preview").close()')
wait("selection", f'{checked} === "{alert}"')
assert read('document.querySelector("#bulk-comment").value') == ""
read('document.querySelector("#workspace-default").click()')
wait("save error", 'document.querySelector("#workspace-menu [role=status]").textContent.includes("Could not save")')
read('document.querySelector("input[name=alert]").click()')
reload_page()
assert read("history.state.selection") == []
assert not read(checked)

other = tab()
other.open("/?workspace=trial")
other.evaluate('document.querySelector("#workspace-default").click()')
other.wait("save", 'document.querySelector("#workspace-menu [role=status]").textContent.includes("Default saved")')
# A real Datastar poll should replace this marker with Trial markup.
other.evaluate('document.querySelector("#alert-list").append("temporary marker")')
other.wait("trial poll", 'document.querySelector("ul.trial") && !document.body.innerText.includes("temporary marker")')
read("history.back()")
switched("classic")
assert read("location.search") == query + "&workspace=classic"
wait("original selection", f'{checked} === "{alert}"')
switch("trial", False)
switch("trial", True)
link = "/alerts/" + alert
assert read('document.querySelector("#alert-list a").getAttribute("href")') == link
switch("classic")
assert read('document.querySelector("#alert-list a[href^=\'/alerts/\']").getAttribute("href")') == link


def follow_preview(selector, href):
    read('document.querySelector("[data-preview]").click()')
    wait("classic preview", 'document.querySelector("#alert-preview[open] h2 a") !== null')
    target = json.dumps("#preview-content " + selector)
    assert read(f'document.querySelector({target}).getAttribute("href")') == href
    read(f'document.querySelector({target}).click()')
    expected = urlsplit(href)
    wait("same alert", f'location.pathname === "{expected.path}" && document.readyState === "complete"')
    actual = urlsplit(read("location.href"))
    workspace = read("document.body.dataset.workspace")
    assert workspace == "classic", (workspace, actual)
    assert parse_qs(actual.query) == {**parse_qs(expected.query), "workspace": ["classic"]}, actual
    assert actual.fragment == expected.fragment, actual


# Trial is the saved default. Only a click in this tab should carry Classic.
queue = "/" + read("location.search")
observable, result = sys.argv[4:6]
follow_preview('a[href*="/observables/"]', f"{link}/observables/{observable}#o{observable}")
assert read('document.querySelector(":target .value").textContent') == "billing.example.com"
page.open(queue)
follow_preview('a[href*="/results/"]', f"{link}/results/{result}?observable={observable}")
assert read('document.querySelector(".result-page .value").textContent') == "billing.example.com"
assert read('document.querySelector(".failure-text").textContent') == "Domain lookup failed"
page.open(queue)
follow_preview("h2 a", link)
read('document.querySelector("#new-comment").value = "keep this"')
switch("trial", False)
assert read('document.querySelector("#new-comment").value') == "keep this"
switch("trial", True)
assert read("location.pathname") == link
assert read('document.querySelector("#new-comment").value') == ""
switch("classic")

# POST the review without the modal. Switching should replace this history entry.
read('document.querySelector("form.disposition").submit()')
wait("review", 'document.querySelector("#disposition-review") && !document.querySelector("#disposition-dialog")')
switch("trial", False)
switch("trial", True)
assert read("location.pathname") == link
read("history.back()")
switched("classic")
assert read('document.querySelector("#disposition-dialog")?.open') is False


# Trial is saved. Follow each redirect and check the page that actually loaded.
def submit(action, path):
    read("window.oldDocument = true; " + action)
    wait("form return", '!window.oldDocument && document.readyState === "complete"')
    assert read("location.pathname") == path, read("location.href")
    assert read("document.body.dataset.workspace") == "classic", read("location.href")


page.open("/?workspace=classic")
submit("""const editor = document.querySelector("form.filter-editor");
    editor.elements.add.value = "description";
    editor.elements.value.value = "Invoice";
    editor.requestSubmit()""", "/")
assert read('new URL(location.href).searchParams.get("f")') == "description:Invoice"
submit("""const save = document.querySelector("form.save-filter");
    save.elements.name.value = "Invoices";
    save.requestSubmit()""", "/")
submit('document.querySelector("button.commonalities-toggle").click()', "/")
submit("""document.querySelector("input[name=alert]").click();
    document.querySelector("#bulk-comment").value = "Comment from queue";
    document.querySelector('button[formaction="/alerts/comment"]').click()""", "/")
page.open(link + "?workspace=classic")
submit("""document.querySelector("#new-comment").value = "Comment on alert";
    document.querySelector("form.add-comment").requestSubmit()""", link)
submit('document.querySelector("button[name=owner][value=me]").click()', link)
submit("""const observable = document.querySelector('form[action$="/observables"]');
    observable.elements.type.value = "ipv4";
    observable.elements.value.value = "192.0.2.1";
    observable.requestSubmit()""", link)
assert read('location.hash.startsWith("#o") && location.search.includes("tree=full")')

# Confirm a different alert. Switching from the result should use the same
# return URL as Back to the list, without warning about a pending review.
page.open("/?f=description:Invoice&sort=description&dir=asc&size=2&workspace=classic")
read('document.querySelector("a[rel=next]").click()')
wait("page two", 'location.search.includes("after=") && document.readyState === "complete"')
position = read("location.search")
assert read('document.querySelector("input[name=alert]").value') != alert
read('document.querySelector("#bulk-disposition").value = "REVIEWED"')
read('document.querySelector("input[name=alert]").click(); document.querySelector("form#bulk button.primary").click()')
wait("review dialog", 'document.querySelector("#disposition-dialog").open')
read('document.querySelector("#disposition-review [name=confirm]").click()')
wait("result", 'document.querySelector(".bulk-result .done") && document.readyState === "complete"')
assert read('document.querySelector(".save-to-event") !== null')
switch("trial")
assert read("location.search") == position.replace("workspace=classic", "workspace=trial")
read("history.back()")
switched("classic")
assert read("location.search") == position
assert read('document.querySelector("#disposition-dialog")?.open') is False

# Close Event serves a confirmation at a GET address. Keep the event open
# and remove the confirmation from history after accepting the switch.
event = "/events/" + sys.argv[3]
page.open(event + "/close?workspace=classic")
switch("trial", False)
assert read("location.pathname") == event + "/close"
switch("trial", True)
assert read("location.pathname") == event
assert read('document.querySelector(\'a[href$="/close"]\') !== null')
read("history.back()")
switched("classic")
assert read("location.search") == position

# Add a threat redraws the draft without saving it.
page.open(event + "/edit?workspace=classic")
submit("""document.querySelector("#event_comment").value = "Pending draft";
    document.querySelector("button[value=more]").click()""", event + "/edit")
assert read('document.querySelector("#malware_selection_1") !== null')
assert read('document.querySelector("#event_comment").value') == "Pending draft"
switch("trial", False)
assert read('document.querySelector("#event_comment").value') == "Pending draft"

# Empty multiple selects are clean. Adding an option can leave selectedIndex unchanged.
page.open("/events?filtered=1&workspace=classic")
assert read('document.querySelector("#status").selectedIndex') == -1
switch("trial")
first = read('document.querySelector("#status").options[0].value')
page.open("/events?filtered=1&workspace=classic&status=" + first)
assert read('document.querySelector("#status").selectedIndex') == 0
read('document.querySelector("#status").options[1].selected = true')
switch("trial", False)
assert read('document.querySelector("#status").selectedOptions.length') == 2
switch("trial", True)
assert read('document.querySelector("#status").selectedOptions.length') == 1


def leave_pending(selector, value, path, query):
    switch("trial", False)
    assert read(f'document.querySelector("{selector}").value') == value
    switch("trial", True)
    assert read("location.pathname") == path
    assert read("location.search") == query, read("location.href")


# Back and a pending action can appear together on the same result.
for title, form, comment in [
    ("Invoice", "retry", "Retry this comment"),
    ("Assigned", "take-owned", "Keep this comment"),
]:
    page.open(f"/?f=description:{title}&workspace=classic")
    read('document.querySelector("input[name=alert]").click(); document.querySelector("form#bulk button.primary").click()')
    wait("review dialog", 'document.querySelector("#disposition-dialog").open')
    read(f"""document.querySelector("#review-comment").value = "{comment}";
        document.querySelector("#disposition-review [name=confirm]").click()""")
    wait(form, f'document.querySelector(".bulk-result .{form}") && document.readyState === "complete"')
    leave_pending(f".{form} [name=comment]", comment, "/", f"?f=description%3A{title}&common=1&workspace=trial")

page.open("/?f=description:Assigned&workspace=classic")
owned = read('document.querySelector("input[name=alert]").value')
submit("""document.querySelector("input[name=alert]").click();
    document.querySelector("button[name=owner][value=me]").click()""", "/alerts/owner")
leave_pending(".take-owned [name=alert]", owned, "/", "?f=description%3AAssigned&common=1&workspace=trial")

page.open("/svs/runs?f=state%3Aended&workspace=classic")
submit("""document.querySelector("input[name=run]").click();
    document.querySelector("#bulk-reason").value = "Already investigated";
    document.querySelector("#bulk button[value=close]").click()""", "/svs/runs/bulk")
leave_pending(".svs-acted [name=reason]", "Already investigated", "/svs/runs", "?f=state%3Aended&workspace=trial")

# Cancel cannot apply to an ended run. Back leads to the filtered list.
page.open("/svs/runs?f=state%3Aended&workspace=classic")
submit("""document.querySelector("input[name=run]").click();
    document.querySelector("#bulk button[value=cancel]").click()""", "/svs/runs/bulk")
submit('document.querySelector(".svs-acted button").click()', "/svs/runs/bulk")
assert read('document.querySelector(".svs-acted") !== null')
assert read('document.querySelector(".svs-acted form") === null')
switch("trial")
assert read("location.pathname") == "/svs/runs", read("location.href")
assert read("location.search") == "?f=state%3Aended&workspace=trial"

# Done goes to Preferences. The key cannot be shown again after leaving.
page.open("/preferences?workspace=classic")
submit("""document.querySelector("#key-name").value = "Test key";
    document.querySelector('input[name=scope][value="alert:read"]').click();
    document.querySelector("#key-name").form.requestSubmit()""", "/preferences/keys")
assert read('document.querySelector("#new-key") !== null')
switch("trial", False)
assert read('document.querySelector("#new-key") !== null')
switch("trial", True)
assert read("location.pathname") == "/preferences"

# A withdrawn trial has no bulk form. Its poll must leave its own list in
# place until the analyst follows the notice back to the filtered queue.
page.open("/?f=description:Invoice&workspace=trial")
read('''history.replaceState(null, "", "/?f=description:Invoice&workspace=gone");
    document.querySelector("[data-refresh]").dataset.refresh = "/alerts/list?f=description:Invoice&workspace=gone"''')
wait("withdrawn trial", 'document.querySelector("#workspace-notice a") !== null')
assert read('document.querySelector("ul.trial") !== null && !document.querySelector("input[form=bulk]")')
read('document.querySelector("#workspace-notice a").click()')
switched("classic")
assert read('new URL(location.href).searchParams.get("f")') == "description:Invoice"
assert read('document.querySelector("#workspace-notice").textContent.includes("Showing Classic")')
assert read('document.querySelector("#alert-list input[name=alert]").form.id') == "bulk"
