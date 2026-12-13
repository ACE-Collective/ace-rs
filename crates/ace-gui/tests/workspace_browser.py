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
    read(f"""window.confirm = message => {{ window.warning = message; return {json.dumps(discard)} }};
        document.querySelector("#workspace-menu").open = true;
        document.querySelector('[data-switch="{name}"]').click()""")
    if discard is False:
        assert read("window.warning")
    else:
        switched(name)


def reload_page():
    read("window.oldDocument = true; location.reload()")
    wait("reload", '!window.oldDocument && document.readyState === "complete"')


page.open("/?f=description:Invoice&sort=description&dir=asc&size=1")
read('document.querySelector("a[rel=next]").click()')
wait("page two", 'location.search.includes("after=") && document.readyState === "complete"')
query = read("location.search")
alert = read('document.querySelector("input[name=alert]").value')
read('document.querySelector("input[name=alert]").click(); document.querySelector("#bulk-comment").value = "draft"')
switch("compact", False)
assert read('document.querySelector("#bulk-comment").value') == "draft"
switch("compact", True)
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
read('document.querySelector("#alert-list a[href^=\'/alerts/\']").click()')
wait("same alert", f'location.pathname === "{link}" && document.readyState === "complete"')
assert read("document.body.dataset.workspace") == "classic"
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
