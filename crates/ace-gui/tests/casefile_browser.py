"""Compare expanded rows and inline evidence with the shared queue and report."""
import workspace_visual as visual
from browser_fixture import measured_event, open_fixture, track_measurements

page = open_fixture(9222)
read, wait = page.evaluate, page.wait
visual.viewport(page)
track_measurements(page)
page.open("/?f=description:Mail&sort=alert_date&dir=desc&workspace=classic")
visual.classic(page)
ids = read('Array.from(document.querySelectorAll("[data-preview]"), a => a.dataset.preview)')
assert len(ids) == 10
visual.capture(page, "classic-after-queue")
read('document.querySelector("[data-switch=casefile]").click()')
wait("Casefile", 'document.body?.dataset.renderer === "casefile" && document.readyState === "complete"')


def measured(index, kind, phase):
    return measured_event(page, ids[index], kind, phase)["review_id"]


def expand(index):
    read(f'document.querySelectorAll("[data-preview]")[{index}].click()')
    wait("selected alert", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[index]}"')
    assert read('document.querySelector("#alert-preview").closest("tr")?.previousElementSibling.id') == "alert-row-" + ids[index]
    assert read('document.querySelector("#cursor [name=alert]").value') == ids[index]


def desktop():
    page.call("Page.setFontSizes", fontSizes={"standard": 16})
    visual.viewport(page)


def narrow():
    visual.viewport(page, 390)
    page.call("Page.setFontSizes", fontSizes={"standard": 24})
    assert read('getComputedStyle(document.documentElement).fontSize') == "24px"
    assert read("document.documentElement.scrollWidth <= document.documentElement.clientWidth")


def click(selector):
    read(f"document.querySelector('{selector}').click()")


def palette():
    for theme, color in [("light", "rgb(15, 118, 110)"), ("dark", "rgb(76, 196, 181)"),
                         ("jd", "rgb(0, 0, 192)"), ("halloween", "rgb(255, 138, 60)"),
                         ("system", "rgb(15, 118, 110)")]:
        read(f'document.documentElement.dataset.theme = "{theme}"')
        colors = read('''(() => {
            const css = getComputedStyle(document.querySelector("#cursor .primary, #decision .primary"));
            return [css.color, css.backgroundColor];
        })()''')
        assert colors[1] == color and visual.contrast(colors) >= 4.5, (theme, colors)
    read('document.documentElement.dataset.theme = "light"')


def check_style(expression):
    assert read(expression)
    read('document.querySelector("link[href*=casefile]").disabled = true')
    assert not read(expression)
    read('document.querySelector("link[href*=casefile]").disabled = false')
    wait("Casefile stylesheet", expression)


def review(index):
    click("#cursor .primary")
    assert read('document.querySelector("#disposition-dialog").open')
    assert read('document.querySelector("#disposition-review [name=alert]").value') == ids[index]


visual.capture(page, "casefile-closed")
expand(1)
read('''document.querySelector(".facets").remove();
    document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"))''')
wait("refreshed facets", '!!document.querySelector(".facets")')
palette()
check_style('''(() => {
    const box = selector => document.querySelector(selector).getBoundingClientRect();
    return getComputedStyle(document.body).backgroundColor === "rgb(248, 247, 244)" &&
        getComputedStyle(document.querySelector("#alert-preview")).backgroundColor === "rgb(244, 242, 237)" &&
        box(".facets").width === 224 && box(".alerts").left === 281 &&
        box(".expanded").top === box("tr:has([aria-expanded=true])").bottom;
})()''')
visual.capture(page, "casefile-expanded")
narrow()
read('document.querySelector("#alert-preview").scrollIntoView()')
visual.capture(page, "casefile-narrow")
expand(6)
assert read('document.querySelector("#preview-content li a").innerText.includes("longlabel")')
assert read('document.querySelector("#preview-content").scrollWidth <= document.querySelector("#preview-content").clientWidth')
desktop()
expand(1)
review(1)
visual.capture(page, "casefile-review")
click("#disposition-review a")
expand(2)
review(2)
# A stale confirmation for the previous row must never write a decision.
read(f'document.querySelector("#disposition-review [name=alert]").value = "{ids[1]}"')
click("#disposition-review [name=confirm]")
assert read('document.querySelector("#disposition-review [name=confirm]").disabled')
click("#disposition-review a")
expand(2)
wait("fresh actions", '!document.querySelector("#cursor fieldset").disabled')
assert read('document.querySelectorAll(".expanded").length') == 1
preview_id = measured(2, "exposure", "start")
click("#investigate")
wait("full investigation", '!!document.querySelector("#decision")')
assert measured(2, "investigation", "checkpoint") == preview_id
click("#bench-tabs a")
wait("return from investigation", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[2]}"')
assert measured(2, "exposure", "checkpoint") == preview_id
click('#preview-content li a[href*="/observables/"]')
wait("selected observable", 'location.pathname.includes("/observables/") && !!document.querySelector("#alert-tree .summary")')
assert measured(2, "investigation", "checkpoint") == preview_id
click("#alert-tree .summary")
wait("result page", 'location.pathname.includes("/results/") && !!document.querySelector(".result-page")')
assert measured(2, "investigation", "checkpoint") == preview_id
click(".result-page > p a")
wait("report", '!!document.querySelector(".alert-header")')
assert measured(2, "investigation", "checkpoint") == preview_id
assert read('!!document.querySelector("#decision")')
visual.capture(page, "casefile-report")
narrow()
read('document.querySelector("#decision").scrollIntoView(); scrollBy(0, -145)')
assert read('''getComputedStyle(document.querySelector("#decision")).position === "static" &&
    document.querySelector("#decision").getBoundingClientRect().top >= document.querySelector("#analysis").getBoundingClientRect().bottom''')
visual.capture(page, "casefile-actions")
assert read("""(() => {
    const button = document.querySelector("#decision .primary");
    button.scrollIntoView({block:"center"});
    const box = button.getBoundingClientRect();
    return document.elementFromPoint(box.x + box.width/2, box.y + box.height/2) === button;
})()""")
desktop()
click("#alert-tree .summary")
wait("inline failure", 'document.querySelector("#alert-tree .failure-message")?.innerText.includes("Domain lookup failed")')
read('document.querySelector("#analysis").scrollIntoView()')
visual.capture(page, "casefile-result")
click("#alert-tree details.block > summary")
position = 'Math.round(document.querySelector("#alert-tree [data-module=lookup]").getBoundingClientRect().top)'
top = read(position)
read(f'''fetch("/alerts/owner", {{method:"POST", body:new URLSearchParams({{
        alert:"{ids[2]}", owner:"me"
    }})}})''')
wait("streamed result", 'document.querySelector("#alert-tree [data-module=dns] a")?.textContent.includes("New DNS result")')
wait("owner change", 'document.querySelector("#owner-notice")?.innerText.includes("alice")')
assert read('document.querySelectorAll("#owner-notice").length') == 1
assert read('document.querySelector("#decision #owner-notice")?.checkVisibility()')
assert not read('document.querySelector("#decision").innerText.includes("Nobody")')
assert abs(read(position) - top) <= 1, (top, read(position))
assert read('document.querySelector("#alert-tree details.block").open')
palette()
check_style('''(() => {
    const box = selector => document.querySelector(selector).getBoundingClientRect();
    return getComputedStyle(document.querySelector("#decision")).position === "sticky" &&
        getComputedStyle(document.querySelector("#alert-tree .inline-result")).borderLeftColor === "rgb(15, 118, 110)" &&
        box("#decision").width === 340 && box("#decision").left >= box("#analysis").right + 24 &&
        box(".inline-result").top > box("[data-module=lookup] > a").bottom;
})()''')
# Each selection marks the end of the clicks we want to count, even for a close.
click("#decision .primary")
measured(2, "selection", "checkpoint")
click("#disposition-review a")
read("window.measurements.length = 0")
for index, (module, expanded, count) in enumerate([
    ("dns", True, 1), ("dns", False, 1), ("lookup", True, 2),
]):
    click(f"#alert-tree [data-module={module}] > a.summary")
    assert read(f'document.querySelector("[data-module={module}] > a.summary").ariaExpanded') == str(expanded).lower()
    click("#decision .primary")
    wait("measurement checkpoint", f'window.measurements.filter(e => e.kind === "selection" && e.status === 204).length === {index + 1}')
    assert read('window.measurements.filter(e => e.kind === "evidence_expansion" && e.status === 204).length') == count
    click("#disposition-review a")

# Fail a request, then deliver a second result after the analyst switched away.
dns = "#alert-tree [data-module=dns] > a.summary"
lookup = "#alert-tree [data-module=lookup] > a.summary"
url = read(f'document.querySelector("{dns}").href')
read('''const originalFetch = window.fetch;
    let fail = true;
    window.fetch = async (...args) => {
        if (!String(args[0]).includes("/results/")) return originalFetch(...args);
        if (fail) {
            fail = false;
            return new Response("", {status: 503});
        }
        window.fetch = originalFetch;
        const response = await originalFetch(...args);
        const body = await response.text();
        response.text = () => new Promise(resolve => {
            window.release = () => { resolve(body); queueMicrotask(() => window.released = true); };
        });
        return response;
    };''')
click(dns)
wait("unavailable result", 'document.querySelector(".inline-result")?.innerText.includes("Result unavailable")')
assert read('document.querySelector(".inline-result a").href') == url
click(lookup)
wait("pending lookup", 'typeof window.release === "function"')
click(dns)
wait("DNS result", '!!document.querySelector("[data-module=dns] > .inline-result h3")')
read("window.release()")
wait("late lookup", "window.released")
assert read('document.querySelectorAll(".inline-result").length') == 1
assert read('document.querySelector("[data-module=dns] > .inline-result h3").checkVisibility()')
assert read(f'document.querySelector("{lookup}").ariaExpanded') == "false"

nested = "#alert-tree li.observable li.observable [data-module=alias] > a.summary"
wait("nested module", f'!!document.querySelector("{nested}")')
original = read(f'document.querySelector("{nested}").href')
click(nested)
wait("nested result", 'document.querySelector("[data-module=alias] .inline-result h2")?.textContent.includes("alias.example.org")')
observable, anchor, href = read(f"""(() => {{
    const link = document.querySelector("{nested}");
    const url = performance.getEntriesByType("resource").map(r => new URL(r.name)).find(u => u.pathname === link.pathname);
    return [url.searchParams.get("observable"), link.closest("li.observable").id, link.href];
}})()""")
assert observable and anchor == "o" + observable, (observable, anchor)
assert href == original

assert read('document.querySelector("#alert-disposition").value') != "REVIEWED"
read('document.querySelector("#decision textarea").value = "Reviewed domain history"')
click("#decision [value=REVIEWED][type=radio]")
click("#decision .primary")
assert read('document.querySelector("#disposition-review [name=alert]").value') == ids[2]
assert read('document.querySelector("#disposition-review [name=disposition]").value') == "REVIEWED"
assert read('document.querySelector("#disposition-review [name=confirm]").value') == "REVIEWED"
assert read('document.querySelector("#review-comment").value') == "Reviewed domain history"
click("#disposition-review a")
click("#bench-tabs a")
wait("restored preview", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[2]}"')
read('document.querySelector("#cursor select").value = "FALSE_POSITIVE"')
review(2)
click("#disposition-review [name=confirm]")
assert measured(2, "review", "submit") == preview_id
wait("next alert", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[3]}"')
expand(1)
read('document.querySelector("#cursor textarea").value = "Checked sender"')
review(1)
assert read('document.querySelector("#review-comment").value') == "Checked sender"
click("#disposition-review [name=confirm]")
wait("confirmed", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[2]}"')
measured(1, "review", "submit")

# A partial bulk decision must leave takeover available with every preview closed.
click(f'[data-preview="{ids[2]}"]')
assert read('document.querySelector("#alert-preview").hidden')
click(".bench-bulk summary")
read('document.querySelector("#bulk-disposition").value = "REVIEWED"')
for index in [3, 4]:
    click(f'input[form=bulk][value="{ids[index]}"]')
click("#bulk button.primary")
click("#disposition-review [name=confirm]")
wait("bulk result", '!document.querySelector("#disposition-dialog").open && !!document.querySelector(".left-alone")')
bulk = wait("bulk submit", 'window.measurements.find(e => e.alert === null && e.phase === "submit")')
assert bulk["status"] == 204, bulk
assert read('document.querySelector(".done a").textContent') == ids[4]
assert read('document.querySelector(".left-alone a").textContent') == ids[3]
assert read('document.querySelector(".take-owned button").checkVisibility()')
expand(1)
assert read('document.querySelector(".take-owned button").checkVisibility()')


def check_stale_draft(warning):
    read('document.querySelector("#cursor textarea").value = "Keep my notes"')
    read('document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"))')
    wait(warning, f'document.querySelector("#bench-warning")?.innerText.includes("{warning}")')
    assert read('document.querySelector("#bench-warning").checkVisibility()')
    assert read('document.querySelector("#cursor textarea").checkVisibility()')
    assert read('document.querySelector("#cursor textarea").value') == "Keep my notes"
    assert read('document.querySelector("#cursor fieldset").disabled')
    click('#cursor [formaction="/alerts/comment"]')
    click("#cursor .primary")
    assert not read('document.querySelector("#disposition-dialog").open || window.writeAttempt')


read('''const send = window.fetch;
    window.fetch = (...args) => {
        if (String(args[0]).includes("/alerts/list") && window.deny) {
            window.deny = false;
            return Promise.resolve(new Response("", {status: 403}));
        }
        if (args[1]?.method === "POST" && String(args[0]).includes("/alerts/")) window.writeAttempt = true;
        return send(...args);
    };
    window.deny = true;''')
check_stale_draft("access lost")
expand(1)
wait("actions restored", '!document.querySelector("#cursor fieldset").disabled')
read('document.querySelector("#alert-page").dataset.refresh = "/alerts/list?workspace=casefile&f=description:Payment"')
check_stale_draft("left the queue")
assert not read(f'document.getElementById("alert-row-{ids[1]}")')
