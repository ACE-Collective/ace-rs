"""Compare expanded rows and inline evidence with the shared queue and report."""
import workspace_visual as visual
from browser_fixture import open_fixture

page = open_fixture(9222)
read, wait = page.evaluate, page.wait
visual.viewport(page)
page.open("/?f=description:Mail&sort=alert_date&dir=desc&workspace=classic")
visual.classic(page)
ids = read('Array.from(document.querySelectorAll("[data-preview]"), a => a.dataset.preview)')
assert len(ids) == 10
visual.capture(page, "classic-after-queue")
read('document.querySelector("[data-switch=casefile]").click()')
wait("Casefile", 'document.body?.dataset.renderer === "casefile" && document.readyState === "complete"')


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
click("#investigate")
wait("report", '!!document.querySelector(".alert-header")')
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
click("#decision [value=FALSE_POSITIVE][type=radio]")
click("#decision .primary")
assert read('document.querySelector("#disposition-review [name=alert]").value') == ids[2]
click("#disposition-review a")
click("#bench-tabs a")
wait("restored preview", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[2]}"')
read('document.querySelector("#cursor select").value = "FALSE_POSITIVE"')
review(2)
click("#disposition-review [name=confirm]")
wait("next alert", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[3]}"')
expand(1)
read('document.querySelector("#cursor textarea").value = "Checked sender"')
review(1)
assert read('document.querySelector("#review-comment").value') == "Checked sender"
click("#disposition-review [name=confirm]")
wait("confirmed", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[2]}"')
