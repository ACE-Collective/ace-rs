"""Check the Commonalities grid in the trial queues after a real list refresh."""
import workspace_visual as visual
from browser_fixture import open_fixture

page = open_fixture(9222)
read, wait = page.evaluate, page.wait


def markers():
    for kind in ["filled", "missing", "linked"]:
        assert read(f'''(() => {{
            const marker = document.querySelector(".commonality-sq.{kind}");
            marker.scrollIntoView({{block:"center", inline:"center"}});
            const box = marker.getBoundingClientRect();
            return marker.title && document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) === marker;
        }})()'''), (workspace, kind)
    assert read('''(() => {
        const style = kind => getComputedStyle(document.querySelector(".commonality-sq." + kind));
        const ramp = document.querySelector(".commonality-ramp");
        const heats = [...document.querySelectorAll(".commonality-swatch")].map(el => getComputedStyle(el).backgroundColor);
        return new Set(heats).size === 2 && heats.includes(style("filled").backgroundColor) &&
            style("filled").backgroundColor !== style("missing").backgroundColor &&
            style("linked").boxShadow !== style("filled").boxShadow &&
            ramp.offsetWidth && ramp.offsetHeight && getComputedStyle(ramp).backgroundImage.includes("gradient");
    })()''')


for workspace in ["recognition", "workbench", "triage", "pulse", "casefile", "console"]:
    visual.viewport(page)
    page.open(f"/?workspace={workspace}&common=1")
    read('document.querySelector(".commonality-toggle").click()')
    wait("expanded group", 'document.querySelector(".commonality-toggle")?.textContent === "show fewer"')
    assert read("document.body.dataset.renderer") == workspace
    visual.capture(page, workspace + "-common")
    markers()
    visual.viewport(page, 390)
    read('''document.querySelector(".commonality-grid").remove();
        document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"))''')
    wait("refreshed group", 'document.querySelector(".commonality-toggle")?.textContent === "show fewer"')
    markers()
    assert read('''(() => {
        const grid = document.querySelector(".commonality-grid-wrap");
        const list = document.querySelector("#alert-page");
        return grid.scrollWidth > grid.clientWidth && list.scrollWidth <= list.clientWidth;
    })()''')
