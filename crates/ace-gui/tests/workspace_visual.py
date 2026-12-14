"""Compare the same synthetic alerts across presentations in headless Chromium."""
import base64
import json
import os
from pathlib import Path


def viewport(page, width=1440):
    page.call("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1, mobile=False)


def capture(page, name):
    directory = os.environ.get("ACE_RS_WORKSPACE_SHOTS")
    if not directory:
        return
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    initial = page.evaluate("document.documentElement.dataset.theme")
    for theme in ["light", "dark"]:
        page.evaluate(f'document.documentElement.dataset.theme = "{theme}"')
        data = page.call("Page.captureScreenshot", format="png")["data"]
        (out / f"{name}-{theme}.png").write_bytes(base64.b64decode(data))
    page.evaluate(f'document.documentElement.dataset.theme = {json.dumps(initial)}')


def contrast(colors):
    # Relative luminance of opaque sRGB text and its background.
    def linear(channel):
        value = int(channel) / 255
        return value / 12.92 if value <= .04045 else ((value + .055) / 1.055) ** 2.4

    def luminance(color):
        r, g, b = map(linear, color.removeprefix("rgb(").removesuffix(")").split(","))
        return .2126 * r + .7152 * g + .0722 * b

    low, high = sorted(map(luminance, colors))
    return (high + .05) / (low + .05)


def palette(page, renderer):
    read = page.evaluate
    navy = renderer == "workbench"
    header = "rgb(16, 37, 54)" if navy else "rgb(34, 34, 69)"
    light = "rgb(8, 106, 105)" if navy else "rgb(80, 70, 188)"
    dark = "rgb(110, 222, 209)" if navy else "rgb(189, 182, 255)"
    for theme, accent in [("light", light), ("dark", dark), ("jd", "rgb(0, 0, 192)"),
                          ("halloween", "rgb(255, 138, 60)"), ("system", light)]:
        read(f'document.documentElement.dataset.theme = "{theme}"')
        actual = read('''(() => {
            const css = selector => getComputedStyle(document.querySelector(selector));
            return [css(".bar").backgroundColor, css("#cursor .primary").backgroundColor,
                css("[data-preview][aria-current]").outlineColor];
        })()''')
        assert actual == [header, accent, accent], (theme, actual)
        pairs = read('''["#cursor .primary", ".bar", ".activity-warning", ".difference"]
            .map(selector => document.querySelector(selector)).filter(Boolean).map(el => {
                const css = getComputedStyle(el);
                return [css.color, css.backgroundColor];
            })''')
        for colors in pairs:
            assert contrast(colors) >= 4.5, (theme, colors)
    read('document.documentElement.dataset.theme = "light"')
    assert read('''(() => {
        const row = document.querySelector("tr:has([aria-current])");
        const link = row.querySelector("[data-preview]");
        const panel = document.querySelector("#preview-content");
        const actions = document.querySelector("#cursor").getBoundingClientRect();
        return getComputedStyle(row.cells[0]).boxShadow.includes("inset") &&
            getComputedStyle(link).outlineWidth === "2px" &&
            Number(getComputedStyle(link).fontWeight) >= 600 &&
            getComputedStyle(panel).overflowY === "auto" &&
            panel.getBoundingClientRect().bottom <= actions.top && actions.bottom <= innerHeight &&
            document.querySelector("#alert-page").getBoundingClientRect().right <= panel.getBoundingClientRect().left;
    })()''')


def narrow(page, renderer):
    viewport(page, 390)
    page.call("Page.setFontSizes", fontSizes={"standard": 24})
    read = page.evaluate
    assert read('getComputedStyle(document.documentElement).fontSize') == "24px"
    assert read("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
    assert read('''["#alert-page", "#alert-preview", "#preview-content", "#cursor"].every(selector => {
        const el = document.querySelector(selector);
        return el.clientWidth > 0 && el.scrollWidth <= el.clientWidth;
    })''')
    for selector in ["#cursor textarea", "#cursor .primary"]:
        # A visible bounding box alone cannot detect a control under a notification.
        assert read(f'''(() => {{
            const button = document.querySelector("{selector}");
            button.scrollIntoView({{block:"center"}});
            const box = button.getBoundingClientRect();
            return document.elementFromPoint(box.x + box.width/2, box.y + box.height/2) === button;
        }})()''')
    if renderer in ("workbench", "triage"):
        assert read('''[...document.querySelectorAll("#preview-content li a")].some(a =>
             a.textContent.includes("longlabel") && a.getClientRects().length > 1)''')
        read('document.querySelector("#preview-content li a").scrollIntoView({block:"center"})')
    else:
        assert read('''(() => {
            const [field, current, prior] = document.querySelector(".activity-change").cells;
            const box = el => el.getBoundingClientRect();
            return box(field).bottom <= box(current).top && box(field).width >= box(current).width * 1.9 &&
                box(current).right <= box(prior).left && box(current).top === box(prior).top &&
                getComputedStyle(current, "::before").content.includes("Current") &&
                getComputedStyle(prior, "::before").content.includes("Prior");
        })()''')
        read('document.querySelector(".activity-change").scrollIntoView({block:"center"})')
    if renderer == "triage":
        page.wait("current title visible after resizing", '''(() => {
            const box = selector => document.querySelector(selector).getBoundingClientRect();
            const row = box("[data-preview][aria-current]");
            const queue = box("#alert-page");
            return row.top >= queue.top && row.bottom <= queue.bottom;
        })()''')
    capture(page, renderer + "-narrow")
    if renderer == "triage":
        # A wrapped, sticky title must leave room to read the evidence.
        assert read('''(() => {
            const panel = document.querySelector("#preview-content");
            const title = panel.querySelector("h2");
            title.querySelector("a").textContent = "Long alert title ".repeat(20);
            panel.scrollTop = panel.scrollHeight;
            return title.offsetHeight < panel.clientHeight / 2;
        })()''')
    page.call("Page.setFontSizes", fontSizes={"standard": 16})
    viewport(page)


def classic(page):
    assert page.evaluate('getComputedStyle(document.querySelector(".bar")).backgroundColor') == "rgb(246, 248, 250)"
    assert page.evaluate('document.querySelector("link[href*=workbench],link[href*=recognition]") === null')
