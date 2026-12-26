"""Browser regression tests for Linux CI. All state and editor fixtures are synthetic."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from playwright.sync_api import expect, sync_playwright


def exercise(browser, exe, width, height, theme):
    with tempfile.TemporaryDirectory(prefix="veil-browser-") as tmp:
        base = Path(tmp)
        editor = base / "Cursor" / "User"
        editor.mkdir(parents=True)
        settings = editor / "settings.json"
        settings.write_text("{}\n")
        env = dict(PATH=os.environ["PATH"], HOME=tmp, XDG_CONFIG_HOME=tmp,
                   SHELL="/bin/bash", VEIL_HOME=str(base / "state"))
        with subprocess.Popen([exe, "dashboard", "--no-open"], cwd=tmp, env=env,
                              stdout=subprocess.PIPE, text=True) as proc:
            page = None
            try:
                url = proc.stdout.readline().strip()
                assert url.startswith("http://127.0.0.1:") and "/#" in url
                page = browser.new_page(viewport={"width":width,"height":height}, color_scheme=theme)
                errors, actions = [], []
                page.on("pageerror", lambda exc: errors.append(str(exc)))

                def permit(route):
                    request = route.request
                    if request.url.split("#")[0].startswith(url.split("#")[0]):
                        if request.method == "GET":
                            return route.continue_()
                        if request.method == "POST" and request.url.endswith("/action"):
                            actions.append(request.post_data_json["name"])
                            if actions[-1] in ("verify", "finish"):
                                return route.continue_()
                    errors.append("Unexpected request")
                    route.abort()

                page.route("**/*", permit)
                page.goto(url)
                expect(page.locator("#live")).to_have_text("Connected")
                assert "#" not in page.url

                def capture(name):
                    assert page.locator("html").evaluate("(e) => e.scrollWidth <= e.clientWidth"), name
                    page.screenshot(path=f"target/screens/{theme}-{width}-{name}.png", full_page=True)
                    assert not errors, errors

                expect(page.locator("#wizardTitle")).to_be_focused()
                capture("welcome")
                page.locator("#next").press("Enter")
                expect(page.locator("#next")).to_have_text("Review")
                expect(page.get_by_role("radio", name="Explore the dashboard", exact=False)).to_be_checked()
                capture("choices")
                page.get_by_role("radio", name="Cursor", exact=False).check()
                page.locator("#next").click()
                expect(page.locator("#next")).to_have_text("Enable for Cursor")
                expect(page.locator("#wizardContent input")).not_to_be_checked()
                capture("review")
                page.locator("#previous").click()
                page.get_by_role("radio", name="Explore the dashboard", exact=False).check()
                page.locator("#next").click()
                page.locator("#next").click()
                expect(page.locator("#overview")).to_be_visible()
                page.reload()
                expect(page.locator("#live")).to_have_text("Connected")
                expect(page.locator("#welcome")).to_be_hidden()
                for name in ("overview","access","setup"):
                    page.locator(f'nav [data-view="{name}"]').click()
                    expect(page.locator("#"+name)).to_be_visible()
                    capture(name)
                page.locator("#shellSetup").click()
                page.locator("#later").click()
                expect(page.locator("#setup")).to_be_visible()
                assert actions == ["verify","finish","finish"]
                assert not errors, errors
                assert settings.read_text() == "{}\n"
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if page:
                    page.close()


with sync_playwright() as playwright:
    browser = playwright.chromium.launch()
    try:
        for size in [(1366, 768), (360, 800)]:
            for theme in ("light", "dark"):
                exercise(browser, Path(sys.argv[1]).resolve(strict=True), *size, theme)
    finally:
        browser.close()
