"""Actual Chromium desktop and touch-enabled phone-sized workflow checks (optional dev dependency)."""
from pathlib import Path
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from threading import Thread
import json
import os
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = sorted((ROOT / "examples").glob("*.csv"))

def check(page, origin, label, output):
    errors, remote = [], []
    page.on("pageerror", lambda err: errors.append(str(err)))
    def route(r):
        if r.request.url.startswith(origin + "/") or r.request.url.startswith("blob:"):
            r.continue_()
        else:
            remote.append(r.request.url); r.abort()
    page.route("**/*", route)
    page.goto(origin + "/")
    message = page.locator("#message")
    def width():
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), label + ": horizontal overflow"
    def metrics(expected):
        expect(page.locator("#queue article")).to_have_count(10)
        assert page.locator("#metrics .num").all_text_contents() == expected
    width()
    if label == 'Mobile':
        assert page.locator('#files').bounding_box()['width'] >= 260, 'File picker must remain easily usable on phone'
        assert page.locator('#date').bounding_box()['width'] >= 260, 'Date input must remain easily usable on phone'
    page.get_by_role("button", name="Load fictional demo").click()
    expect(message).to_contain_text("10 findings")
    metrics(["10", "1", "10", "0"])
    width()
    page.reload()
    # Real file picker interface: select the exact five fictional CSVs.
    page.locator("#files").set_input_files([str(p) for p in FIXTURES[:1]])
    page.get_by_role("button", name="Analyze files").click()
    expect(message).to_have_class("feedback error")
    page.locator("#files").set_input_files([str(p) for p in FIXTURES])
    page.get_by_role("button", name="Analyze files").click()
    expect(message).to_contain_text("10 findings")
    metrics(["10", "1", "10", "0"])
    critical = page.locator("#queue article").filter(has=page.get_by_role("heading", name="TERMINATED ACTIVE ACCOUNT", exact=True))
    critical.get_by_label("Reviewer ID").fill("REV01")
    critical.get_by_label("Decision").select_option("approve")
    critical.get_by_label("Review reason").fill("Fictional lifecycle reviewed")
    critical.get_by_role("button",name="Save review").click()
    expect(message).to_contain_text("No account change performed")
    expect(critical).to_contain_text("APPROVE")
    expect(critical).to_contain_text("Revision 1")
    metrics(["10", "1", "9", "1"])
    page.locator("#filter").select_option("approve")
    expect(page.locator("#queue article")).to_have_count(1)
    width()
    if label == 'Mobile':
        assert critical.get_by_label('Reviewer ID').bounding_box()['width'] >= 260
        assert critical.get_by_label('Decision').bounding_box()['width'] >= 260
    page.evaluate("window.scrollTo(0,0)")
    if output:
        page.screenshot(path=str(output / ("AccessReview_" + label + ".png")),full_page=True)
    with page.expect_download() as info:
        page.get_by_role("button",name="Download JSON request + audit").click()
    data=json.loads(Path(info.value.path()).read_text(encoding="utf-8"))
    assert data["execution_performed"] is False and len(data["approved_requests"]) == 1 and len(data["audit"]) == 1
    assert data["approved_requests"][0]["request_only"] is True and data["approved_requests"][0]["proposed_action"] == "REQUEST_DISABLE"
    assert data["audit"][0]["reviewer"] == "REV01"
    assert len(data["source_sha256"]) == 5
    assert not errors, errors
    assert not remote, remote
    print(f"{label}: sample, CSV upload, invalid-input rejection, approval, filter, JSON audit/export, zero external requests and no horizontal overflow passed")

if __name__ == "__main__":
    output=Path(os.environ["ACCESSREVIEW_SCREENSHOTS"]) if os.environ.get("ACCESSREVIEW_SCREENSHOTS") else None
    if output: output.mkdir(parents=True,exist_ok=True)
    server=ThreadingHTTPServer(("127.0.0.1",0),partial(SimpleHTTPRequestHandler,directory=str(ROOT / "docs")))
    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        origin=f"http://127.0.0.1:{server.server_port}"
        with sync_playwright() as p:
            b=p.chromium.launch(headless=True)
            for label,options in [
                ("Desktop",{"viewport":{"width":1366,"height":900}}),
                ("Mobile",{"viewport":{"width":390,"height":844},"is_mobile":True,"has_touch":True,"device_scale_factor":1})
            ]:
                context=b.new_context(accept_downloads=True,**options)
                try: check(context.new_page(),origin,label,output)
                finally: context.close()
            b.close()
    finally:
        server.shutdown();server.server_close();thread.join()
