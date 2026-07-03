"""前端 UI 测试（Playwright）。

默认使用系统已安装的 Edge 浏览器（channel='msedge'），避免重复下载 Chromium。
测试启动 Flask 应用到随机端口，然后验证关键页面元素存在。
"""
import os
import socket
import threading
import time

import pytest


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def live_server():
    """启动真实 Flask 服务，返回 base URL。"""
    from app import app
    port = _free_port()
    app.config["TESTING"] = True

    def run():
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{port}"
    # 等待服务就绪
    for _ in range(50):
        try:
            import urllib.request
            with urllib.request.urlopen(url, timeout=1) as _:
                break
        except Exception:
            time.sleep(0.1)
    yield url


@pytest.fixture(scope="module")
def browser_context():
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    browser = p.chromium.launch(channel="msedge", headless=True)
    context = browser.new_context(viewport={"width": 1280, "height": 800})
    yield context
    context.close()
    browser.close()
    p.stop()


@pytest.mark.skipif(os.environ.get("SKIP_FRONTEND") == "1", reason="SKIP_FRONTEND set")
def test_dashboard_loads(live_server, browser_context):
    page = browser_context.new_page()
    page.goto(live_server)
    page.wait_for_selector("text=AADTH 智能蜜罐演示系统", timeout=10000)
    assert page.locator("#stat-events").is_visible()
    assert page.locator("#stat-sessions").is_visible()
    assert page.locator("#events-list").is_visible()
    page.close()


@pytest.mark.skipif(os.environ.get("SKIP_FRONTEND") == "1", reason="SKIP_FRONTEND set")
def test_graph_tab_opens(live_server, browser_context):
    page = browser_context.new_page()
    page.goto(live_server)
    page.click("button[data-tab='graph']")
    page.wait_for_selector("#ttp-graph canvas", timeout=10000)
    assert page.locator("#ttp-graph canvas").is_visible()
    page.close()


@pytest.mark.skipif(os.environ.get("SKIP_FRONTEND") == "1", reason="SKIP_FRONTEND set")
def test_no_console_errors_on_navigation(live_server, browser_context):
    page = browser_context.new_page()
    errors = []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.goto(live_server)
    page.click("button[data-tab='graph']")
    page.click("button[data-tab='report']")
    page.click("button[data-tab='benchmark']")
    page.wait_for_timeout(500)
    assert not errors, f"JS errors: {errors}"
    page.close()
