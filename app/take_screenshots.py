"""使用 Playwright 对可视化演示系统进行截图。"""
import time
import sys
from playwright.sync_api import sync_playwright

BASE_URL = "http://127.0.0.1:8080"
OUTPUT_DIR = "../screenshots"


def screenshot(page, name):
    path = f"{OUTPUT_DIR}/{name}.png"
    page.screenshot(path=path, full_page=True)
    print(f"Saved {path}")


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(BASE_URL)
        page.wait_for_load_state("networkidle")
        time.sleep(1)
        screenshot(page, "01_dashboard")

        # 运行 AI 攻击者剧本
        page.click("button:has-text('AI 攻击者剧本')")
        time.sleep(4)
        screenshot(page, "02_dashboard_after_simulation")

        # 流水线
        page.click("button[data-tab='pipeline']")
        time.sleep(0.5)
        screenshot(page, "03_pipeline")

        # 终端
        page.click("button[data-tab='terminal']")
        time.sleep(0.5)
        input_box = page.locator("#terminal-input")
        for cmd in ["whoami", "ls", "cat /etc/passwd", "sudo -l"]:
            input_box.fill(cmd)
            input_box.press("Enter")
            time.sleep(0.8)
        screenshot(page, "04_terminal")

        # 状态一致性
        page.click("button[data-tab='state']")
        time.sleep(0.5)
        screenshot(page, "05_state")

        # 知识图谱
        page.click("button[data-tab='graph']")
        time.sleep(2)
        screenshot(page, "06_graph")

        # 报告
        page.click("button[data-tab='report']")
        time.sleep(0.5)
        page.click("button:has-text('生成防御报告')")
        time.sleep(1)
        screenshot(page, "07_report")

        browser.close()


if __name__ == "__main__":
    main()
