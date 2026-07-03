import asyncio
from playwright.async_api import async_playwright

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(channel='msedge')
        page = await browser.new_page(viewport={"width": 1280, "height": 900})
        await page.goto("http://127.0.0.1:8080/")
        await page.wait_for_selector("#events-list .timeline-row", timeout=15000)
        # Scroll timeline to the top to show earliest / imported galah events
        await page.evaluate("""
            const el = document.getElementById('events-list');
            if (el) el.scrollTop = 0;
        """)
        await asyncio.sleep(1)
        await page.screenshot(path="../screenshots/app_dashboard_timeline_top.png", full_page=False)
        await browser.close()

if __name__ == "__main__":
    asyncio.run(main())
