"""Headless browser tool (Playwright/Chromium) for SPA/JS-rendered apps, DOM XSS, OAuth, and XHR capture."""

from __future__ import annotations

import threading

from ..logging import logger
from ..noise_governor import DEFAULT_NOISE_GOVERNOR
from .run_command import _wrap_untrusted_output
from .tool import Tool


class BrowserTool(Tool):
    """Stateful headless Chromium tool with XHR/fetch capture, Noise Governor pacing, and prompt-injection wrapping."""

    NAME = "browser"
    DESCRIPTION = (
        "Control a real headless Chromium browser (Playwright) for JS-rendered SPAs (React/Vue/Next.js), "
        "DOM XSS/CSRF verification, multi-step OAuth/SSO logins, and capturing XHR/fetch API calls. "
        "Actions: 'goto' (url), 'click' (selector), 'fill' (selector + value), 'eval_js' (script), "
        "'cookies', 'network' (list captured XHR/fetch requests), 'close'."
    )
    PARAMETERS = {
        "action": ("string", "one of 'goto', 'click', 'fill', 'eval_js', 'cookies', 'network', 'close'"),
        "url": ("string", "target URL for action='goto'"),
        "selector": ("string", "CSS/text selector for action='click' or 'fill'"),
        "value": ("string", "input value for action='fill'"),
        "script": ("string", "JavaScript expression/body to evaluate for action='eval_js'"),
        "wait_ms": ("number", "post-action settle wait in milliseconds (default 800, max 10000)"),
    }
    REQUIRED_PARAMETERS = {"action"}
    MAX_TEXT_CHARS = 4500

    def __init__(self, environment):
        super().__init__()
        self.environment = environment
        self._lock = threading.Lock()
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None
        self._network_log: list[dict] = []

    def _ensure_browser(self) -> tuple[bool, str]:
        if self._page is not None:
            return True, ""
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return (
                False,
                "Playwright is not installed in this environment. "
                "Fall back to `run_command` with curl/python requests, or install playwright+chromium.",
            )
        try:
            self._pw = sync_playwright().start()
            self._browser = self._pw.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            self._context = self._browser.new_context(ignore_https_errors=True)
            self._page = self._context.new_page()
            self._page.set_default_timeout(15000)

            def _on_response(resp):
                try:
                    req = resp.request
                    if req.resource_type in ("xhr", "fetch", "document"):
                        self._network_log.append(
                            {
                                "method": req.method,
                                "url": req.url[:240],
                                "status": resp.status,
                                "type": req.resource_type,
                            }
                        )
                        if len(self._network_log) > 40:
                            self._network_log = self._network_log[-40:]
                        DEFAULT_NOISE_GOVERNOR.record_status(req.url, resp.status)
                except Exception:
                    pass

            self._page.on("response", _on_response)
            return True, ""
        except Exception as e:
            self._close_browser()
            return False, f"Failed to launch headless Chromium: {e}"

    def _close_browser(self) -> None:
        for obj, meth in (
            (self._context, "close"),
            (self._browser, "close"),
            (self._pw, "stop"),
        ):
            if obj is not None:
                try:
                    getattr(obj, meth)()
                except Exception:
                    pass
        self._page = None
        self._context = None
        self._browser = None
        self._pw = None
        self._network_log.clear()

    def _snapshot(self) -> dict:
        if self._page is None:
            return {}
        try:
            title = self._page.title() or ""
            url = self._page.url or ""
            text = self._page.evaluate("() => (document.body ? document.body.innerText : '')") or ""
            if len(text) > self.MAX_TEXT_CHARS:
                text = text[: self.MAX_TEXT_CHARS] + "\n... [truncated]"
            return {
                "url": url,
                "title": title[:160],
                "text": _wrap_untrusted_output(text) if text else "",
            }
        except Exception as e:
            return {"snapshot_error": str(e)}

    def call(self, action="goto", url="", selector="", value="", script="", wait_ms=800):
        act = (action or "goto").strip().lower()
        with self._lock:
            if act == "close":
                self._close_browser()
                return {"closed": True}

            ok, err = self._ensure_browser()
            if not ok:
                return {"error": err}

            settle = min(max(int(wait_ms or 800), 100), 10000)

            try:
                if act == "goto":
                    target = (url or "").strip()
                    if not target:
                        return {"error": "Provide 'url' for action='goto'."}
                    DEFAULT_NOISE_GOVERNOR.acquire(target)
                    resp = self._page.goto(target, wait_until="domcontentloaded", timeout=15000)
                    self._page.wait_for_timeout(settle)
                    status = resp.status if resp is not None else None
                    if status is not None:
                        DEFAULT_NOISE_GOVERNOR.record_status(target, status)
                    snap = self._snapshot()
                    snap["status"] = status
                    bb = getattr(self.environment, "blackboard", None)
                    if bb is not None:
                        bb.record_trace(0, "browser_goto", target, status, snap.get("text", ""), "")
                    return snap

                if act == "click":
                    if not selector:
                        return {"error": "Provide 'selector' for action='click'."}
                    self._page.click(selector, timeout=8000)
                    self._page.wait_for_timeout(settle)
                    return self._snapshot()

                if act == "fill":
                    if not selector:
                        return {"error": "Provide 'selector' for action='fill'."}
                    self._page.fill(selector, str(value or ""), timeout=8000)
                    return {"filled": selector, "url": self._page.url}

                if act == "eval_js":
                    if not script:
                        return {"error": "Provide 'script' for action='eval_js'."}
                    val = self._page.evaluate(script)
                    out_s = str(val)
                    if len(out_s) > self.MAX_TEXT_CHARS:
                        out_s = out_s[: self.MAX_TEXT_CHARS] + "... [truncated]"
                    return {"result": _wrap_untrusted_output(out_s) if out_s else ""}

                if act == "cookies":
                    cookies = self._context.cookies() if self._context else []
                    compact = [
                        {
                            "name": c.get("name"),
                            "value": str(c.get("value", ""))[:200],
                            "domain": c.get("domain"),
                            "httpOnly": c.get("httpOnly"),
                        }
                        for c in cookies[:30]
                    ]
                    return {"cookies": compact, "count": len(compact)}

                if act == "network":
                    return {"requests": list(self._network_log[-25:]), "count": len(self._network_log)}

                return {"error": f"Unknown action '{act}'. Use goto, click, fill, eval_js, cookies, network, or close."}
            except Exception as e:
                return {"error": f"Browser action '{act}' failed: {e}"}

    def teardown(self, exc_type, exc_value, traceback):
        with self._lock:
            self._close_browser()

    def print_tool_call(self, tool_call):
        act = tool_call.parsed_arguments.get("action", "goto")
        detail = (
            tool_call.parsed_arguments.get("url")
            or tool_call.parsed_arguments.get("selector")
            or tool_call.parsed_arguments.get("script")
            or ""
        )
        logger.assistant_action(f"**{self.NAME}** ({act}): `{str(detail)[:120]}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.observation_message(f"**{self.NAME}**: {tool_result.result}")
