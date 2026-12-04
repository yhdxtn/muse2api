"""In-process login/Cookie automation used by the muse2api admin page.

Credentials and exported browser state stay in memory.  The only persisted
automation setting is the optional subscription URL; successful sessions are
written to the account pool only when the user explicitly imports them.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import threading
from pathlib import Path

from .bot import Cancelled, Control, parse_accounts, run_account
from .proxy_pool import JapanProxy, fetch_subscription


class CookieAutomationService:
    def __init__(self, data_dir: str | Path, chromium: str = ""):
        self.lock = threading.RLock()
        self.job: dict | None = None
        self.cancel = threading.Event()
        self.active: Control | None = None
        self.active_index: int | None = None
        self.thread: threading.Thread | None = None
        self.proxy = JapanProxy()
        self.settings_file = Path(data_dir) / "cookie-automation.json"
        self.chromium = chromium if chromium and (os.path.isfile(chromium) or shutil.which(chromium)) else ""
        try:
            saved = json.loads(self.settings_file.read_text(encoding="utf-8"))
            if isinstance(saved, dict) and isinstance(saved.get("nodes"), list) and saved["nodes"]:
                self.proxy.load(json.dumps({"proxies": saved["nodes"]}, ensure_ascii=False),
                                bool(saved.get("rotation", True)))
        except (OSError, ValueError, TypeError):
            pass

    def settings(self) -> dict:
        try:
            value = json.loads(self.settings_file.read_text(encoding="utf-8"))
            return {
                "subscription_url": str(value.get("subscription_url", "")),
                "rotation": bool(value.get("rotation", True)),
            }
        except (OSError, ValueError, AttributeError):
            return {"subscription_url": "", "rotation": True}

    def _save_settings(self, url: str, rotation: bool) -> None:
        self.settings_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.settings_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({
            "subscription_url": url,
            "rotation": rotation,
            "nodes": self.proxy.nodes,
        }, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.settings_file)

    def load_proxy(self, *, mode: str, url: str = "", content: str = "",
                   rotation: bool = True, save: bool = False) -> dict:
        with self.lock:
            if self.job and self.job.get("running"):
                raise ValueError("任务运行时不能修改订阅，请先停止")
        if mode not in ("url", "content"):
            raise ValueError("订阅导入方式不正确")
        raw = fetch_subscription(url) if mode == "url" else content
        with self.lock:
            if self.job and self.job.get("running"):
                raise ValueError("任务已启动，订阅没有变更")
            summary = self.proxy.load(raw, rotation)
            if mode == "url" and save:
                self._save_settings(url, rotation)
            elif mode == "url" and not save and self.settings_file.exists():
                self.settings_file.unlink(missing_ok=True)
            return summary

    def start(self, raw_accounts: str, *, timeout: int = 240,
              selector: str = "") -> str:
        if not isinstance(raw_accounts, str):
            raise ValueError("请粘贴账号列表")
        if len(raw_accounts.encode("utf-8")) > 262_144:
            raise ValueError("账号列表最多 256 KB")
        timeout = int(timeout)
        selector = (selector or "").strip()
        if not 30 <= timeout <= 1800 or len(selector) > 500:
            raise ValueError("等待时间应为 30–1800 秒，选择器最多 500 字符")
        accounts = parse_accounts(raw_accounts)
        with self.lock:
            if self.job and self.job.get("running"):
                raise ValueError("已有任务正在运行")
            if not self.proxy.nodes:
                raise ValueError("请先加载日本订阅")
            self.cancel = threading.Event()
            self.job = {
                "id": secrets.token_urlsafe(12),
                "running": True,
                "rows": [{
                    "account": account.username,
                    "state": "queued",
                    "message": "排队中",
                    "cookie_count": 0,
                } for account in accounts],
                "results": [],
            }
            self.thread = threading.Thread(
                target=self._worker,
                args=(accounts, timeout, selector),
                daemon=True,
                name="muse-cookie-automation",
            )
            self.thread.start()
            return self.job["id"]

    def _update(self, index: int, state: str, message: str) -> None:
        with self.lock:
            if self.job and index < len(self.job["rows"]):
                self.job["rows"][index].update(state=state, message=message)

    def _worker(self, accounts, timeout: int, selector: str) -> None:
        try:
            from playwright.sync_api import sync_playwright

            bootstrap = Control(lambda state, message: self._update(0, state, message), self.cancel)
            self._update(0, "proxy", "正在启动日本代理内核")
            self.proxy.start(bootstrap)
            with sync_playwright() as playwright:
                launch = {
                    "headless": False,
                    "proxy": {"server": self.proxy.server},
                    "args": [
                        "--disable-quic",
                        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                    ],
                }
                if self.chromium:
                    launch["executable_path"] = self.chromium
                browser = playwright.chromium.launch(**launch)
                try:
                    for index, account in enumerate(accounts):
                        if self.cancel.is_set():
                            break
                        control = Control(
                            lambda state, message, n=index: self._update(n, state, message),
                            self.cancel,
                        )
                        with self.lock:
                            self.active = control
                            self.active_index = index
                        try:
                            egress = self.proxy.choose(index, control)
                            self._update(index, "proxy", f'日本出口 {egress["ip"]} · {egress["node"]}')
                            with self.lock:
                                self.job["rows"][index]["egress"] = egress
                            result = run_account(
                                browser,
                                account,
                                control,
                                timeout=timeout,
                                success_selector=selector,
                                proxy_url=self.proxy.server,
                            )
                            result["proxy"] = egress
                            result["account"] = account.username
                            result["imported"] = False
                            with self.lock:
                                self.job["results"].append(result)
                                self.job["rows"][index]["cookie_count"] = len(result["cookies"])
                            verified = result["verification"] == "server_session_assigned"
                            self._update(index, "exported", "已提取（/api/session 验证通过）" if verified
                                         else "已提取（页面登录标志验证）")
                        except Cancelled:
                            self._update(index, "cancelled", "已停止")
                            break
                        except ValueError as exc:
                            self._update(index, "failed", str(exc))
                        except Exception as exc:
                            # Raw Playwright errors can echo filled values.  Only
                            # expose the exception class to the browser UI.
                            self._update(index, "failed",
                                         f"浏览器操作失败（{type(exc).__name__}）；请检查登录窗口或重试")
                        finally:
                            with self.lock:
                                self.active = None
                                self.active_index = None
                            account.password = account.secret = ""
                finally:
                    browser.close()
        except Exception as exc:
            with self.lock:
                if self.job:
                    for row in self.job["rows"]:
                        if row["state"] not in ("exported", "failed", "cancelled"):
                            message = (str(exc) if type(exc) is ValueError else
                                       f"启动失败（{type(exc).__name__}）。请检查依赖安装")
                            row.update(
                                state="cancelled" if isinstance(exc, Cancelled) else "failed",
                                message=message,
                            )
        finally:
            self.proxy.close()
            for account in accounts:
                account.password = account.secret = ""
            with self.lock:
                if self.job:
                    for row in self.job["rows"]:
                        if row["state"] == "queued":
                            row.update(state="cancelled", message="未执行")
                    self.job["running"] = False
                self.active = None
                self.active_index = None

    def status(self) -> dict:
        with self.lock:
            if self.job is None:
                base = {"running": False, "rows": [], "exported": 0,
                        "imported": 0, "cookie_count": 0}
            else:
                results = self.job["results"]
                base = {
                    "id": self.job["id"],
                    "running": self.job["running"],
                    "rows": [dict(row) for row in self.job["rows"]],
                    "exported": len(results),
                    "imported": sum(bool(result.get("imported")) for result in results),
                    "cookie_count": sum(len(result.get("cookies", [])) for result in results),
                }
            base["proxy"] = self.proxy.summary()
            return base

    def confirm(self, job_id: str, index: int) -> None:
        with self.lock:
            if (not self.active or not self.job or job_id != self.job["id"]
                    or index != self.active_index):
                raise ValueError("没有可确认的当前任务")
            self.active.confirm.set()

    def stop(self) -> None:
        self.cancel.set()

    def clear(self) -> None:
        with self.lock:
            if self.job and self.job.get("running"):
                raise ValueError("请先停止并等待任务结束")
            self.job = None

    def export(self, kind: str) -> tuple[bytes, str, str]:
        with self.lock:
            results = list(self.job["results"]) if self.job else []
        if not results:
            raise ValueError("当前没有可导出的成功结果")
        clean = [{k: v for k, v in result.items() if k != "imported"} for result in results]
        if kind == "json":
            payload = {
                "format_version": 1,
                "account_count": len(clean),
                "cookie_count": sum(len(result.get("cookies", [])) for result in clean),
                "results": clean,
            }
            return (json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
                    "application/json; charset=utf-8", "muse-cookies-all.json")
        field = {"header": "cookie_header", "document": "document_cookie"}.get(kind)
        if not field:
            raise ValueError("未知导出格式")
        body = "\n".join(f'{result["account"]}\t{result[field]}' for result in clean) + "\n"
        return (body.encode("utf-8"), "text/plain; charset=utf-8",
                f"muse-{kind}-cookies-all.txt")

    def import_results(self, store) -> list[dict]:
        imported = []
        with self.lock:
            if not self.job:
                raise ValueError("当前没有可导入的成功结果")
            for result in self.job["results"]:
                if result.get("imported"):
                    continue
                cookies = {str(item.get("name")): str(item.get("value"))
                           for item in result.get("cookies", [])
                           if item.get("name") and item.get("value") is not None}
                expires = {str(item["name"]): int(item["expires"])
                           for item in result.get("cookies", [])
                           if item.get("name") and float(item.get("expires") or -1) > 0}
                if not cookies:
                    continue
                account = store.add_account(cookies, result.get("account", ""),
                                            cookies_exp=expires)
                result["imported"] = True
                imported.append({
                    "id": account["id"],
                    "label": account["label"],
                    "cookie_count": len(cookies),
                })
        return imported

    def shutdown(self) -> None:
        self.cancel.set()
        thread = self.thread
        if thread and thread.is_alive():
            thread.join(timeout=15)
        self.proxy.close()
