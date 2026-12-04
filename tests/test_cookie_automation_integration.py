"""Static and in-memory checks for the integrated Cookie automation page."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from cookie_automation.service import CookieAutomationService


ROOT = Path(__file__).resolve().parents[1]


def test_admin_page_contains_sidebar_and_workflow():
    html = (ROOT / "admin.html").read_text(encoding="utf-8")
    assert "{id:'auto-cookie'" in html
    assert 'id="tab-auto-cookie"' in html
    assert "/admin/cookie-automation/start" in html
    assert "/admin/cookie-automation/export" in html
    assert "/admin/cookie-automation/import" in html
    assert "导入成功账号到账号池" in html
    assert "每个账号轮换日本节点" in html


def test_admin_inline_javascript_parses():
    node = shutil.which("node")
    if not node:
        return
    html = (ROOT / "admin.html").read_text(encoding="utf-8")
    inline = "\n".join(re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html, re.S))
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "admin-inline.js"
        path.write_text(inline, encoding="utf-8")
        subprocess.run([node, "--check", str(path)], check=True)


class _Store:
    def __init__(self):
        self.added = []

    def add_account(self, cookies, label, cookies_exp=None):
        item = {"id": f"acc-{len(self.added) + 1}", "label": label,
                "cookies": cookies, "cookies_exp": cookies_exp or {}}
        self.added.append(item)
        return item


def _result():
    return {
        "account": "fixture@example.test",
        "verification": "login_marker_after_reload",
        "cookie_header": "hatch_sess=session-value; theme=dark",
        "document_cookie": "theme=dark",
        "cookies": [
            {"name": "hatch_sess", "value": "session-value", "expires": 2_000_000_000},
            {"name": "theme", "value": "dark", "expires": -1},
        ],
        "imported": False,
    }


def test_results_export_and_explicit_import_are_consistent(tmp_path):
    service = CookieAutomationService(tmp_path)
    service.job = {
        "id": "fixture-job",
        "running": False,
        "rows": [{"account": "fixture@example.test", "state": "exported",
                  "message": "已导出", "cookie_count": 2}],
        "results": [_result()],
    }
    status = service.status()
    assert status["exported"] == 1
    assert status["cookie_count"] == 2
    assert "results" not in status

    body, media_type, filename = service.export("json")
    exported = json.loads(body)
    assert media_type.startswith("application/json")
    assert filename == "muse-cookies-all.json"
    assert exported["account_count"] == 1
    assert exported["cookie_count"] == 2
    assert exported["results"][0]["cookies"][0]["name"] == "hatch_sess"
    assert "imported" not in exported["results"][0]

    store = _Store()
    imported = service.import_results(store)
    assert len(imported) == 1
    assert store.added[0]["cookies"]["hatch_sess"] == "session-value"
    assert store.added[0]["cookies_exp"] == {"hatch_sess": 2_000_000_000}
    assert service.import_results(store) == []
    assert service.status()["imported"] == 1


def test_saved_subscription_setting_can_be_removed(tmp_path):
    service = CookieAutomationService(tmp_path)
    service._save_settings("https://subscription.invalid/token", False)
    assert service.settings()["rotation"] is False
    assert service.settings()["subscription_url"].startswith("https://")
    service.settings_file.unlink()
    assert service.settings() == {"subscription_url": "", "rotation": True}


def test_saved_japan_nodes_restore_without_refetch(tmp_path):
    service = CookieAutomationService(tmp_path)
    content = json.dumps({"proxies": [
        {"name": "Japan Tokyo", "type": "socks5", "server": "127.0.0.1", "port": 1080},
    ]})
    with patch("cookie_automation.service.fetch_subscription", return_value=content) as fetch:
        service.load_proxy(mode="url", url="https://subscription.invalid/token", rotation=False, save=True)
    assert fetch.call_count == 1

    with patch("cookie_automation.service.fetch_subscription", side_effect=AssertionError("refetched")):
        restored = CookieAutomationService(tmp_path)
    assert restored.settings()["subscription_url"] == "https://subscription.invalid/token"
    assert restored.status()["proxy"]["count"] == 1
    assert restored.status()["proxy"]["rotation"] is False
