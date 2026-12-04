"""Local-only, isolated browser sessions. No account data is persisted."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import threading
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

TARGET = "https://muse.ai/"


@dataclass(repr=False)
class Account:
    username: str
    password: str
    secret: str


def normalize_secret(value: str) -> str:
    # Accept the familiar 2fa.live token URL as input, but derive every code
    # locally; this tool never contacts that host.
    value = value.replace("https\\://", "https://").replace("http\\://", "http://")
    if value.lower().startswith("otpauth://"):
        parsed = urlparse(value)
        query = parse_qs(parsed.query)
        if (parsed.netloc != "totp" or query.get("algorithm", ["SHA1"])[0].upper() != "SHA1"
                or query.get("digits", ["6"])[0] != "6" or query.get("period", ["30"])[0] != "30"):
            raise ValueError("仅支持 SHA1、6 位、30 秒的 TOTP")
        value = query.get("secret", [""])[0]
    elif value.lower().startswith(("https://", "http://")):
        parsed = urlparse(value)
        if parsed.hostname not in ("2fa.live", "www.2fa.live") or not parsed.path.startswith("/tok/"):
            raise ValueError("只接受 Base32、otpauth:// 或 2fa.live /tok/ 密钥链接")
        value = parsed.path.removeprefix("/tok/").split("/", 1)[0]
    value = re.sub(r"\s+", "", value).upper().rstrip("=")
    if not value or not re.fullmatch(r"[A-Z2-7]+", value):
        raise ValueError("2FA 密钥不是有效的 Base32")
    try:
        decoded = base64.b32decode(value + "=" * (-len(value) % 8))
    except Exception:
        raise ValueError("2FA 密钥不是有效的 Base32") from None
    if len(decoded) < 10:
        raise ValueError("2FA 密钥过短")
    return value


def totp(secret: str, now: float | None = None, digits: int = 6) -> str:
    secret = normalize_secret(secret)
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int(time.time() if now is None else now) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff
    return str(number % (10 ** digits)).zfill(digits)


def parse_accounts(raw: str) -> list[Account]:
    result = []
    for number, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        delimiter = next((d for d in ("\t", "----", "|") if d in line), None)
        if not delimiter or line.count(delimiter) != 2:
            raise ValueError(f"第 {number} 行：请使用两个相同分隔符，格式为 账号----密码----2FA密钥")
        username, password, secret = line.split(delimiter)
        username, secret = username.strip(), secret.strip()
        if not username or not password:
            raise ValueError(f"第 {number} 行：账号或密码为空")
        try:
            secret = normalize_secret(secret)
        except ValueError as exc:
            raise ValueError(f"第 {number} 行：{exc}") from None
        result.append(Account(username, password, secret))
    if not 1 <= len(result) <= 100:
        raise ValueError("一次请输入 1–100 个账号")
    return result


class Cancelled(Exception):
    pass


class Control:
    def __init__(self, on_status, cancel: threading.Event):
        self.on_status = on_status
        self.cancel = cancel
        self.confirm = threading.Event()

    def check(self):
        if self.cancel.is_set():
            raise Cancelled()

    def status(self, state: str, message: str):
        self.check()
        self.on_status(state, message)

    def sleep(self, seconds: float):
        if self.cancel.wait(seconds):
            raise Cancelled()


def first_visible(*locators):
    for locator in locators:
        for index in range(min(locator.count(), 20)):
            item = locator.nth(index)
            if item.is_visible():
                return item
    return None


def login_controls(page):
    user = first_visible(
        page.get_by_role("textbox", name=re.compile(r"手机号或邮箱|手机号码或邮箱|Mobile number or email|Email address", re.I)),
        page.locator('input[type="email"], input[autocomplete~="username"], input[autocomplete*="username"], input[name="username"], input[placeholder*="手机号或邮箱"], input[placeholder*="Mobile number or email"]'),
    )
    password = first_visible(
        page.get_by_role("textbox", name=re.compile(r"^密码$|password", re.I)),
        page.locator('input[type="password"], input[autocomplete="current-password"], input[name*="password" i], input[placeholder*="密码"], input[placeholder*="Password" i]'),
    )
    return user, password


def password_mode_control(page):
    """Find an explicit password-login choice, without matching generic text."""
    pattern = re.compile(
        r"^(使用密码登录|密码登录|通过密码登录|使用密码|改用密码|改为使用密码|"
        r"使用密码继续|使用密码验证|用密码登录|"
        r"Use password|Use password instead|Continue with password|"
        r"Log in with password|Sign in with password|Password login)$", re.I)
    return first_visible(
        *(page.get_by_role(role, name=pattern) for role in ("button", "link")),
        page.locator('button:visible, a:visible, [role="button"]:visible').filter(has_text=pattern),
        page.get_by_text(pattern),
    )


def login_entry_control(page):
    """Find the page's explicit sign-in entry, not the form's Continue action."""
    pattern = re.compile(r"^(登录|Log in|Sign in)$", re.I)
    return first_visible(*(page.get_by_role(role, name=pattern)
                           for role in ("button", "link")))


def logged_in_evidence(page, selector: str):
    if selector:
        return first_visible(page.locator(selector)) is not None
    # Authenticated Muse chat builds do not always expose a visible logout
    # control. The chat page title survives reload and is therefore usable as
    # the same two-pass evidence check below.
    try:
        if re.search(r"^(Chat|聊天)\s*[—-]\s*Muse$", page.title().strip(), re.I):
            return True
    except Exception:
        pass
    # Intentionally conservative: disappearing login fields or HTTP 200 is NOT proof.
    pattern = re.compile(r"^(退出登录|登出|Log\s*out|Sign\s*out)$", re.I)
    return first_visible(*(page.get_by_role(role, name=pattern)
                           for role in ("button", "link", "menuitem"))) is not None


def first_two_factor_method(page):
    """Return the first visible 2FA method selector on Muse's choice step."""
    return first_visible(
        page.get_by_role("radio"),
        page.locator('input[type="radio"]:visible'),
        page.locator('[role="radio"]:visible'),
    )


def ensure_input_value(locator, value: str, control, label: str, delay: int):
    """Type only when needed, then verify React kept the complete value."""
    for attempt in range(3):
        control.check()
        try:
            current = locator.input_value(timeout=3000)
        except Exception:
            current = ""
        if current == value:
            return
        control.status(label, f"{label}输入框为空或不完整，正在逐字输入（第 {attempt + 1} 次）")
        locator.click(timeout=6000)
        locator.fill("")
        locator.press_sequentially(value, delay=delay + attempt * 35)
        control.sleep(.8)
        try:
            if locator.input_value(timeout=3000) == value:
                return
        except Exception:
            pass
    raise ValueError(f"{label}输入未完整保留，稍后自动重试")


def safe_page_hint(page, username: str) -> str:
    """Expose only visible form metadata; never return input values or query tokens."""
    try:
        fields = page.locator("input:visible, button:visible").evaluate_all(
            "els => els.slice(0, 12).map(e => e.tagName === 'INPUT' "
            "? ['input', e.type, e.getAttribute('autocomplete'), e.placeholder, e.name, e.value ? 'filled' : 'empty'].filter(Boolean).join(':') "
            ": ['button', (e.innerText || '').trim().slice(0, 45), e.disabled ? 'disabled' : 'enabled'].filter(Boolean).join(':'))"
        )
        fields = [str(x).replace(username, "[account]") if username else str(x) for x in fields]
        host = urlparse(page.url).hostname or "page"
        visible = page.locator("body").inner_text(timeout=1500).strip()
        if username:
            visible = re.sub(re.escape(username), "[account]", visible, flags=re.I)
        visible = re.sub(r"[A-Za-z0-9_+/=-]{32,}", "[redacted]", visible)
        visible = re.sub(r"\s+", " ", visible)[:240]
        alerts = page.locator('[role="alert"], [aria-live="assertive"]').evaluate_all(
            "els => els.map(e => (e.innerText || '').trim()).filter(Boolean).slice(0,4)"
        )
        alerts = [(str(x).replace(username, "[account]") if username else str(x))[:100] for x in alerts]
        return f"页面 {host}；控件：{', '.join(fields[:8]) or '无可见输入框/按钮'}；提示：{'; '.join(alerts) or visible or '无文字'}"[:700]
    except Exception:
        return "页面仍在加载或需要额外操作"


def submit(page, control=None, username=""):
    # On Muse's combined landing page the header has one or more "登录"
    # buttons while the actual form submit is "继续".  Prefer the form-step
    # actions so we do not click the header entry again after filling email.
    primary = re.compile(
        r"^(继续|下一步|验证|确认|Continue|Next|Verify|Submit)(\s.*)?$", re.I)
    fallback = re.compile(r"^(登录|Log in|Sign in)(\s.*)?$", re.I)
    button = first_visible(
        page.locator("form").get_by_role("button", name=primary),
        page.get_by_role("button", name=primary),
        page.locator("form").get_by_role("button", name=fallback),
        page.get_by_role("button", name=fallback),
    )
    if not button:
        raise ValueError("未找到提交按钮；请在 Chromium 中继续操作")
    if control:
        for _ in range(60):
            control.check()
            if button.is_enabled():
                break
            control.status("waiting", f"输入已保留，等待网站自然启用提交按钮；{safe_page_hint(page, username)}")
            control.sleep(.5)
        if not button.is_enabled():
            raise ValueError("提交按钮等待 30 秒后仍未启用；将检查输入框并重试")
    button.click(timeout=6000)


def verify_muse_session(context, target_url):
    """Check the authoritative session via the browser's same cookies and proxy."""
    if urlparse(target_url).hostname != "muse.ai":
        return None
    response = None
    try:
        response = context.request.get(
            "https://muse.ai/api/session", timeout=15000, max_redirects=0,
            headers={"Accept": "application/json", "Referer": target_url},
        )
        if response.status != 200:
            raise ValueError(f"会话检查 /api/session 返回 HTTP {response.status}，尚未导出")
        try:
            data = response.json()
        except Exception:
            raise ValueError("会话检查未返回 JSON，尚未确认登录") from None
        if not isinstance(data, dict) or not data:
            raise ValueError("会话检查未返回有效会话，等待登录完成后再提取")
        # Muse deployments expose slightly different session shapes.  A
        # non-empty JSON session is authoritative; `status=assigned` is the
        # strongest signal but is not required for cookie extraction.
        return {"endpoint": "https://muse.ai/api/session", "http_status": 200,
                "status": data.get("status", "ok")}
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"会话检查暂时失败（{type(exc).__name__}）；保留登录窗口等待重试") from None
    finally:
        if response is not None:
            response.dispose()


def export_cookies(context, page, target_url, verification):
    host = urlparse(target_url).hostname
    current_host = urlparse(page.url).hostname or ""
    if current_host != host and not current_host.endswith("." + host):
        raise ValueError("当前不在目标站点，不能导出")
    session_check = verify_muse_session(context, target_url)
    if session_check:
        verification = "server_session_assigned"
    cookies = [c for c in context.cookies()
               if c["domain"].lstrip(".") == host or c["domain"].lstrip(".").endswith("." + host)]
    # Match the extension's chrome.cookies.getAll({url:'/api/session'}),
    # including any /api-scoped cookies and the HttpOnly login session.
    cookie_url = "https://muse.ai/api/session" if host == "muse.ai" else target_url
    applicable = context.cookies([cookie_url])
    applicable = [c for c in applicable if c in cookies]
    return {
        "target": target_url,
        "page_url": page.url,
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verification": verification,
        "session_check": session_check,
        "document_cookie": page.evaluate("document.cookie"),
        "cookie_header": "; ".join(f'{c["name"]}={c["value"]}' for c in applicable),
        "cookies": cookies,
    }


def run_account(browser, account, control, *, timeout=240, success_selector="", target_url=TARGET, proxy_url=""):
    context = browser.new_context(locale="zh-CN", proxy={"server": proxy_url} if proxy_url else None)
    try:
        page = context.new_page()
        page.set_default_timeout(6000)
        control.status("opening", "正在打开登录页")
        page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
        if success_selector:
            page.locator(success_selector).count()  # Fail early for invalid CSS.
        deadline = time.monotonic() + timeout
        user_sent = password_sent = otp_sent = password_mode_selected = login_entry_selected = method_selected = False
        confirmed_wait = False
        while time.monotonic() < deadline:
            control.check()
            if page.is_closed():
                raise ValueError("登录窗口已关闭")
            try:
                user_input, password_input = login_controls(page)
                # Muse may rebuild or reset a form after an asynchronous auth
                # transition. If a field that was already submitted comes back
                # empty/incomplete, roll that step back so it is verified and
                # typed again instead of trusting stale state flags.
                if user_input and user_sent:
                    try:
                        if user_input.input_value(timeout=2000) != account.username:
                            user_sent = password_sent = otp_sent = method_selected = False
                            password_mode_selected = False
                    except Exception:
                        user_sent = False
                if password_input and password_sent:
                    try:
                        if password_input.input_value(timeout=2000) != account.password:
                            password_sent = otp_sent = method_selected = False
                    except Exception:
                        password_sent = False
                if logged_in_evidence(page, success_selector) and not user_input and not password_input:
                    control.status("checking", "检测到登录标志，刷新检查会话是否保持")
                    page.reload(wait_until="domcontentloaded", timeout=30000)
                    for _ in range(15):
                        control.check()
                        user_input, password_input = login_controls(page)
                        if logged_in_evidence(page, success_selector) and not user_input and not password_input:
                            return export_cookies(context, page, target_url, "login_marker_after_reload")
                        control.sleep(.5)
                    control.status("waiting", "刷新后未确认登录状态；请完成登录后点“确认登录并导出”")
                    confirmed_wait = True
                if control.confirm.is_set():
                    control.confirm.clear()
                    if user_input or password_input:
                        control.status("waiting", "仍检测到登录输入框，请完成登录后再确认")
                    else:
                        return export_cookies(context, page, target_url, "user_confirmed_not_server_verified")
                # Muse can land on its combined sign-in/create-account screen.
                # Choose the explicit sign-in entry before filling the email so
                # the account proceeds through its password form.
                if user_input and not login_entry_selected:
                    entry = login_entry_control(page)
                    if entry:
                        control.status("login_mode", "选择登录入口")
                        entry.click(timeout=6000)
                        login_entry_selected = True
                        control.sleep(.6)
                        continue
                # Prefer the site's explicit password flow before submitting an
                # email-only/one-time-code route. Some Muse login screens show
                # this switch before the account field; others reveal it after.
                if not password_mode_selected and not password_sent:
                    switch = password_mode_control(page)
                    if switch:
                        control.status("password_mode", "选择密码登录")
                        switch.click(timeout=6000)
                        password_mode_selected = True
                        control.sleep(.6)
                        continue
                if user_input and not user_sent:
                    ensure_input_value(user_input, account.username, control, "username", 90)
                    user_input.press("Tab")
                    control.sleep(.8)
                    submit(page, control, account.username)
                    user_sent = True
                    control.sleep(.8)
                    continue
                if password_input and not password_sent:
                    ensure_input_value(password_input, account.password, control, "password", 110)
                    password_input.press("Tab")
                    control.sleep(.8)
                    submit(page, control, account.username)
                    password_sent = True
                    control.sleep(.8)
                    continue
                if user_sent and not password_sent and not password_input and not password_mode_selected:
                    switch = password_mode_control(page)
                    if switch:
                        switch.click()
                        password_mode_selected = True
                        control.sleep(.8)
                        continue
                if password_sent and not method_selected:
                    method = first_two_factor_method(page)
                    if method:
                        control.status("totp", "选择第一个 2FA 验证方式")
                        try:
                            control.sleep(.5)
                            method.click(timeout=6000)
                            next_button = first_visible(page.get_by_role("button", name=re.compile(
                                r"^(下一步|继续|Next|Continue)(\s.*)?$", re.I)))
                            if not next_button:
                                raise ValueError("选择验证方式后未找到下一步按钮")
                            for _ in range(20):
                                control.check()
                                if next_button.is_enabled():
                                    break
                                control.status("totp", "已选择第一个 2FA 方式，等待下一步按钮")
                                control.sleep(.25)
                            if not next_button.is_enabled():
                                raise ValueError("选择验证方式后下一步按钮仍不可用")
                            control.status("totp", "已选择第一个 2FA 方式，正在进入验证码页面")
                            control.sleep(.5)
                            next_button.click(timeout=6000)
                        except ValueError:
                            raise
                        except Exception as exc:
                            raise ValueError(f"选择第一个 2FA 方式失败（{type(exc).__name__}）") from None
                        method_selected = True
                        control.sleep(.8)
                        continue
                if password_sent and not otp_sent:
                    otp = first_visible(
                        page.get_by_role("textbox", name=re.compile(r"验证码|安全码|verification code|security code|authentication code|6.digit", re.I)),
                        page.locator('input[autocomplete="one-time-code"]'),
                    )
                    split = page.locator('input[maxlength="1"]:visible')
                    if otp or split.count() == 6:
                        control.status("totp", "正在本机生成并提交 2FA 验证码")
                        remaining = 30 - time.time() % 30
                        if remaining < 5:
                            control.sleep(remaining + .2)
                        code = totp(account.secret)
                        if split.count() == 6:
                            for i in range(6):
                                split.nth(i).fill(code[i])
                                control.sleep(.1)
                        else:
                            otp.click()
                            otp.fill("")
                            otp.press_sequentially(code, delay=120)
                        # Some six-box UIs submit automatically; only click if still present.
                        control.sleep(.25)
                        if first_visible(page.get_by_role("button", name=re.compile(r"^(下一步|继续|验证|确认|Next|Continue|Verify|Submit)$", re.I))):
                            submit(page, control, account.username)
                        otp_sent = True
                        control.sleep(1)
                        continue
                if not confirmed_wait:
                    hint = safe_page_hint(page, account.username)
                    control.status("waiting", f"{hint}。如遇人机验证，请在 Chromium 中自行处理；完成登录后可确认导出")
                    confirmed_wait = True
            except ValueError as exc:
                control.status("waiting", str(exc))
                confirmed_wait = True
            except Exception as exc:
                # Muse replaces React controls while moving between auth steps.
                # A transient detached locator should not close the browser.
                trace = exc.__traceback__
                while trace and trace.tb_next:
                    trace = trace.tb_next
                where = (f"{trace.tb_frame.f_code.co_name}:{trace.tb_lineno}" if trace else "unknown")
                hint = safe_page_hint(page, account.username)
                control.status("waiting", f"页面控件正在切换（{type(exc).__name__} @ {where}），稍后自动重试；{hint}")
                control.sleep(.8)
            control.sleep(.5)
        raise ValueError("等待登录超时（可在网页中增加等待时间）；未导出会话")
    finally:
        context.close()
