"""Subscription parsing + private Mihomo instance, with fail-closed JP egress checks."""
from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import yaml

ROOT = Path(__file__).resolve().parent
JP = re.compile(r"日本|🇯🇵|japan|tokyo|osaka|东京|大阪|埼玉|川崎|福冈|名古屋|(?<![a-z])jp(?![a-z])", re.I)
SUPPORTED = {"ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "anytls", "socks5", "http"}
LIMIT = 8 * 1024 * 1024


def b64(text):
    raw = text.strip().encode("ascii")
    return base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4)).decode("utf-8")


def uri_node(line):
    if line.startswith("vmess://"):
        v = json.loads(b64(line[8:]))
        node = {"name": v.get("ps", "VMess"), "type": "vmess", "server": v["add"], "port": int(v["port"]),
                "uuid": v["id"], "alterId": int(v.get("aid", 0)), "cipher": v.get("scy", "auto"), "udp": True}
        if v.get("tls") == "tls":
            node.update(tls=True, servername=v.get("sni") or v.get("host") or v["add"])
        network = v.get("net", "tcp")
        if network in ("ws", "grpc", "h2"):
            node["network"] = network
        if network == "ws":
            node["ws-opts"] = {"path": v.get("path") or "/", "headers": {"Host": v.get("host") or v["add"]}}
        elif network == "grpc":
            node["grpc-opts"] = {"grpc-service-name": v.get("path", "")}
        elif network != "tcp":
            raise ValueError("不支持的 VMess 传输")
        return node
    # SIP002 and legacy ss://base64(method:password@host:port).
    if line.startswith("ss://"):
        tail = line[5:].split("#", 1)[0].split("?", 1)[0]
        if "@" not in tail:
            decoded = b64(tail)
            fragment = "#" + line.split("#", 1)[1] if "#" in line else ""
            line = "ss://" + decoded + fragment
    u = urlparse(line)
    kind = {"hy2": "hysteria2", "socks": "socks5", "https": "http"}.get(u.scheme, u.scheme)
    if kind not in SUPPORTED or kind == "ssr":
        raise ValueError("不支持的 URI 协议")
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    node = {"name": unquote(u.fragment) or f"{kind}-{u.hostname}", "type": kind,
            "server": u.hostname, "port": u.port or (443 if kind != "ss" else 0), "udp": True}
    user, password = unquote(u.username or ""), unquote(u.password or "")
    if kind == "ss":
        method_password = user + ":" + password if password else b64(user)
        node["cipher"], node["password"] = method_password.split(":", 1)
        if q.get("plugin"):
            parts = q["plugin"].split(";")
            plugin = parts[0]
            if plugin not in ("obfs-local", "simple-obfs", "v2ray-plugin"):
                raise ValueError("不支持的 SS 插件")
            node["plugin"] = "obfs" if plugin in ("obfs-local", "simple-obfs") else plugin
            opts = dict(part.split("=", 1) if "=" in part else (part, True) for part in parts[1:])
            if node["plugin"] == "obfs":
                opts = {k.replace("obfs-host", "host").replace("obfs", "mode"): v for k, v in opts.items()}
            node["plugin-opts"] = opts
    elif kind in ("vless", "trojan"):
        node["uuid" if kind == "vless" else "password"] = user
        security = q.get("security", "tls" if kind == "trojan" else "none")
        node["tls"] = security in ("tls", "reality")
        if kind == "trojan":
            node.pop("tls", None)  # Trojan TLS is implicit.
        if q.get("sni") or q.get("peer"):
            node["servername" if kind == "vless" else "sni"] = q.get("sni") or q["peer"]
        if q.get("fp"):
            node["client-fingerprint"] = q["fp"]
        if q.get("alpn"):
            node["alpn"] = q["alpn"].split(",")
        if q.get("flow"):
            node["flow"] = q["flow"]
        if security == "reality":
            node["reality-opts"] = {"public-key": q.get("pbk", ""), "short-id": q.get("sid", "")}
        network = q.get("type", "tcp")
        if network == "ws":
            node.update(network="ws", **{"ws-opts": {"path": q.get("path", "/"), "headers": {"Host": q.get("host", u.hostname)}}})
        elif network == "grpc":
            node.update(network="grpc", **{"grpc-opts": {"grpc-service-name": q.get("serviceName", "")}})
        elif network != "tcp":
            raise ValueError("不支持的 URI 传输；请使用 Clash YAML")
    elif kind == "hysteria2":
        node["password"] = user + (":" + password if password else "")
        if q.get("sni"):
            node["sni"] = q["sni"]
        if q.get("obfs"):
            node["obfs"] = q["obfs"]
            node["obfs-password"] = q.get("obfs-password", "")
    elif kind == "tuic":
        node.update(uuid=user, password=password, **{"congestion-controller": q.get("congestion_control", "bbr")})
        if q.get("sni"):
            node["sni"] = q["sni"]
        if q.get("alpn"):
            node["alpn"] = q["alpn"].split(",")
    elif kind in ("http", "socks5"):
        if user:
            node.update(username=user, password=password)
        if u.scheme == "https":
            node["tls"] = True
    else:
        raise ValueError("此协议请使用 Clash YAML 格式")
    if q.get("insecure") == "1" or q.get("allowInsecure") == "1":
        node["skip-cert-verify"] = True
    return node


def parse_subscription(content):
    if not isinstance(content, str) or len(content.encode("utf-8")) > LIMIT:
        raise ValueError("订阅内容过大（最多 8 MB）")
    content = content.strip().lstrip("\ufeff")
    if not content:
        raise ValueError("订阅内容为空")
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError:
        data = None
    nodes, skipped = [], 0
    if isinstance(data, dict) and isinstance(data.get("proxies"), list):
        nodes = data["proxies"]
    else:
        if "://" not in content:
            try:
                content = b64(content)
            except Exception:
                raise ValueError("无法识别订阅：请使用 Clash YAML、Base64 或节点 URI 列表") from None
        for line in content.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                nodes.append(uri_node(line.strip()))
            except Exception:
                skipped += 1
    japanese = []
    names = set()
    for node in nodes:
        if not isinstance(node, dict) or node.get("type") not in SUPPORTED or not node.get("server") or not node.get("port"):
            skipped += 1
            continue
        name = str(node.get("name", ""))
        if not JP.search(name):
            continue
        if name in names:
            name += f" ({len(japanese) + 1})"
        node = dict(node, name=name)
        # Only import node definitions. Never execute remote rules, tun, scripts, or listeners.
        node.pop("dialer-proxy", None)
        node.pop("interface-name", None)
        node.pop("routing-mark", None)
        names.add(name)
        japanese.append(node)
    if not japanese:
        raise ValueError("未找到名称含 日本 / JP / 🇯🇵 / Japan / Tokyo / Osaka 的可用节点；请检查订阅格式")
    return japanese, skipped


def fetch_subscription(url):
    if not isinstance(url, str) or len(url) > 4096 or urlparse(url).scheme != "https":
        raise ValueError("请填写 HTTPS 订阅链接")
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "clash.meta"})
        with urllib.request.urlopen(request, timeout=25) as response:
            data = response.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("订阅内容超过 8 MB")
        return data.decode("utf-8-sig")
    except urllib.error.HTTPError as exc:
        raise ValueError(f"订阅服务器返回 HTTP {exc.code}；请检查链接，或从代理客户端导出订阅后导入") from None
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"获取订阅失败（{type(exc).__name__}）；可改用导入订阅内容") from None


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class JapanProxy:
    def __init__(self):
        self.nodes = []
        self.rotation = True
        self.process = None
        self.temp = None
        self.server = None
        self.controller = None
        self.secret = None
        self.last_name = None
        self.skipped = 0

    def load(self, content, rotation=True):
        nodes, skipped = parse_subscription(content)
        self.nodes, self.skipped, self.rotation = nodes, skipped, rotation
        return self.summary()

    def summary(self):
        return {"loaded": bool(self.nodes), "count": len(self.nodes), "nodes": [n["name"] for n in self.nodes],
                "skipped": self.skipped, "rotation": self.rotation}

    def api(self, path, method="GET", body=None):
        request = urllib.request.Request(self.controller + path, method=method,
            headers={"Authorization": "Bearer " + self.secret, "Content-Type": "application/json"},
            data=json.dumps(body).encode() if body is not None else None)
        # Controller must never inherit environment proxy settings.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=4) as response:
            data = response.read()
        return json.loads(data) if data else {}

    def start(self, control):
        if not self.nodes:
            raise ValueError("请先加载包含日本节点的订阅")
        binary = ROOT / "bin" / ("mihomo.exe" if os.name == "nt" else "mihomo")
        if not binary.is_file():
            raise ValueError("缺少 Mihomo 内核，请先运行 安装依赖.cmd")
        port, controller_port = free_port(), free_port()
        while port == controller_port:
            controller_port = free_port()
        self.server = f"http://127.0.0.1:{port}"
        self.controller = f"http://127.0.0.1:{controller_port}"
        self.secret = secrets.token_urlsafe(32)
        self.temp = tempfile.TemporaryDirectory(prefix="muse-jp-")
        config = {"mixed-port": port, "bind-address": "127.0.0.1", "allow-lan": False,
            "external-controller": f"127.0.0.1:{controller_port}", "secret": self.secret,
            "log-level": "silent", "mode": "rule", "ipv6": False,
            "dns": {"enable": True, "ipv6": False, "nameserver": ["223.5.5.5"],
                    "proxy-server-nameserver": ["223.5.5.5"]},
            "proxies": self.nodes, "proxy-groups": [{"name": "JAPAN", "type": "select", "proxies": [n["name"] for n in self.nodes]}],
            "rules": ["MATCH,JAPAN"]}
        path = Path(self.temp.name) / "config.json"
        path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        try:
            self.process = subprocess.Popen([str(binary), "-d", self.temp.name, "-f", str(path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            for _ in range(60):
                control.check()
                if self.process.poll() is not None:
                    raise ValueError("Mihomo 启动失败；请检查节点配置或更新内核")
                try:
                    self.api("/version")
                    return
                except Exception:
                    control.sleep(.2)
            raise ValueError("代理内核启动超时")
        except Exception:
            self.close()
            raise

    def choose(self, index, control):
        start = index % len(self.nodes) if self.rotation else 0
        last_reason = "未检测到可用出口"
        for offset in range(len(self.nodes)):
            control.check()
            name = self.nodes[(start + offset) % len(self.nodes)]["name"]
            control.status("proxy", f"检查日本出口：{name}（{offset + 1}/{len(self.nodes)}）")
            try:
                self.api("/proxies/JAPAN", "PUT", {"name": name})
                self.api("/connections", "DELETE")
                # Both HTTP and HTTPS explicitly use the local proxy. No direct fallback.
                # Use an explicit CONNECT tunnel. This avoids urllib's environment
                # proxy/NO_PROXY behavior and makes a direct fallback impossible.
                local = urlparse(self.server)
                result = None
                for check_host, check_path in (("api.country.is", "/"), ("www.cloudflare.com", "/cdn-cgi/trace")):
                    connection = http.client.HTTPSConnection(local.hostname, local.port, timeout=15)
                    try:
                        connection.set_tunnel(check_host, 443, {"Host": check_host})
                        connection.request("GET", check_path, headers={"Host": check_host, "User-Agent": "MuseCookieLocal/1"})
                        response = connection.getresponse()
                        body = response.read(8192).decode("utf-8", "replace")
                        if response.status != 200:
                            continue
                        if check_host == "api.country.is":
                            parsed = json.loads(body)
                            country, address = parsed.get("country"), parsed.get("ip", "")
                        else:
                            values = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
                            country, address = values.get("loc"), values.get("ip", "")
                        result = {"country": country, "ip": address}
                        if country:
                            break
                    except Exception:
                        # A single geolocation endpoint may reject a valid
                        # proxy/TLS path. Try the second endpoint through the
                        # same selected Japan node; never retry direct.
                        continue
                    finally:
                        connection.close()
                if not result:
                    raise ValueError("出口地理信息暂不可用")
                ip = str(ipaddress.ip_address(result.get("ip", "")))
                if result.get("country") != "JP":
                    last_reason = "候选节点出口未确认为 JP"
                    continue
                self.last_name = name
                return {"node": name, "ip": ip, "country": "JP", "checked_at": time.time(),
                        "geolocation_source": "https://api.country.is/ or https://www.cloudflare.com/cdn-cgi/trace"}
            except Exception as exc:
                last_reason = f"出口检测失败（{type(exc).__name__}）"
        raise ValueError(f"所有日本候选节点均未通过出口检查：{last_reason}；已阻止登录，没有直连回退")

    def close(self):
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
            self.process = None
        if self.temp:
            self.temp.cleanup()
            self.temp = None
        self.server = self.controller = self.secret = None
