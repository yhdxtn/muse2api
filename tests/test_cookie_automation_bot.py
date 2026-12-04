import base64
import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cookie_automation.bot import Account, Cancelled, Control, ensure_input_value, first_two_factor_method, logged_in_evidence, login_entry_control, normalize_secret, parse_accounts, password_mode_control, run_account, submit, totp
from cookie_automation.proxy_pool import JapanProxy, parse_subscription, uri_node

SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'


class UnitTests(unittest.TestCase):
    def test_explicit_login_and_password_switches(self):
        class Candidate:
            def __init__(self,label):self.label=label
            def is_visible(self):return True
        class Locator:
            def __init__(self,items):self.items=items
            def count(self):return len(self.items)
            def nth(self,index):return self.items[index]
            def filter(self,**_):return self
        class Page:
            labels={'button':['继续','登录','提交'],'link':['使用密码登录']}
            def get_by_role(self,role,name):
                return Locator([Candidate(label) for label in self.labels.get(role,[]) if name.search(label)])
            def locator(self,_):return Locator([])
            def get_by_text(self,name):return Locator([])
        page=Page()
        self.assertEqual(login_entry_control(page).label,'登录')
        self.assertEqual(password_mode_control(page).label,'使用密码登录')

        page.labels={'button':[],'link':['改用密码']}
        self.assertEqual(password_mode_control(page).label,'改用密码')
        page.labels={'button':['改为使用密码'],'link':[]}
        self.assertEqual(password_mode_control(page).label,'改为使用密码')

    def test_submit_prefers_continue_over_header_login(self):
        clicked=[]
        class Candidate:
            def __init__(self,label):self.label=label
            def is_visible(self):return True
            def click(self,timeout):clicked.append(self.label)
        class Locator:
            def __init__(self,items=()):self.items=list(items)
            def count(self):return len(self.items)
            def nth(self,index):return self.items[index]
            def get_by_role(self,role,name):return Locator()
        class Page:
            def locator(self,_):return Locator()
            def get_by_role(self,role,name):
                labels=['登录','继续']
                return Locator(Candidate(label) for label in labels if name.search(label))
        submit(Page())
        self.assertEqual(clicked,['继续'])

    def test_first_two_factor_method(self):
        class Candidate:
            def __init__(self,label,visible=True):self.label=label;self.visible=visible
            def is_visible(self):return self.visible
        class Locator:
            def __init__(self,items=()):self.items=list(items)
            def count(self):return len(self.items)
            def nth(self,index):return self.items[index]
        class Page:
            def get_by_role(self,role):return Locator([Candidate('TOTP'),Candidate('Recovery')]) if role=='radio' else Locator()
            def locator(self,_):return Locator()
        self.assertEqual(first_two_factor_method(Page()).label,'TOTP')

    def test_chat_title_is_login_evidence(self):
        class Page:
            def title(self):return 'Chat — Muse'
        self.assertTrue(logged_in_evidence(Page(),''))

    def test_input_is_verified_and_not_retyped_when_complete(self):
        typed=[]
        class Field:
            value=''
            def input_value(self,timeout):return self.value
            def click(self,timeout):pass
            def fill(self,value):self.value=value
            def press_sequentially(self,value,delay):self.value+=value;typed.append((value,delay))
        class ControlStub:
            def check(self):pass
            def status(self,*_):pass
            def sleep(self,_):pass
        field=Field();control=ControlStub()
        ensure_input_value(field,'secret-value',control,'password',110)
        self.assertEqual(field.value,'secret-value')
        ensure_input_value(field,'secret-value',control,'password',110)
        self.assertEqual(len(typed),1)

    def test_totp_rfc6238(self):
        for timestamp, expected in [(59,'94287082'),(1111111109,'07081804'),(1111111111,'14050471'),
                                    (1234567890,'89005924'),(2000000000,'69279037'),(20000000000,'65353130')]:
            self.assertEqual(totp(SECRET, timestamp, 8), expected)

    def test_formats(self):
        for sep in ['----','|','\t']:
            row = parse_accounts(f'test@example.invalid{sep} pass {sep}{SECRET}')[0]
            self.assertEqual(row.password, ' pass ')
        self.assertEqual(normalize_secret(f'otpauth://totp/Example?secret={SECRET}'),SECRET)
        self.assertEqual(normalize_secret(f'https://2fa.live/tok/{SECRET}'),SECRET)
        self.assertEqual(normalize_secret(f'https\\://2fa.live/tok/{SECRET}'),SECRET)
        with self.assertRaises(ValueError):parse_accounts('invalid')
        with self.assertRaises(ValueError):normalize_secret('123456')

    def test_filter_and_ignore_remote_config(self):
        nodes, skipped = parse_subscription('''
proxies:
 - {name: "日本 Tokyo", type: ss, server: example.invalid, port: 443, cipher: aes-128-gcm, password: test}
 - {name: "JP 02", type: trojan, server: example.invalid, port: 443, password: test, dialer-proxy: DIRECT}
 - {name: "美国 US", type: ss, server: example.invalid, port: 443, cipher: aes-128-gcm, password: test}
 - {name: "Japan Unsupported", type: unknown, server: example.invalid, port: 443}
rules: [MATCH,DIRECT]
''')
        self.assertEqual(len(nodes),2)
        self.assertEqual(skipped,1)
        self.assertNotIn('dialer-proxy',nodes[1])

    def test_uri_subscription(self):
        user = base64.urlsafe_b64encode(b'aes-128-gcm:test').decode().rstrip('=')
        text = f'ss://{user}@example.invalid:443#Japan\ntrojan://test@example.invalid:443#US'
        nodes, _ = parse_subscription(base64.b64encode(text.encode()).decode())
        self.assertEqual(len(nodes),1)
        self.assertEqual(nodes[0]['password'],'test')
        node = uri_node('vless://test@example.invalid:443?security=reality&pbk=test&sid=12&sni=example.invalid#JP')
        self.assertEqual(node['reality-opts']['short-id'],'12')

    def test_cancel(self):
        event = threading.Event();event.set()
        with self.assertRaises(Cancelled):Control(lambda *_:None,event).check()

    def test_fail_closed_and_rotation(self):
        class Response:
            def __init__(self,country):self.country=country;self.status=200
            def read(self,_):return json.dumps({'country':self.country,'ip':'203.0.113.9'}).encode()
        class Connection:
            country='JP';instances=[]
            def __init__(self,host,port,timeout):self.host=host;self.port=port;self.tunnel=None;self.__class__.instances.append(self)
            def set_tunnel(self,host,port,headers):self.tunnel=(host,port)
            def request(self,*_,**__):pass
            def getresponse(self):return Response(self.country)
            def close(self):pass
        proxy=JapanProxy();proxy.nodes=[{'name':'JP 1'},{'name':'JP 2'}];proxy.server='http://127.0.0.1:9999'
        selected=[]
        proxy.api=lambda path,method='GET',body=None:selected.append(body['name']) if body else None
        control=Control(lambda *_:None,threading.Event())
        Connection.country='US'
        with patch('cookie_automation.proxy_pool.http.client.HTTPSConnection',Connection):
            with self.assertRaises(ValueError):proxy.choose(0,control)
        Connection.country='JP'
        with patch('cookie_automation.proxy_pool.http.client.HTTPSConnection',Connection):
            self.assertEqual(proxy.choose(1,control)['country'],'JP')
            self.assertEqual(selected[-1],'JP 2')
            self.assertEqual(Connection.instances[-1].host,'127.0.0.1')
            self.assertEqual(Connection.instances[-1].tunnel,('api.country.is',443))

    def test_geo_probe_falls_back_over_same_proxy(self):
        class Response:
            status=200
            def __init__(self,body):self.body=body
            def read(self,_):return self.body.encode()
        class Connection:
            instances=[]
            def __init__(self,host,port,timeout):self.host=host;self.port=port;self.tunnel=None;self.__class__.instances.append(self)
            def set_tunnel(self,host,port,headers):self.tunnel=(host,port)
            def request(self,*_,**__):pass
            def getresponse(self):
                if self.tunnel[0]=='api.country.is':raise OSError('endpoint unavailable')
                return Response('ip=203.0.113.9\nloc=JP\n')
            def close(self):pass
        proxy=JapanProxy();proxy.nodes=[{'name':'JP 1'}];proxy.server='http://127.0.0.1:9999'
        proxy.api=lambda *args,**kwargs:None
        control=Control(lambda *_:None,threading.Event())
        with patch('cookie_automation.proxy_pool.http.client.HTTPSConnection',Connection):
            self.assertEqual(proxy.choose(0,control)['country'],'JP')
        self.assertEqual([c.tunnel for c in Connection.instances],
                         [('api.country.is',443),('www.cloudflare.com',443)])


class BrowserTests(unittest.TestCase):
    """Real Chromium against a local fixture, not real user accounts."""
    def test_login_totp_http_only_refresh_and_isolation(self):
        from playwright.sync_api import sync_playwright
        class Login(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def html(self,html,cookies=()):
                raw=html.encode();self.send_response(200)
                for value in cookies:self.send_header('Set-Cookie',value)
                self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
            def redirect(self,path,cookies=()):
                self.send_response(302);self.send_header('Location',path)
                for value in cookies:self.send_header('Set-Cookie',value)
                self.send_header('Content-Length','0');self.end_headers()
            def do_GET(self):
                cookie=self.headers.get('Cookie','')
                if self.path=='/' and 'session=' in cookie:
                    self.html('<button>退出登录</button><main>Account ready</main>',['visible=preference; Path=/'])
                elif self.path=='/password':
                    self.html('<form method="post" action="/password"><label>密码<input type="password" name="password"></label><button>下一步</button></form>')
                elif self.path=='/otp':
                    self.html('<form method="post" action="/otp"><label>验证码<input autocomplete="one-time-code" name="code"></label><button>下一步</button></form>')
                else:
                    self.html('<form method="post" action="/email"><label>手机号或邮箱<input type="text" autocomplete="username webauthn" placeholder="手机号或邮箱" name="user"></label><button>继续</button></form>')
            def do_POST(self):
                body=parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
                if self.path=='/email':self.redirect('/password',[f'preauth={body["user"][0]}; Path=/; HttpOnly'])
                elif self.path=='/password' and body['password'][0]=='test-password':self.redirect('/otp')
                elif self.path=='/otp' and body['code'][0]==totp(SECRET):
                    user=self.headers['Cookie'].split('preauth=',1)[1].split(';')[0]
                    self.redirect('/',[f'session={user}; Path=/; HttpOnly'])
                else:self.html('<p>invalid</p>')
        server=ThreadingHTTPServer(('127.0.0.1',0),Login)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with sync_playwright() as p:
                browser=p.chromium.launch(headless=True)
                try:
                    for username in ['first','second']:
                        control=Control(lambda *_:None,threading.Event())
                        result=run_account(browser,Account(username,'test-password',SECRET),control,
                            target_url=f'http://127.0.0.1:{server.server_port}/',timeout=25)
                        self.assertEqual(result['verification'],'login_marker_after_reload')
                        session=next(c for c in result['cookies'] if c['name']=='session')
                        self.assertTrue(session['httpOnly']);self.assertEqual(session['value'],username)
                        self.assertNotIn('session=',result['document_cookie'])
                        self.assertIn('visible=preference',result['document_cookie'])
                        self.assertIn(f'session={username}',result['cookie_header'])
                finally:browser.close()
        finally:server.shutdown();server.server_close();thread.join()

if __name__=='__main__':unittest.main()
