from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

import checkin
from utils.browser import BrowserLoginResult
from utils.config import AccountConfig, AppConfig


@pytest.mark.asyncio
async def test_newapi_password_api_login_awarded_and_already_checked(monkeypatch):
	"""NewAPI 站点账密优先走 /api/user/login 拿 JWT，再走 /api/user/checkin。"""
	monkeypatch.delenv('PROVIDERS', raising=False)
	monkeypatch.delenv('CHECKIN_PROXY_URL', raising=False)

	app_config = AppConfig.load_from_env()
	account = AccountConfig(cookies=None, username='Anthropic', password='secret', provider='anyrouter', name='AnyTest')

	monkeypatch.setattr(checkin, 'prepare_cookies', AsyncMock(return_value={'acw_tc': 'waf1'}))

	seen_auth_headers: list[str] = []

	class FakeClient:
		def __init__(self, **kwargs):
			self.cookies = {'acw_tc': 'waf1'}

		def __enter__(self):
			return self

		def __exit__(self, *exc_info):
			return False

		def post(self, url, params=None, json=None, headers=None, timeout=None):
			if url.endswith('/api/user/login'):
				assert json == {'username': 'Anthropic', 'password': 'secret'}
				return httpx.Response(200, json={'success': True, 'data': {'id': 215601, 'access_token': 'jwt_abc'}})
			if url.endswith('/api/user/checkin'):
				seen_auth_headers.append((headers or {}).get('Authorization', ''))
				return httpx.Response(
					200,
					json={'success': True, 'data': {'checkin_date': '2026-12-09', 'quota_awarded': 12500000}},
				)
			raise AssertionError(f'Unexpected POST {url}')

		def get(self, url, headers=None, timeout=None):
			if url.endswith('/api/user/self'):
				seen_auth_headers.append((headers or {}).get('Authorization', ''))
				return httpx.Response(200, json={'success': True, 'data': {'quota': 500000000, 'used_quota': 0}})
			if url.endswith('/api/user/checkin'):
				seen_auth_headers.append((headers or {}).get('Authorization', ''))
				return httpx.Response(
					200,
					json={'success': True, 'data': {'enabled': True, 'stats': {'checked_in_today': False}}},
				)
			raise AssertionError(f'Unexpected GET {url}')

	monkeypatch.setattr(checkin.httpx, 'Client', FakeClient)

	success, _, after = await checkin.check_in_account(account, 0, app_config)
	assert success is True
	assert after is not None
	assert after['new_api_checkin'].state == 'awarded'
	assert all(h == 'Bearer jwt_abc' for h in seen_auth_headers)


@pytest.mark.asyncio
async def test_agentrouter_credential_priority_and_oauth_fallback(monkeypatch):
	"""AgentRouter 账密成功时不触发 OAuth；账密失败且配有 OAuth 时回退到 OAuth。"""
	monkeypatch.delenv('PROVIDERS', raising=False)
	app_config = AppConfig.load_from_env()

	acc_both = AccountConfig(
		cookies=None,
		username='github_727316',
		password='pw',
		github_session='gh_sess',
		provider='agentrouter',
		name='AR-GH',
	)

	oauth_mock = AsyncMock(return_value=(True, {'success': True, 'quota': 100.0, 'used_quota': 0.0}, {'success': True, 'quota': 125.0, 'used_quota': 0.0}))
	monkeypatch.setattr(checkin, 'run_agentrouter_browser_oauth_checkin', oauth_mock)
	monkeypatch.setattr('asyncio.sleep', AsyncMock())

	# 场景 1：账密成功 -> 不调用 OAuth
	cred_ok = BrowserLoginResult(
		cookies={'session': 'new_sess'},
		api_user='727317',
		user_profile={'id': 727317, 'quota': 500000000, 'used_quota': 0},
	)
	monkeypatch.setattr(checkin, 'login_with_credentials', AsyncMock(return_value=cred_ok))
	monkeypatch.setattr(
		checkin,
		'run_check_in_requests',
		MagicMock(return_value=(True, {'success': True, 'quota': 1000.0, 'used_quota': 0.0}, {'success': True, 'quota': 1000.0, 'used_quota': 0.0})),
	)

	ok1, _, _ = await checkin.check_in_account(acc_both, 0, app_config)
	assert ok1 is True
	assert oauth_mock.await_count == 0

	# 场景 2：账密失败 -> 回退到 OAuth
	monkeypatch.setattr(checkin, 'login_with_credentials', AsyncMock(return_value=None))
	with patch('utils.proxy.heal_proxy_connection', MagicMock()):
		ok2, _, _ = await checkin.check_in_account(acc_both, 0, app_config)
	assert ok2 is True
	assert oauth_mock.await_count == 1


def test_mihomo_subscription_filter_keeps_hysteria2_and_vmess_real_nodes():
	"""验证 setup_mihomo_proxy.sh 的原生 exclude-filter 正则剔除信息占位行并保留真实节点。"""
	import re

	script_path = Path(__file__).parent.parent / 'scripts' / 'setup_mihomo_proxy.sh'
	script_text = script_path.read_text(encoding='utf-8')
	match = re.search(r'exclude-filter:\s*"(\(\?i\)[^"]+)"', script_text)
	assert match is not None
	pattern = re.compile(match.group(1))

	dropped_names = [
		'剩余流量：47.98 GB',
		'距离下次重置剩余：10 天',
		'套餐到期：2027-01-19',
		'建议：感到卡顿请切换到专线节点',
		'放丢失官网:https://love3.p6m6.com',
	]
	kept_names = [
		'🇭🇰 HK香港-1-国内官网：ktm01.com',
		'🇸🇬【亚洲】新加坡01丨直连',
		'🇭🇰【亚洲】香港01丨直连',
		'🇸🇬 SG新加坡-01-国内官网：ktm.ooo',
	]
	for name in dropped_names:
		assert pattern.search(name), f'Expected info node to be excluded: {name}'
	for name in kept_names:
		assert not pattern.search(name), f'Expected real node to be kept: {name}'


@pytest.mark.asyncio
async def test_is_logged_in_rejects_redirect_query_param():
	"""登录页 URL 的 redirect 参数包含 /console 或 /dashboard 时不能误判为已登录。"""
	from utils.browser import _is_console_path, is_logged_in

	class FakeLocator:
		@property
		def first(self):
			return self

		async def is_visible(self):
			return False

	class FakePage:
		def __init__(self, url: str):
			self.url = url

		def locator(self, _selector: str):
			return FakeLocator()

	assert _is_console_path('https://agentrouter.org/login?redirect=/console') is False
	assert _is_console_path('https://anyrouter.top/sign-in?redirect=/dashboard') is False
	assert _is_console_path('https://agentrouter.org/console') is True
	assert _is_console_path('https://anyrouter.top/dashboard/billing') is True
	assert await is_logged_in(FakePage('https://agentrouter.org/login?redirect=/console')) is False
	assert await is_logged_in(FakePage('https://anyrouter.top/sign-in?redirect=/dashboard')) is False
	assert await is_logged_in(FakePage('https://anyrouter.top/dashboard')) is True


def test_nested_user_profile_and_refresh_cookie_exchange():
	"""兼容 New API v1.0 嵌套 data.user 资料及 new_api_refresh 交换短期令牌。"""
	from utils.browser import _extract_user_profile
	from utils.newapi import exchange_refresh_cookie

	payload = {'success': True, 'data': {'access_token': 'jwt_v1', 'user': {'id': 99, 'username': 'alice'}}}
	assert _extract_user_profile(payload) == {'id': 99, 'username': 'alice'}

	class FakeClient:
		def post(self, url, headers=None):
			assert url == 'https://anyrouter.top/api/user/auth/refresh'
			return httpx.Response(200, json=payload)

	token, err = exchange_refresh_cookie(FakeClient(), 'https://anyrouter.top/')
	assert token == 'jwt_v1'
	assert err == ''


def test_rotate_clean_proxy_node_cycles_pool(tmp_path, monkeypatch):
	"""rotate_clean_proxy_node 按顺序轮换 clean_nodes.json 并调用 mihomo 切换节点。"""
	import json

	import utils.proxy as proxy_mod

	nodes_file = tmp_path / 'clean_nodes.json'
	nodes_file.write_text(
		json.dumps(
			[
				{'name': 'node-a', 'type': 'Hysteria2', 'route': 'SG / 1.1.1.1'},
				{'name': 'node-b', 'type': 'Trojan', 'route': 'JP / 2.2.2.2'},
			]
		),
		encoding='utf-8',
	)
	monkeypatch.setenv('CHECKIN_CLEAN_NODES_FILE', str(nodes_file))
	monkeypatch.setattr(proxy_mod, '_clean_node_index', 0)

	seen_requests: list[tuple[str, str]] = []

	class FakeResp:
		def __enter__(self):
			return self

		def __exit__(self, *args):
			return False

	def fake_urlopen(req, timeout=3.0):
		seen_requests.append((req.get_method(), req.full_url))
		return FakeResp()

	with patch('urllib.request.urlopen', fake_urlopen):
		first = proxy_mod.rotate_clean_proxy_node()
		second = proxy_mod.rotate_clean_proxy_node()

	assert first == 'node-b'
	assert second == 'node-a'
	assert ('PUT', 'http://127.0.0.1:9090/proxies/CHECKIN') in seen_requests


@pytest.mark.asyncio
async def test_agentrouter_retry_rotates_node_and_switches_backup_domain(monkeypatch):
	"""AgentRouter 第 2 次重试时应触发节点轮换并切换备用域名。"""
	monkeypatch.delenv('PROVIDERS', raising=False)
	app_config = AppConfig.load_from_env()
	account = AccountConfig(
		cookies=None,
		username='github_727316',
		password='pw',
		provider='agentrouter',
		name='AR-Retry',
	)

	seen_domains: list[str | None] = []
	heal_calls: list[bool] = []

	async def fake_login(account_name, provider_config, provider_name, email, password, **kwargs):
		seen_domains.append(kwargs.get('domain_override'))
		if len(seen_domains) == 1:
			return None
		return BrowserLoginResult(
			cookies={'session': 'new_sess'},
			api_user='727317',
			user_profile={'id': 727317, 'quota': 500000000, 'used_quota': 0},
		)

	monkeypatch.setattr(checkin, 'login_with_credentials', fake_login)
	monkeypatch.setattr('asyncio.sleep', AsyncMock())
	seen_req_domains: list[str] = []

	def fake_req(cookies, acc, name, cfg, **kwargs):
		seen_req_domains.append(cfg.domain)
		return True, {'success': True, 'quota': 1000.0, 'used_quota': 0.0}, {'success': True, 'quota': 1000.0, 'used_quota': 0.0}

	monkeypatch.setattr(checkin, 'run_check_in_requests', fake_req)

	with patch('utils.proxy.heal_proxy_connection', side_effect=lambda rotate_node=False, **kw: heal_calls.append(rotate_node)):
		ok, _, _ = await checkin.check_in_account(account, 0, app_config)

	assert ok is True
	assert heal_calls == [True]
	assert seen_domains == [None, 'https://ps.air-outer.com']
	assert seen_req_domains == ['https://ps.air-outer.com']


def test_write_step_summary_markdown(tmp_path, monkeypatch):
	"""write_step_summary 输出包含节点与账号结果的 Markdown 表格。"""
	summary_file = tmp_path / 'step_summary.md'
	monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(summary_file))
	monkeypatch.setenv('CHECKIN_PROXY_NODE', 'SG-01 (139.162.48.52)')

	checkin.write_step_summary(
		[
			{'name': 'AnyRouter-Anthropic', 'provider': 'anyrouter', 'status': 'SUCCESS', 'balance': '$1289.09 / $60.91', 'note': '已签到'},
			{'name': 'AgentRouter-GitHub', 'provider': 'agentrouter', 'status': 'FAILED', 'balance': '-', 'note': '登录失败'},
		],
		1,
		2,
	)

	text = summary_file.read_text(encoding='utf-8')
	assert 'SG-01 (139.162.48.52)' in text
	assert '**1/2** 成功' in text
	assert '| AnyRouter-Anthropic | anyrouter | SUCCESS | $1289.09 / $60.91 | 已签到 |' in text
	assert '| AgentRouter-GitHub | agentrouter | FAILED | - | 登录失败 |' in text
