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
	"""验证 setup_mihomo_proxy.sh 的过滤规则保留 hysteria2 与 vmess 真实节点，仅剔除信息占位行。"""
	script_path = Path(__file__).parent.parent / 'scripts' / 'setup_mihomo_proxy.sh'
	script_text = script_path.read_text(encoding='utf-8')
	assert "dummy_keywords = ('剩余流量', '距离下次', '套餐到期', '剩余', '重置', '到期', 'Expire', 'Traffic')" in script_text

	sample_lines = [
		'proxies:\n',
		"  - {name: '剩余流量：1005.61 GB', type: hysteria2, server: a.example, port: 18385}\n",
		"  - {name: '距离下次重置剩余：23 天', type: hysteria2, server: a.example, port: 18385}\n",
		'  - {name: 套餐到期：2027-02-01, type: hysteria2, server: a.example, port: 18385}\n',
		"  - {name: '🇸🇬 SG新加坡-1', type: hysteria2, server: sg.example, port: 18383}\n",
		"  - {name: '🇭🇰 HK香港-1-国内官网：ktm01.com', type: hysteria2, server: hk.example, port: 18385}\n",
		"  - {name: '🇸🇬 SG新加坡-01-国内官网：ktm.ooo', type: vmess, server: vm.example, port: 12901}\n",
		'proxy-groups:\n',
	]
	dummy_keywords = ('剩余流量', '距离下次', '套餐到期', '剩余', '重置', '到期', 'Expire', 'Traffic')
	kept = [line for line in sample_lines if 'type:' in line and not any(k in line for k in dummy_keywords)]
	assert len(kept) == 3
	assert any('type: hysteria2' in line and 'SG新加坡-1' in line for line in kept)
	assert any('type: hysteria2' in line and 'ktm01.com' in line for line in kept)
	assert any('type: vmess' in line and 'ktm.ooo' in line for line in kept)
