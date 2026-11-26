from unittest.mock import MagicMock, patch

import pytest

from checkin import check_in_account
from utils.config import AccountConfig, AppConfig


def test_account_config_supports_oauth_sessions():
	data = {
		'name': 'test_github',
		'provider': 'agentrouter',
		'github_session': 'gh_token_123',
	}
	acc = AccountConfig.from_dict(data, 0)
	assert acc.github_session == 'gh_token_123'
	assert acc.has_oauth_session() is True


def test_account_config_extracts_oauth_from_cookies_dict():
	data = {
		'name': 'test_gh_in_cookies',
		'provider': 'agentrouter',
		'cookies': {'user_session': 'cookie_user_session_val'},
	}
	acc = AccountConfig.from_dict(data, 0)
	assert acc.github_session == 'cookie_user_session_val'
	assert acc.has_oauth_session() is True


@pytest.mark.asyncio
async def test_agentrouter_static_session_warns_and_does_not_fake_success():
	acc = AccountConfig(
		cookies={'session': 'stale_session_value'},
		api_user='12345',
		provider='agentrouter',
		name='test_static_acc',
	)
	app_config = AppConfig.load_from_env()

	with patch('checkin.get_user_info') as mock_get_user_info:
		mock_get_user_info.return_value = {
			'success': True,
			'quota': 100.0,
			'used_quota': 20.0,
			'display': 'Current balance: $100.0, Used: $20.0',
		}

		success, before, after = await check_in_account(acc, 0, app_config)
		assert success is False


def test_load_accounts_config_accepts_oauth_without_api_user(monkeypatch):
	import json

	from utils.config import load_accounts_config

	payload = json.dumps([{'name': 'gh_user', 'provider': 'agentrouter', 'github_session': 'token123'}])
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', payload)
	accounts = load_accounts_config()
	assert accounts is not None
	assert len(accounts) == 1
	assert accounts[0].github_session == 'token123'
	assert accounts[0].api_user is None


def test_account_config_extracts_linuxdo_t_from_cookies_dict():
	data = {
		'name': 'test_ld_in_cookies',
		'provider': 'agentrouter',
		'cookies': {'_t': 'linuxdo_t_val', '_forum_session': 'linuxdo_fs_val'},
	}
	acc = AccountConfig.from_dict(data, 0)
	assert acc.linuxdo_session == '_t=linuxdo_t_val; _forum_session=linuxdo_fs_val'
	assert acc.has_oauth_session() is True


def test_load_accounts_config_accepts_linuxdo_t_in_cookies_without_api_user(monkeypatch):
	import json

	from utils.config import load_accounts_config

	payload = json.dumps([{'name': 'ld_user', 'provider': 'agentrouter', 'cookies': {'_t': 'token_t_only'}}])
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', payload)
	accounts = load_accounts_config()
	assert accounts is not None
	assert len(accounts) == 1
	assert accounts[0].linuxdo_session == '_t=token_t_only'
	assert accounts[0].api_user is None


@pytest.mark.asyncio
async def test_browser_oauth_checkin_logs_out_stale_session_and_returns_delta(monkeypatch):
	from unittest.mock import AsyncMock

	from checkin import run_agentrouter_browser_oauth_checkin

	acc = AccountConfig(
		cookies={'session': 'stale_ar_session'},
		api_user='12345',
		provider='agentrouter',
		name='AgentRouter-LinuxDo',
		linuxdo_session='ld_token_123',
	)
	provider_config = AppConfig.load_from_env().get_provider('agentrouter')

	stored_cookies = [{'name': 'acw_tc', 'value': 'waf123', 'domain': 'agentrouter.org', 'path': '/'}]
	cleared_flag = False
	eval_scripts = []

	class FakeContext:
		async def add_cookies(self, cookies):
			stored_cookies.extend(cookies)

		async def cookies(self):
			return list(stored_cookies)

		async def clear_cookies(self):
			nonlocal cleared_flag
			cleared_flag = True
			stored_cookies.clear()

		async def new_page(self):
			return fake_page

		async def close(self):
			return None

	async def fake_evaluate(script, arg=None):
		eval_scripts.append((script, arg))
		if '/api/user/self' in script:
			if arg == '12345' and len([s for s, _ in eval_scripts if '/api/user/self' in s]) == 1:
				return {'success': True, 'data': {'id': 12345, 'quota': 601670000 / 2 * 1, 'used_quota': 0}}
			return {'success': True, 'data': {'id': 12345, 'quota': 313335000, 'used_quota': 0}}
		if '/api/user/logout' in script:
			assert "localStorage.removeItem('user')" in script
			assert "localStorage.removeItem('__agwt_rt')" in script
			return None
		if '/api/oauth/state' in script:
			return {'success': True, 'status': 200, 'state': 'signed_state_1', 'linuxdo_client_id': 'cid_ld'}
		if '/api/oauth/' in script:
			return {'success': True, 'status': 200, 'data': {'id': 12345, 'quota': 313335000, 'checked_in': True}}
		return {}

	fake_page = MagicMock()
	fake_page.evaluate = AsyncMock(side_effect=fake_evaluate)

	monkeypatch.setattr('checkin.launch_login_context', AsyncMock(return_value=FakeContext()))
	monkeypatch.setattr('checkin.prepare_browser_page', AsyncMock())
	monkeypatch.setattr('checkin.navigate_login_page', AsyncMock())
	monkeypatch.setattr(
		'utils.oauth_agentrouter.AgentRouterOAuthClient.authorize_linuxdo',
		AsyncMock(return_value='oauth_code_999'),
	)

	success, before_info, after_info = await run_agentrouter_browser_oauth_checkin(
		acc, 'AgentRouter-LinuxDo', provider_config
	)

	assert success is True
	assert cleared_flag is True
	assert [c['name'] for c in stored_cookies] == ['acw_tc']
	assert any('/api/user/logout' in s for s, _ in eval_scripts)
	assert any('/api/oauth/state' in s for s, _ in eval_scripts)
	assert before_info is not None and after_info is not None
	assert before_info is not after_info
	assert before_info['quota'] == 601.67
	assert after_info['quota'] == 626.67


@pytest.mark.asyncio
async def test_browser_oauth_checkin_without_oauth_never_fakes_success(monkeypatch):
	from unittest.mock import AsyncMock

	from checkin import run_agentrouter_browser_oauth_checkin

	acc = AccountConfig(
		cookies={'session': 'static_only'},
		api_user='12345',
		provider='agentrouter',
		name='StaticOnly',
	)
	provider_config = AppConfig.load_from_env().get_provider('agentrouter')

	fake_page = MagicMock()
	fake_page.evaluate = AsyncMock(
		return_value={'success': True, 'data': {'id': 12345, 'quota': 50000000, 'used_quota': 0}}
	)
	fake_context = MagicMock()
	fake_context.add_cookies = AsyncMock()
	fake_context.new_page = AsyncMock(return_value=fake_page)
	fake_context.close = AsyncMock()

	monkeypatch.setattr('checkin.launch_login_context', AsyncMock(return_value=fake_context))
	monkeypatch.setattr('checkin.prepare_browser_page', AsyncMock())
	monkeypatch.setattr('checkin.navigate_login_page', AsyncMock())

	success, before_info, after_info = await run_agentrouter_browser_oauth_checkin(acc, 'StaticOnly', provider_config)

	assert success is False
	assert before_info is not None
	assert before_info['quota'] == 100.0
	assert after_info == before_info


@pytest.mark.asyncio
async def test_browser_oauth_checkin_429_retry_and_backup_domain_fallback(monkeypatch):
	from unittest.mock import AsyncMock

	from checkin import run_agentrouter_browser_oauth_checkin

	acc = AccountConfig(
		cookies={},
		api_user='12345',
		provider='agentrouter',
		name='AgentRouter-GitHub',
		github_session='gh_sess_123',
	)
	provider_config = AppConfig.load_from_env().get_provider('agentrouter')

	nav_urls = []
	state_attempts = 0
	used_domains = []

	async def fake_nav(page, url, timeout_ms, **kwargs):
		nav_urls.append(url)
		if 'agentrouter.org' in url:
			raise RuntimeError('primary WAF blocked')

	async def fake_evaluate(script, arg=None):
		nonlocal state_attempts
		if '/api/oauth/state' in script:
			state_attempts += 1
			if state_attempts == 1:
				return {'success': False, 'status': 429, 'error': 'rate limited'}
			return {'success': True, 'status': 200, 'state': 'backup_state', 'github_client_id': 'cid_gh'}
		if '/api/oauth/' in script:
			return {'success': True, 'status': 200, 'data': {'id': 12345, 'quota': 50000000, 'checked_in': True}}
		if '/api/user/self' in script:
			return {'success': True, 'data': {'id': 12345, 'quota': 50000000, 'used_quota': 0}}
		return {}

	def fake_authorize_github(self, token, state, *, proxy_url=None):
		used_domains.append(self.domain)
		return 'gh_code_456'

	fake_page = MagicMock()
	fake_page.evaluate = AsyncMock(side_effect=fake_evaluate)
	fake_context = MagicMock()
	fake_context.cookies = AsyncMock(return_value=[])
	fake_context.new_page = AsyncMock(return_value=fake_page)
	fake_context.close = AsyncMock()

	monkeypatch.setattr('checkin.launch_login_context', AsyncMock(return_value=fake_context))
	monkeypatch.setattr('checkin.prepare_browser_page', AsyncMock())
	monkeypatch.setattr('checkin.navigate_login_page', fake_nav)
	monkeypatch.setattr('checkin.asyncio.sleep', AsyncMock())
	monkeypatch.setattr('utils.oauth_agentrouter.AgentRouterOAuthClient.authorize_github', fake_authorize_github)

	success, before_info, after_info = await run_agentrouter_browser_oauth_checkin(
		acc, 'AgentRouter-GitHub', provider_config
	)

	assert success is True
	assert any('agentrouter.org' in u for u in nav_urls)
	assert any('ps.air-outer.com' in u for u in nav_urls)
	assert state_attempts == 2
	assert used_domains == ['https://ps.air-outer.com']
	assert before_info is None
	assert after_info is not None and after_info['quota'] == 100.0
