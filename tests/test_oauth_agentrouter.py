from unittest.mock import MagicMock, patch

import pytest

from utils.oauth_agentrouter import (
	AgentRouterOAuthClient,
	build_github_cookies,
	extract_code_from_location,
)


def test_build_github_cookies():
	cookies = build_github_cookies('test_user_session_token')
	assert cookies['user_session'] == 'test_user_session_token'
	assert cookies['logged_in'] == 'yes'
	assert cookies['__Host-user_session_same_site'] == 'test_user_session_token'


def test_extract_code_from_location():
	loc = 'https://agentrouter.org/api/oauth/github?code=abc123xyz&state=state456'
	assert extract_code_from_location(loc) == 'abc123xyz'

	# Login redirect indicates invalid session
	login_loc = 'https://github.com/login'
	assert extract_code_from_location(login_loc) is None


def test_fetch_oauth_state(monkeypatch):
	oauth = AgentRouterOAuthClient(domain='https://agentrouter.org')
	mock_client = MagicMock()
	mock_resp = MagicMock()
	mock_resp.status_code = 200
	mock_resp.json.return_value = {'success': True, 'data': 'state_token_123'}
	mock_client.get.return_value = mock_resp

	state = oauth.fetch_oauth_state(mock_client)
	assert state == 'state_token_123'


def test_authorize_github_from_meta_refresh():
	oauth = AgentRouterOAuthClient(domain='https://agentrouter.org')
	mock_resp = MagicMock()
	mock_resp.status_code = 200
	mock_resp.headers = {}
	mock_resp.text = '<html><head><title>OAuth application authorized</title><meta http-equiv="refresh" content="0;url=https://agentrouter.org/api/oauth/github?code=secret_code_789&state=state123"></head></html>'

	with patch('httpx.Client.get', return_value=mock_resp):
		code = oauth.authorize_github('test_session', 'state123')
		assert code == 'secret_code_789'


def test_callback_login_success():
	oauth = AgentRouterOAuthClient(domain='https://agentrouter.org')
	mock_client = MagicMock()
	mock_resp = MagicMock()
	mock_resp.status_code = 200
	mock_resp.json.return_value = {
		'success': True,
		'data': {'id': 100, 'username': 'testuser', 'quota': 50000000, 'checked_in': True},
		'message': '',
	}
	mock_client.get.return_value = mock_resp

	success, data, checked_in, msg = oauth.callback_login(
		mock_client, provider='github', code='code123', state='state123'
	)
	assert success is True
	assert checked_in is True
	assert data['id'] == 100
	assert data['quota'] == 50000000


@pytest.mark.asyncio
async def test_wait_out_challenge_waits_for_cf_chl_and_titles(monkeypatch):
	from unittest.mock import AsyncMock

	from utils.oauth_agentrouter import _wait_out_challenge

	states = [
		('https://linux.do/', '请稍候…'),
		('https://connect.linux.do/oauth2/authorize?__cf_chl_tk=xyz', 'Just a moment...'),
		('https://connect.linux.do/oauth2/authorize', 'Linux DO Connect'),
	]
	idx = 0
	page = MagicMock()
	page.url = states[0][0]

	async def fake_title():
		return states[idx][1]

	async def fake_wait(ms):
		nonlocal idx
		idx = min(idx + 1, len(states) - 1)
		page.url = states[idx][0]

	page.title = AsyncMock(side_effect=fake_title)
	page.wait_for_timeout = AsyncMock(side_effect=fake_wait)

	await _wait_out_challenge(page, timeout_seconds=10)
	assert page.wait_for_timeout.await_count == 2


@pytest.mark.asyncio
async def test_is_linuxdo_login_page_excludes_sso_provider_and_detects_dom_markers():
	from unittest.mock import AsyncMock

	from utils.oauth_agentrouter import _is_linuxdo_login_page

	def make_locator(visible: bool):
		loc = MagicMock()
		loc.count = AsyncMock(return_value=1 if visible else 0)
		loc.first = MagicMock()
		loc.first.is_visible = AsyncMock(return_value=visible)
		return loc

	sso_page = MagicMock()
	sso_page.url = 'https://linux.do/session/sso_provider?sig=abc'
	sso_page.locator = MagicMock(return_value=make_locator(False))
	assert await _is_linuxdo_login_page(sso_page) is False

	dom_login_page = MagicMock()
	dom_login_page.url = 'https://linux.do/'
	dom_login_page.locator = MagicMock(side_effect=lambda sel: make_locator(sel == '#login-account-name'))
	assert await _is_linuxdo_login_page(dom_login_page) is True

	url_login_page = MagicMock()
	url_login_page.url = 'https://linux.do/login'
	assert await _is_linuxdo_login_page(url_login_page) is True


@pytest.mark.asyncio
async def test_seed_linuxdo_cookies_respects_rotated_session_and_hash(tmp_path):
	from unittest.mock import AsyncMock

	from utils.oauth_agentrouter import _seed_linuxdo_cookies_if_needed

	context = MagicMock()
	context.cookies = AsyncMock(return_value=[])
	context.add_cookies = AsyncMock()

	seeded_1 = await _seed_linuxdo_cookies_if_needed(context, tmp_path, 'secret_v1', {'_t': 'secret_v1'})
	assert seeded_1 is True
	assert context.add_cookies.await_count == 1
	hash_content = (tmp_path / '.linuxdo_session_hash').read_text(encoding='utf-8')
	assert 'secret_v1' not in hash_content

	context.cookies = AsyncMock(return_value=[{'name': '_t', 'value': 'rotated_t', 'domain': '.linux.do'}])
	seeded_2 = await _seed_linuxdo_cookies_if_needed(context, tmp_path, 'secret_v1', {'_t': 'secret_v1'})
	assert seeded_2 is False
	assert context.add_cookies.await_count == 1

	seeded_3 = await _seed_linuxdo_cookies_if_needed(context, tmp_path, 'secret_v2', {'_t': 'secret_v2'})
	assert seeded_3 is True
	assert context.add_cookies.await_count == 2


@pytest.mark.asyncio
async def test_authorize_linuxdo_uses_persistent_profile_and_broad_approve(monkeypatch, tmp_path):
	from unittest.mock import AsyncMock

	from utils.oauth_agentrouter import AgentRouterOAuthClient

	monkeypatch.setenv('CHECKIN_BROWSER_PROFILE_DIR', str(tmp_path))
	captured_routes = []
	visited_urls = []

	page = MagicMock()
	page.url = 'https://linux.do/'
	page.title = AsyncMock(return_value='LINUX DO')

	async def fake_route(pattern, handler):
		captured_routes.append((pattern, handler))

	async def fake_goto(url, wait_until='domcontentloaded', timeout=60000):
		visited_urls.append(url)
		page.url = url

	approve_loc = MagicMock()
	approve_loc.count = AsyncMock(return_value=1)
	approve_loc.first = MagicMock()
	approve_loc.first.is_visible = AsyncMock(return_value=True)

	async def fake_click():
		_, handler = captured_routes[0]
		route = MagicMock()
		route.request.url = 'https://agentrouter.org/oauth/linuxdo?code=ld_code_777&state=st_1'
		route.abort = AsyncMock()
		route.continue_ = AsyncMock()
		await handler(route)

	approve_loc.first.click = AsyncMock(side_effect=fake_click)
	empty_loc = MagicMock()
	empty_loc.count = AsyncMock(return_value=0)

	page.route = AsyncMock(side_effect=fake_route)
	page.goto = AsyncMock(side_effect=fake_goto)
	page.evaluate = AsyncMock(return_value='')
	page.wait_for_timeout = AsyncMock()
	page.locator = MagicMock(side_effect=lambda sel: approve_loc if sel == 'button:has-text("允许")' else empty_loc)

	context = MagicMock()
	context.cookies = AsyncMock(return_value=[])
	context.add_cookies = AsyncMock()
	context.new_page = AsyncMock(return_value=page)
	context.close = AsyncMock()

	launch_calls = []

	async def fake_launch_context(settings, *, use_proxy=False):
		launch_calls.append((settings, use_proxy))
		return context

	monkeypatch.setattr('utils.oauth_agentrouter.launch_login_context', fake_launch_context)
	monkeypatch.setattr('utils.oauth_agentrouter.prepare_browser_page', AsyncMock())

	oauth = AgentRouterOAuthClient(domain='https://agentrouter.org')
	code = await oauth.authorize_linuxdo(
		'_t=tok_123', 'st_1', use_proxy=True, account_name='AgentRouter-LinuxDo', timeout_seconds=5
	)

	assert code == 'ld_code_777'
	assert len(launch_calls) == 1
	assert launch_calls[0][0].persist_profile is True
	assert launch_calls[0][0].profile_dir == tmp_path / 'linuxdo' / 'AgentRouter-LinuxDo'
	assert launch_calls[0][1] is True
	assert any('connect.linux.do/oauth2/authorize' in u for u in visited_urls)
	context.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_authorize_linuxdo_saves_forced_screenshot_on_expiry(monkeypatch, tmp_path):
	from unittest.mock import AsyncMock

	from utils.oauth_agentrouter import AgentRouterOAuthClient

	monkeypatch.setenv('CHECKIN_BROWSER_PROFILE_DIR', str(tmp_path))
	monkeypatch.setenv('DEBUG_MODE', 'false')
	screenshot_calls = []

	page = MagicMock()
	page.url = 'https://linux.do/login'
	page.title = AsyncMock(return_value='登录 - LINUX DO')
	page.route = AsyncMock()
	page.goto = AsyncMock()
	page.wait_for_timeout = AsyncMock()

	context = MagicMock()
	context.cookies = AsyncMock(return_value=[])
	context.add_cookies = AsyncMock()
	context.new_page = AsyncMock(return_value=page)
	context.close = AsyncMock()

	async def fake_screenshot(p, provider, account_name, label, *, force=False):
		screenshot_calls.append((provider, account_name, label, force))

	monkeypatch.setattr('utils.oauth_agentrouter.launch_login_context', AsyncMock(return_value=context))
	monkeypatch.setattr('utils.oauth_agentrouter.prepare_browser_page', AsyncMock())
	monkeypatch.setattr('utils.oauth_agentrouter.save_login_screenshot', fake_screenshot)

	oauth = AgentRouterOAuthClient(domain='https://agentrouter.org')
	with pytest.raises(RuntimeError, match='Linux DO 会话已失效'):
		await oauth.authorize_linuxdo('_t=expired_tok', 'st_2', account_name='AgentRouter-LinuxDo')

	assert screenshot_calls == [('linuxdo', 'AgentRouter-LinuxDo', 'linuxdo-expired', True)]
	context.close.assert_awaited_once()
