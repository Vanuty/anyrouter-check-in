"""AgentRouter OAuth 静默鉴权与签到重登引擎。

AgentRouter 没有独立的签到按钮/接口，额度只在 OAuth 登录/鉴权回调中由服务端自动发放。
本模块通过第三方平台（GitHub / Linux DO）静默换取授权码 code，直连回调接口触发发奖，
彻底规避阿里云 ESA WAF 的 Web 登录页霸下滑块拦截，并将执行耗时从数分钟压缩至秒级。
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

from utils.browser import (
	launch_login_context,
	load_browser_login_settings,
	prepare_browser_page,
	save_login_screenshot,
)
from utils.headers import get_browser_headers

logger = logging.getLogger(__name__)

# 官方客户端 ID 默认备用值
DEFAULT_GITHUB_CLIENT_ID = 'Ov23lidtiR4LeVZvVRNL'
DEFAULT_LINUXDO_CLIENT_ID = 'KZUecGfhhDZMVnv8UtEdhOhf9sNOhqVX'

GITHUB_HOST = 'https://github.com'
LINUXDO_HOST = 'https://linux.do'
LINUXDO_CONNECT_HOST = 'https://connect.linux.do'
LINUXDO_CALLBACK_PATH = '/oauth/linuxdo'

CF_CHALLENGE_WAIT_SECONDS = 90
OAUTH_APPROVE_WAIT_SECONDS = 240
CF_WAIT_MS = 2000
CF_WAIT_ROUNDS = CF_CHALLENGE_WAIT_SECONDS * 1000 // CF_WAIT_MS
APPROVE_CLICK_COOLDOWN_SECONDS = 10.0
GOTO_ATTEMPTS = 3
RATE_LIMIT_ATTEMPTS = 4
RATE_LIMIT_BACKOFF_SECONDS = 10
LINUXDO_SESSION_HASH_FILE = '.linuxdo_session_hash'
LINUXDO_APPROVE_SELECTORS = (
	'a[href*="/oauth2/approve"]',
	'button:has-text("允许")',
	'a:has-text("允许")',
	'button:has-text("Authorize")',
	'a:has-text("Authorize")',
	'button:has-text("同意")',
	'input[type="submit"]',
)
LINUXDO_LOGIN_MARKERS = (
	'#login-account-name',
	'#login-account-password',
	'#login-button',
	'form[action*="/session"]',
)


def build_github_cookies(session_value: str) -> dict[str, str]:
	"""根据 GitHub user_session 构造标准会话 Cookie。"""
	val = (session_value or '').strip()
	cookies: dict[str, str] = {}
	if val:
		cookies['user_session'] = val
		cookies['logged_in'] = 'yes'
		cookies['__Host-user_session_same_site'] = val
	return cookies


def extract_code_from_location(location: str | None) -> str | None:
	"""从 302 重定向 Location 中提取授权码 code；跳回登录页说明会话已失效。"""
	if not location or 'code=' not in location:
		return None
	if location.startswith(f'{GITHUB_HOST}/login') or '/login' in location:
		return None
	query = parse_qs(urlparse(location).query)
	codes = query.get('code')
	return codes[0] if codes else None


def parse_cookie_string(cookie_str: str) -> dict[str, str]:
	"""解析形如 'name1=val1; name2=val2' 或单值形式，保留值原样。"""
	pairs: dict[str, str] = {}
	if not cookie_str:
		return pairs
	text = cookie_str.strip()
	if '=' not in text:
		# 单一 token 默认归入 _t
		return {'_t': text}
	for part in text.split(';'):
		name, sep, val = part.strip().partition('=')
		if sep and name:
			pairs[name.strip()] = val.strip()
	return pairs


async def _goto_with_retry(page, url: str) -> None:
	for attempt in range(GOTO_ATTEMPTS):
		try:
			await page.goto(url, wait_until='domcontentloaded', timeout=60000)
			return
		except Exception:
			if attempt == GOTO_ATTEMPTS - 1:
				raise
			await page.wait_for_timeout(3000)


def _is_cloudflare_challenge(url: str, title: str) -> bool:
	"""判断当前页面是否仍处于 Cloudflare 质询或跳转中。"""
	lower_url = (url or '').lower()
	if '__cf_chl_' in lower_url or '/cdn-cgi/challenge-platform' in lower_url:
		return True
	clean_title = (title or '').strip()
	if not clean_title:
		return True
	lower_title = clean_title.lower()
	return any(
		marker in clean_title or marker in lower_title
		for marker in ('请稍候', 'just a moment', 'checking your browser', 'attention required')
	)


async def _wait_out_challenge(page, *, timeout_seconds: float = CF_CHALLENGE_WAIT_SECONDS) -> None:
	"""等待 Cloudflare 挑战页（'请稍候…'、'Just a moment' 或 '__cf_chl_' 跳转）完成。"""
	deadline = time.monotonic() + timeout_seconds
	while time.monotonic() < deadline:
		url = getattr(page, 'url', '') or ''
		try:
			title = await page.title()
		except Exception:
			title = ''
		if not _is_cloudflare_challenge(url, title):
			return
		await page.wait_for_timeout(CF_WAIT_MS)


async def _is_linuxdo_login_page(page) -> bool:
	"""检测 Linux DO 会话是否失效并跳转或渲染至登录页（排除 sso_provider 回调路径）。"""
	url = getattr(page, 'url', '') or ''
	path = urlparse(url).path.lower().rstrip('/')
	if path.startswith('/login') or path in {'/session', '/session/new'}:
		return True
	for selector in LINUXDO_LOGIN_MARKERS:
		try:
			locator = page.locator(selector)
			if await locator.count() > 0 and await locator.first.is_visible():
				return True
		except Exception:  # nosec B112
			continue
	return False


async def _click_linuxdo_approve(page) -> bool:
	"""尝试点击 Linux DO OAuth 授权确认按钮或链接。"""
	for selector in LINUXDO_APPROVE_SELECTORS:
		try:
			locator = page.locator(selector)
			if await locator.count() > 0:
				target = locator.first
				if await target.is_visible():
					await target.click()
					return True
		except Exception:  # nosec B112
			continue
	return False


async def _has_redirect_uri_error(page) -> bool:
	"""检查页面是否提示 unauthorized_client 或 redirect_uri 不匹配。"""
	try:
		text = await page.evaluate('() => (document.body?.innerText || "").toLowerCase()')
		if isinstance(text, str) and ('unauthorized_client' in text or 'redirect_uri' in text):
			return True
	except Exception:  # nosec B110
		pass
	return False


async def _seed_linuxdo_cookies_if_needed(
	context,
	profile_dir: Path,
	linuxdo_session_token: str,
	cookies: dict[str, str],
) -> bool:
	"""仅在持久化 Profile 尚未登录或静态 linuxdo_session 发生变更时注入 Cookie，保留服务端轮换后的 _t/_forum_session 与 cf_clearance。"""
	token_hash = hashlib.sha256(linuxdo_session_token.strip().encode('utf-8')).hexdigest()
	hash_file = profile_dir / LINUXDO_SESSION_HASH_FILE
	existing_hash = ''
	try:
		if hash_file.exists():
			existing_hash = hash_file.read_text(encoding='utf-8').strip()
	except OSError:
		existing_hash = ''

	has_persisted_t = False
	try:
		existing_cookies = await context.cookies()
		has_persisted_t = any(
			c.get('name') == '_t' and c.get('value') and 'linux.do' in (c.get('domain') or '') for c in existing_cookies
		)
	except Exception:  # nosec B110
		has_persisted_t = False

	if has_persisted_t and existing_hash == token_hash:
		print('[INFO] Linux DO: Reusing persisted session & cf_clearance cookies from browser profile')
		return False

	await context.add_cookies(
		[
			{
				'name': name,
				'value': value,
				'domain': '.linux.do',
				'path': '/',
				'secure': True,
				'httpOnly': True,
			}
			for name, value in cookies.items()
		]
	)
	try:
		profile_dir.mkdir(parents=True, exist_ok=True)
		hash_file.write_text(token_hash, encoding='utf-8')
	except OSError:
		pass
	return True


class AgentRouterOAuthClient:
	"""AgentRouter OAuth 静默鉴权客户端"""

	def __init__(
		self,
		domain: str = 'https://agentrouter.org',
		*,
		backup_domain: str = 'https://ps.air-outer.com',
		github_client_id: str = DEFAULT_GITHUB_CLIENT_ID,
		linuxdo_client_id: str = DEFAULT_LINUXDO_CLIENT_ID,
	) -> None:
		self.domain = domain.rstrip('/')
		self.backup_domain = backup_domain.rstrip('/')
		self.github_client_id = github_client_id
		self.linuxdo_client_id = linuxdo_client_id

	def _get_json_with_retry(self, client: httpx.Client, url: str, *, params: dict | None = None) -> dict:
		"""请求 JSON 并处理 AgentRouter 429 限流指数退避。"""
		headers = get_browser_headers(domain=self.domain)
		for attempt in range(RATE_LIMIT_ATTEMPTS):
			resp = client.get(url, params=params, headers=headers)
			if resp.status_code != 429:
				resp.raise_for_status()
				try:
					return resp.json()
				except Exception as e:
					raise RuntimeError(f'响应非有效 JSON (HTTP {resp.status_code}): {resp.text[:120]}') from e
			if attempt == RATE_LIMIT_ATTEMPTS - 1:
				raise RuntimeError(f'AgentRouter 限流 (429)，重试多次后仍未恢复: {url}')
			backoff = RATE_LIMIT_BACKOFF_SECONDS * (attempt + 1)
			print(f'[WARN] AgentRouter 429 限流，等待 {backoff} 秒后重试...')
			time.sleep(backoff)
		return {}

	def fetch_oauth_state(self, client: httpx.Client) -> str:
		"""请求平台获取签名 OAuth state。

		带上旧 session 请求 state 会被服务端判定为 'state is empty or not same'，
		因此在此步骤强制使用干净的临时 Cookie 会话。
		"""
		# 尝试从 /api/status 动态刷新客户端 ID
		try:
			status_url = f'{self.domain}/api/status'
			status_body = self._get_json_with_retry(client, status_url)
			data = status_body.get('data') or {}
			if data.get('github_client_id'):
				self.github_client_id = data['github_client_id']
			if data.get('linuxdo_client_id'):
				self.linuxdo_client_id = data['linuxdo_client_id']
		except Exception as e:
			logger.debug(f'动态获取 OAuth client_id 失败，使用内置默认 ID: {e}')

		# 临时保存已有 cookies，用干净上下文获取 state
		saved_session = client.cookies.get('session')
		if 'session' in client.cookies:
			del client.cookies['session']
		try:
			url = f'{self.domain}/api/oauth/state'
			params = {'mode': 'login'}
			try:
				body = self._get_json_with_retry(client, url, params=params)
			except Exception:
				# 备用源站镜像降级
				self.domain = self.backup_domain
				url = f'{self.domain}/api/oauth/state'
				body = self._get_json_with_retry(client, url, params=params)

			if not body.get('success') or not body.get('data'):
				raise RuntimeError(f'获取 OAuth state 失败: {body.get("message")}')
			return str(body['data'])
		finally:
			if saved_session:
				client.cookies.set('session', saved_session)

	def authorize_github(
		self,
		github_session_token: str,
		state: str,
		*,
		proxy_url: str | None = None,
	) -> str:
		"""通过 GitHub 携带 user_session 申请授权并静默提取 code（耗时 <1 秒）。"""
		client_kwargs: dict[str, Any] = {'follow_redirects': False, 'timeout': 30.0}
		if proxy_url:
			client_kwargs['proxy'] = proxy_url

		cookies = build_github_cookies(github_session_token)
		headers = get_browser_headers(domain=GITHUB_HOST)
		authorize_url = f'{GITHUB_HOST}/login/oauth/authorize'
		params = {
			'client_id': self.github_client_id,
			'state': state,
			'scope': 'user:email',
		}

		with httpx.Client(**client_kwargs) as client:
			resp = client.get(authorize_url, params=params, cookies=cookies, headers=headers)
			location = resp.headers.get('location') or ''
			code = extract_code_from_location(location)
			if code:
				return code

			if 'code=' in resp.text:
				code_match = re.search(r'code=([a-zA-Z0-9_-]+)', resp.text)
				if code_match:
					return code_match.group(1)

			if resp.status_code in (301, 302, 303):
				if location.startswith(f'{GITHUB_HOST}/login'):
					raise RuntimeError('GitHub 会话已失效（跳转至登录页），请更新 github_session')
				raise RuntimeError(f'GitHub 未返回授权码，重定向地址: {location[:150]}')

			# 首次授权表单处理
			if resp.status_code == 200 and 'action=' in resp.text:
				action_match = re.search(r'<form[^>]+action="([^"]+)"', resp.text)
				if action_match:
					form_action = action_match.group(1)
					if not form_action.startswith('http'):
						form_action = GITHUB_HOST + form_action
					payload: dict[str, str] = {'authorize': '1'}
					for tag in re.findall(r'<input[^>]*>', resp.text):
						if 'type="hidden"' not in tag:
							continue
						n = re.search(r'name="([^"]+)"', tag)
						v = re.search(r'value="([^"]*)"', tag)
						if n:
							payload[n.group(1)] = v.group(1) if v else ''

					post_resp = client.post(form_action, data=payload, cookies=cookies, headers=headers)
					post_loc = post_resp.headers.get('location') or ''
					code = extract_code_from_location(post_loc)
					if code:
						return code

			title_m = re.search(r'<title>(.*?)</title>', resp.text, re.I)
			title = title_m.group(1) if title_m else 'No title'
			sample_text = re.sub(r'\s+', ' ', resp.text[:400])
			raise RuntimeError(f'未能从 GitHub 获取授权码 (HTTP {resp.status_code}, title: {title}): {sample_text}')

	async def authorize_linuxdo(
		self,
		linuxdo_session_token: str,
		state: str,
		*,
		use_proxy: bool = False,
		account_name: str = 'default',
		redirect_uri: str | None = None,
		timeout_seconds: float = OAUTH_APPROVE_WAIT_SECONDS,
	) -> str:
		"""通过 CloakBrowser 持久化 Profile 穿透 Cloudflare 质询并靶向截获 Linux DO 授权码。"""
		cookies = parse_cookie_string(linuxdo_session_token)
		if not cookies:
			raise RuntimeError('linuxdo_session 格式无效，请提供 _t 或 _forum_session')

		settings = load_browser_login_settings(account_name, 'linuxdo', persist_profile=True)
		context = await launch_login_context(settings, use_proxy=use_proxy)
		captured: list[str] = []

		async def capture(route) -> None:
			c = extract_code_from_location(route.request.url)
			if c:
				captured.append(c)
				await route.abort()
			else:
				await route.continue_()

		page = None
		try:
			await _seed_linuxdo_cookies_if_needed(context, settings.profile_dir, linuxdo_session_token, cookies)

			page = await context.new_page()
			callback_paths = {LINUXDO_CALLBACK_PATH}
			if redirect_uri:
				parsed_cb = urlparse(redirect_uri).path
				if parsed_cb:
					callback_paths.add(parsed_cb)
			for cb_path in callback_paths:
				await page.route(f'**{cb_path}**', capture)
			await prepare_browser_page(page)

			# 先访问 linux.do 过 Cloudflare 质询拿 cf_clearance
			await _goto_with_retry(page, f'{LINUXDO_HOST}/')
			await _wait_out_challenge(page)
			if await _is_linuxdo_login_page(page):
				await save_login_screenshot(page, 'linuxdo', account_name, 'linuxdo-expired', force=True)
				raise RuntimeError('Linux DO 会话已失效（被跳转至登录页），请更新 linuxdo_session')

			# 跳转授权申请
			params: dict[str, str] = {
				'response_type': 'code',
				'client_id': self.linuxdo_client_id,
				'state': state,
			}
			if redirect_uri:
				params['redirect_uri'] = redirect_uri
			await _goto_with_retry(page, f'{LINUXDO_CONNECT_HOST}/oauth2/authorize?{urlencode(params)}')
			await _wait_out_challenge(page)

			deadline = time.monotonic() + timeout_seconds
			last_approve_click_at: float | None = None
			retried_with_redirect_uri = redirect_uri is not None

			while time.monotonic() < deadline:
				if captured:
					return captured[0]
				url_code = extract_code_from_location(getattr(page, 'url', '') or '')
				if url_code:
					return url_code

				curr_url = getattr(page, 'url', '') or ''
				try:
					curr_title = await page.title()
				except Exception:
					curr_title = ''
				if _is_cloudflare_challenge(curr_url, curr_title):
					await _wait_out_challenge(page)
					continue

				if await _is_linuxdo_login_page(page):
					await save_login_screenshot(page, 'linuxdo', account_name, 'linuxdo-expired', force=True)
					raise RuntimeError('Linux DO 会话已失效（被跳转至登录页），请更新 linuxdo_session')

				if not retried_with_redirect_uri and await _has_redirect_uri_error(page):
					retried_with_redirect_uri = True
					fallback_params = {
						'response_type': 'code',
						'client_id': self.linuxdo_client_id,
						'state': state,
						'redirect_uri': f'{self.domain}{LINUXDO_CALLBACK_PATH}',
					}
					await _goto_with_retry(
						page, f'{LINUXDO_CONNECT_HOST}/oauth2/authorize?{urlencode(fallback_params)}'
					)
					await _wait_out_challenge(page)
					continue

				now = time.monotonic()
				if last_approve_click_at is None or now - last_approve_click_at >= APPROVE_CLICK_COOLDOWN_SECONDS:
					if await _click_linuxdo_approve(page):
						last_approve_click_at = now

				await page.wait_for_timeout(CF_WAIT_MS)

			if captured:
				return captured[0]
			url_code = extract_code_from_location(getattr(page, 'url', '') or '')
			if url_code:
				return url_code
			await save_login_screenshot(page, 'linuxdo', account_name, 'linuxdo-oauth-error', force=True)
			raise RuntimeError(f'Linux DO 未能获取授权码（停在 {page.url[:60]}）')
		finally:
			await context.close()

	def callback_login(
		self,
		client: httpx.Client,
		*,
		provider: str,
		code: str,
		state: str,
	) -> tuple[bool, dict[str, Any], bool, str]:
		"""携带授权码触发 AgentRouter 登录回调以激活签到发奖。"""
		url = f'{self.domain}/api/oauth/{provider}'
		params = {'code': code, 'state': state, 'mode': 'login'}

		body = self._get_json_with_retry(client, url, params=params)
		if not body.get('success'):
			return False, {}, False, body.get('message', 'OAuth 回调登录失败')

		data = body.get('data') or {}
		checked_in = bool(data.get('checked_in'))
		return True, data, checked_in, body.get('message', '')
