#!/usr/bin/env python3
"""
AnyRouter.top 自动签到脚本
"""

import asyncio
import hashlib
import json
import os
import random
import sys
from datetime import datetime

if hasattr(sys.stdout, 'reconfigure'):
	sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, 'reconfigure'):
	sys.stderr.reconfigure(line_buffering=True)

from dataclasses import replace

import httpx
from cloakbrowser import launch_async
from dotenv import load_dotenv

from utils.browser import (
	BrowserAuthCapture,
	BrowserLoginResult,
	has_session_cookie,
	is_logged_in,
	launch_login_context,
	load_browser_login_settings,
	login_with_email_form,
	navigate_login_page,
	prepare_browser_page,
	save_login_screenshot,
	take_pending_screenshots,
	verify_browser_login,
	wait_for_waf_ready,
)
from utils.config import NEW_API_CHECKIN_PATH, AccountConfig, AppConfig, load_accounts_config
from utils.debug import debug_print, is_debug_enabled
from utils.headers import get_browser_headers
from utils.newapi import (
	NEW_API_REFRESH_COOKIE_NAME,
	CheckinResult,
	exchange_refresh_cookie,
	execute_new_api_checkin,
)
from utils.notify import notify
from utils.oauth_agentrouter import (
	DEFAULT_GITHUB_CLIENT_ID,
	DEFAULT_LINUXDO_CLIENT_ID,
	RATE_LIMIT_ATTEMPTS,
	RATE_LIMIT_BACKOFF_SECONDS,
	AgentRouterOAuthClient,
)
from utils.proxy import get_playwright_proxy, get_proxy_server

load_dotenv()

BALANCE_HASH_FILE = 'balance_hash.txt'


def load_balance_hash():
	"""加载余额hash"""
	try:
		if os.path.exists(BALANCE_HASH_FILE):
			with open(BALANCE_HASH_FILE, 'r', encoding='utf-8') as f:
				return f.read().strip()
	except Exception:  # nosec B110
		pass
	return None


def save_balance_hash(balance_hash):
	"""保存余额hash"""
	try:
		with open(BALANCE_HASH_FILE, 'w', encoding='utf-8') as f:
			f.write(balance_hash)
	except Exception as e:
		print(f'Warning: Failed to save balance hash: {e}')


def generate_balance_hash(balances):
	"""生成余额数据的hash"""
	simple_balances = (
		{k: {'quota': v.get('quota'), 'used': v.get('used')} for k, v in balances.items()} if balances else {}
	)
	balance_json = json.dumps(simple_balances, sort_keys=True, separators=(',', ':'))
	return hashlib.sha256(balance_json.encode('utf-8')).hexdigest()[:16]


def parse_cookies(cookies_data):
	"""解析 cookies 数据"""
	if isinstance(cookies_data, dict):
		return cookies_data

	if isinstance(cookies_data, str):
		cookies_dict = {}
		for cookie in cookies_data.split(';'):
			if '=' in cookie:
				key, value = cookie.strip().split('=', 1)
				cookies_dict[key] = value
		return cookies_dict
	return {}


async def get_waf_cookies_with_browser(
	account_name: str,
	login_url: str,
	required_cookies: list[str],
	*,
	use_proxy: bool = False,
):
	"""使用浏览器获取 WAF cookies"""
	print(f'[PROCESSING] {account_name}: Starting browser to get WAF cookies...')

	launch_kwargs: dict = {'headless': True}
	proxy = get_playwright_proxy(use_proxy=use_proxy)
	if proxy:
		launch_kwargs['proxy'] = proxy
	browser = await launch_async(**launch_kwargs)

	try:
		page = await browser.new_page()
		await prepare_browser_page(page)
		print(f'[PROCESSING] {account_name}: Access login page to get initial cookies...')

		await page.goto(login_url, wait_until='domcontentloaded')
		await wait_for_waf_ready(page)

		cookies = await page.context.cookies()

		waf_cookies = {}
		for cookie in cookies:
			cookie_name = cookie.get('name')
			cookie_value = cookie.get('value')
			if cookie_name in required_cookies and cookie_value is not None:
				waf_cookies[cookie_name] = cookie_value

		print(f'[INFO] {account_name}: Got {len(waf_cookies)} WAF cookies')

		missing_cookies = [c for c in required_cookies if c not in waf_cookies]

		if missing_cookies:
			print(f'[FAILED] {account_name}: Missing WAF cookies: {missing_cookies}')
			await browser.close()
			return None

		print(f'[SUCCESS] {account_name}: Successfully got all WAF cookies')
		await browser.close()
		return waf_cookies

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred while getting WAF cookies: {e}')
		await browser.close()
		return None


async def login_with_credentials(
	account_name: str,
	provider_config,
	provider_name: str,
	email: str,
	password: str,
	*,
	domain_override: str | None = None,
) -> BrowserLoginResult | None:
	"""使用邮箱/用户名密码通过浏览器登录，返回 cookies、api_user、user_profile 与可选 access_token。"""
	print(f'[PROCESSING] {account_name}: Logging in with credentials...')

	primary_domain = (domain_override or provider_config.domain).rstrip('/')
	backup_domain = (getattr(provider_config, 'backup_domain', None) or '').rstrip('/')
	candidate_domains = [primary_domain]
	if not domain_override and backup_domain and backup_domain != primary_domain:
		candidate_domains.append(backup_domain)

	settings = load_browser_login_settings(
		account_name,
		provider_name,
		persist_profile=provider_config.persist_profile,
	)
	timeout_ms = settings.wait_timeout_ms

	debug_print(
		f'[INFO] {account_name}: Browser profile={settings.profile_dir}, '
		f'persist={settings.persist_profile}, headless={settings.headless}, '
		f'humanize={settings.humanize}, timeout={timeout_ms}ms'
	)

	print(
		f'[INFO] {account_name}: Provider proxy={"enabled" if provider_config.use_proxy else "disabled"} '
		f'({provider_name})'
	)

	try:
		context = await launch_login_context(settings, use_proxy=provider_config.use_proxy)
	except Exception as e:
		print(f'[FAILED] {account_name}: Browser launch failed: {e}')
		return None

	page = None
	capture = None
	try:
		page = await context.new_page()
		await prepare_browser_page(page)
		capture = BrowserAuthCapture(page)

		active_domain = primary_domain
		for idx, domain_candidate in enumerate(candidate_domains):
			login_url = f'{domain_candidate}{provider_config.login_path}'
			try:
				await navigate_login_page(
					page,
					login_url,
					timeout_ms,
					provider=provider_name,
					account_name=account_name,
				)
				active_domain = domain_candidate
				break
			except Exception as nav_exc:
				if idx < len(candidate_domains) - 1:
					print(
						f'[WARN] {account_name}: Primary domain {domain_candidate} navigation failed '
						f'({nav_exc}), trying backup domain...'
					)
					continue
				raise

		if not await is_logged_in(page):
			if await has_session_cookie(page):
				print(f'[WARN] {account_name}: Stale session cookie on login page, forcing email login')
			await save_login_screenshot(page, provider_name, account_name, 'before-email-login')
			await login_with_email_form(
				page,
				email,
				password,
				timeout_ms,
				provider=provider_name,
				account_name=account_name,
			)
		else:
			print(f'[INFO] {account_name}: Browser profile already logged in')

		console_url = f'{active_domain}{provider_config.console_path}'
		user_profile = await verify_browser_login(page, console_url, timeout_ms, capture=capture)

		if not user_profile:
			cookies = await context.cookies()
			cookie_names = [c.get('name') for c in cookies if c.get('name')]
			print(f'[FAILED] {account_name}: Login failed - user session not verified')
			debug_print(f'[INFO] {account_name}: Current URL: {page.url}')
			debug_print(f'[INFO] {account_name}: Got cookies: {cookie_names}')
			await save_login_screenshot(page, provider_name, account_name, 'not-authenticated', force=True)
			return None

		# 在真实浏览器环境内主动触发一次签到，避免外部 httpx 被 ESA WAF 拦截 403（仅用于旧版手动签到接口）
		if provider_config.needs_manual_check_in() and provider_config.sign_in_path != NEW_API_CHECKIN_PATH:
			try:
				sign_res = await page.evaluate('''async () => {
					try {
						const r = await fetch('/api/user/sign_in', {
							method: 'POST',
							headers: {'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
						});
						return await r.json();
					} catch (e) {
						return { success: false, error: String(e) };
					}
				}''')
				if sign_res and (sign_res.get('ret') == 1 or sign_res.get('code') == 0 or sign_res.get('success')):
					print(f'[SUCCESS] {account_name}: Browser-native check-in completed: {sign_res.get("message", "success")}')
				elif sign_res and any(k in str(sign_res.get('message', '')).lower() for k in ['已经签到', '已签到', '重复签到', 'already']):
					print(f'[INFO] {account_name}: Browser check-in: already checked in today')
			except Exception as e:
				debug_print(f'[DEBUG] Browser-native check-in evaluation notice: {e}')

		cookies = await context.cookies()
		all_cookies = {
			cookie.get('name'): cookie.get('value') for cookie in cookies if cookie.get('name') and cookie.get('value')
		}
		api_user = str(user_profile['id']) if user_profile.get('id') is not None else None
		access_token = capture.access_token

		success_msg = f'[SUCCESS] {account_name}: Login successful, got {len(all_cookies)} cookies'
		if access_token:
			success_msg += ' + access_token'
		if is_debug_enabled() and api_user:
			success_msg += f', api_user={api_user}'
		print(success_msg)
		return BrowserLoginResult(
			cookies=all_cookies,
			api_user=api_user,
			user_profile=user_profile,
			access_token=access_token,
		)

	except Exception as e:
		print(f'[FAILED] {account_name}: Error during login: {e}')
		if page is not None:
			await save_login_screenshot(page, provider_name, account_name, 'login-error', force=True)
		return None
	finally:
		if capture is not None:
			capture.detach()
		await context.close()


def get_user_info(client, headers, user_info_url: str):
	"""获取用户信息"""
	try:
		response = client.get(user_info_url, headers=headers, timeout=30)

		if response.status_code == 200:
			data = response.json()
			if data.get('success'):
				user_data = data.get('data', {})
				quota = round(user_data.get('quota', 0) / 500000, 2)
				used_quota = round(user_data.get('used_quota', 0) / 500000, 2)
				return {
					'success': True,
					'quota': quota,
					'used_quota': used_quota,
					'display': f':money: Current balance: ${quota}, Used: ${used_quota}',
				}
		return {'success': False, 'error': f'Failed to get user info: HTTP {response.status_code}'}
	except Exception as e:
		return {'success': False, 'error': f'Failed to get user info: {str(e)[:50]}...'}


async def prepare_cookies(account_name: str, provider_config, user_cookies: dict) -> dict | None:
	"""准备请求所需的 cookies（可能包含 WAF cookies）"""
	waf_cookies = {}

	if provider_config.needs_waf_cookies():
		login_url = f'{provider_config.domain}{provider_config.login_path}'
		waf_cookies = await get_waf_cookies_with_browser(
			account_name,
			login_url,
			provider_config.waf_cookie_names,
			use_proxy=provider_config.use_proxy,
		)
		if not waf_cookies:
			print(f'[FAILED] {account_name}: Unable to get WAF cookies')
			return None
	else:
		print(f'[INFO] {account_name}: Bypass WAF not required, using user cookies directly')

	return {**waf_cookies, **user_cookies}


def login_with_newapi_password(
	client: httpx.Client,
	account_name: str,
	provider_config,
	account: AccountConfig,
	headers: dict,
) -> tuple[str | None, str | None]:
	"""使用用户名密码调用新版 NewAPI 登录接口，返回 (access_token_or_empty, api_user_id)。"""
	login_id = account.username or account.email
	login_api_path = getattr(provider_config, 'login_api_path', '/api/user/login')
	login_url = f'{provider_config.domain.rstrip("/")}{login_api_path}'
	print(f'[NETWORK] {account_name}: Logging in via NewAPI password endpoint')
	try:
		response = client.post(
			login_url,
			params={'turnstile': ''},
			json={'username': login_id, 'password': account.password},
			headers=headers,
			timeout=30,
		)
		if response.status_code != 200:
			print(f'[WARN] {account_name}: NewAPI password login returned HTTP {response.status_code}')
			return None, None
		payload = response.json()
	except Exception as e:
		print(f'[WARN] {account_name}: NewAPI password login failed - {str(e)[:60]}')
		return None, None

	if not isinstance(payload, dict) or not payload.get('success'):
		msg = payload.get('message', '') if isinstance(payload, dict) else ''
		print(f'[WARN] {account_name}: NewAPI password login rejected: {msg}')
		return None, None

	data = payload.get('data')
	token = str(data['access_token']) if isinstance(data, dict) and data.get('access_token') else ''
	user_id = str(data['id']) if isinstance(data, dict) and data.get('id') is not None else None
	print(f'[SUCCESS] {account_name}: NewAPI password login successful')
	return token, user_id


def execute_check_in(client, account_name: str, provider_config, headers: dict):
	"""执行签到请求"""
	print(f'[NETWORK] {account_name}: Executing check-in')

	checkin_headers = headers.copy()
	checkin_headers.update({'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})

	sign_in_url = f'{provider_config.domain}{provider_config.sign_in_path}'
	response = client.post(sign_in_url, headers=checkin_headers, timeout=30)

	print(f'[RESPONSE] {account_name}: Response status code {response.status_code}')

	if response.status_code == 200:
		try:
			result = response.json()
			if result.get('ret') == 1 or result.get('code') == 0 or result.get('success'):
				print(f'[SUCCESS] {account_name}: Check-in successful!')
				return True
			else:
				error_msg = result.get('msg', result.get('message', 'Unknown error'))
				already_checked_keywords = ['已经签到', '已签到', '重复签到', 'already checked', 'already signed']
				if any(keyword in error_msg.lower() for keyword in already_checked_keywords):
					print(f'[SUCCESS] {account_name}: Already checked in today')
					return True
				print(f'[FAILED] {account_name}: Check-in failed - {error_msg}')
				return False
		except json.JSONDecodeError:
			if 'success' in response.text.lower():
				print(f'[SUCCESS] {account_name}: Check-in successful!')
				return True
			else:
				print(f'[FAILED] {account_name}: Check-in failed - Invalid response format')
				return False
	else:
		print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}')
		return False


def format_check_in_notification(detail: dict) -> str:
	"""格式化签到通知消息"""
	lines = [
		f'[CHECK-IN] {detail["name"]}',
		'  ━━━━━━━━━━━━━━━━━━━━',
		'  签到前',
		f'     余额: ${detail["before_quota"]:.2f}  |  累计消耗: ${detail["before_used"]:.2f}',
		'  签到后',
		f'     余额: ${detail["after_quota"]:.2f}  |  累计消耗: ${detail["after_used"]:.2f}',
	]

	has_reward = detail['check_in_reward'] != 0
	has_usage = detail['usage_increase'] != 0

	if has_reward or has_usage:
		lines.append('  ━━━━━━━━━━━━━━━━━━━━')

		if not has_reward and has_usage:
			lines.append('  今日已签到（期间有使用）')

		if has_reward:
			lines.append(f'  签到获得: +${detail["check_in_reward"]:.2f}')

		if has_usage:
			lines.append(f'  期间消耗: ${detail["usage_increase"]:.2f}')

		if detail['balance_change'] != 0:
			change_symbol = '+' if detail['balance_change'] > 0 else ''
			lines.append(f'  余额变化: {change_symbol}${detail["balance_change"]:.2f}')
	else:
		lines.extend(['  ━━━━━━━━━━━━━━━━━━━━', '  今日已签到，无变化'])

	return '\n'.join(lines)


async def check_in_account(account: AccountConfig, account_index: int, app_config: AppConfig):
	"""为单个账号执行签到操作"""
	account_name = account.get_display_name(account_index)
	print(f'\n[PROCESSING] Starting to process {account_name}')

	provider_config = app_config.get_provider(account.provider)
	if not provider_config:
		print(f'[FAILED] {account_name}: Provider "{account.provider}" not found in configuration')
		return False, None, None

	print(f'[INFO] {account_name}: Using provider "{account.provider}" ({provider_config.domain})')

	# 1. 访问令牌（PAT）直连路径：先过 WAF（如需要），再以 Bearer Token 签到
	if account.has_access_token():
		all_cookies = await prepare_cookies(account_name, provider_config, {})
		if all_cookies is None:
			return False, None, None
		print(f'[AUTH] {account_name}: Using auth method -> access token')
		return await asyncio.to_thread(
			run_check_in_requests,
			all_cookies,
			account,
			account_name,
			provider_config,
			use_proxy=provider_config.use_proxy,
			token=account.token,
			auth_method='access token',
		)

	# 2. 新版 NewAPI（如 AnyRouter）账密路径：优先轻量 API 登录拿 JWT，失败则回退 CloakBrowser
	if provider_config.sign_in_path == NEW_API_CHECKIN_PATH and account.has_login_credentials():
		all_cookies = await prepare_cookies(account_name, provider_config, {})
		if all_cookies is not None:
			def _newapi_password_flow() -> tuple[bool, dict | None, dict | None] | None:
				client_kwargs: dict = {'http2': True, 'timeout': 30.0}
				proxy_url = get_proxy_server(use_proxy=provider_config.use_proxy)
				if proxy_url:
					client_kwargs['proxy'] = proxy_url
				with httpx.Client(**client_kwargs) as client:
					client.cookies.update(all_cookies)
					headers = get_browser_headers(domain=provider_config.domain)
					jwt_token, api_user_id = login_with_newapi_password(
						client, account_name, provider_config, account, headers
					)
					if jwt_token is None:
						return None
					merged_cookies = {**all_cookies, **dict(client.cookies)}
					return run_check_in_requests(
						merged_cookies,
						account,
						account_name,
						provider_config,
						api_user_override=api_user_id,
						use_proxy=provider_config.use_proxy,
						token=jwt_token or None,
						auth_method='credentials (api)',
					)

			api_result = await asyncio.to_thread(_newapi_password_flow)
			if api_result is not None:
				return api_result

		login_id = account.username or account.email
		assert login_id is not None and account.password is not None
		print(f'[INFO] {account_name}: Falling back to browser login ({login_id})...')
		login_result = await login_with_credentials(
			account_name,
			provider_config,
			account.provider,
			login_id,
			account.password,
		)
		if not login_result:
			print(f'[FAILED] {account_name}: Credential login failed, will not use stale session cookies')
			return False, None, None
		print(f'[AUTH] {account_name}: Using auth method -> credentials')
		return await asyncio.to_thread(
			run_check_in_requests,
			login_result.cookies,
			account,
			account_name,
			provider_config,
			api_user_override=login_result.api_user,
			use_proxy=provider_config.use_proxy,
			token=login_result.access_token,
			auth_method='credentials',
			user_profile_fallback=login_result.user_profile,
		)

	# 3. AgentRouter：优先独立账号密码登录（CloakBrowser 每次全新登录触发发奖且永不过期），其次 OAuth，绝不让静态 Cookie 假成功
	if provider_config.name == 'agentrouter':
		if account.has_login_credentials():
			login_id = account.username or account.email
			assert login_id is not None and account.password is not None
			print(f'[INFO] {account_name}: Attempting credential login ({login_id}) (priority)...')
			max_cred_attempts = 2
			for cred_attempt in range(1, max_cred_attempts + 1):
				attempt_domain: str | None = None
				if cred_attempt > 1:
					print(f'[RETRY] {account_name}: Retrying AgentRouter credential login (attempt {cred_attempt}/{max_cred_attempts})...')
					try:
						from utils.proxy import heal_proxy_connection

						heal_proxy_connection(rotate_node=True)
					except Exception:
						pass
					if provider_config.backup_domain and provider_config.backup_domain.rstrip('/') != provider_config.domain.rstrip('/'):
						attempt_domain = provider_config.backup_domain.rstrip('/')
						print(f'[INFO] {account_name}: Switching retry domain to backup: {attempt_domain}')
					await asyncio.sleep(8)
				login_kwargs = {'domain_override': attempt_domain} if attempt_domain else {}
				login_result = await login_with_credentials(
					account_name,
					provider_config,
					account.provider,
					login_id,
					account.password,
					**login_kwargs,
				)
				if login_result:
					effective_provider_config = (
						replace(provider_config, domain=attempt_domain) if attempt_domain else provider_config
					)
					print(f'[AUTH] {account_name}: Using auth method -> credentials')
					return await asyncio.to_thread(
						run_check_in_requests,
						login_result.cookies,
						account,
						account_name,
						effective_provider_config,
						api_user_override=login_result.api_user,
						use_proxy=provider_config.use_proxy,
						token=login_result.access_token,
						auth_method='credentials',
						user_profile_fallback=login_result.user_profile,
					)
			if not account.has_oauth_session():
				print(f'[FAILED] {account_name}: Credential login failed, will not use stale session cookies')
				return False, None, None
			print(f'[WARN] {account_name}: Credential login failed, falling back to OAuth session...')

		if account.has_oauth_session():
			print(f'[INFO] {account_name}: Using in-page silent authentication for AgentRouter (Bypassing Baxia WAF)...')
			max_ar_attempts = 2
			for ar_attempt in range(1, max_ar_attempts + 1):
				if ar_attempt > 1:
					print(
						f'[RETRY] {account_name}: Retrying AgentRouter in-page silent authentication '
						f'(attempt {ar_attempt}/{max_ar_attempts})...'
					)
					try:
						from utils.proxy import heal_proxy_connection

						heal_proxy_connection()
					except Exception:
						pass
					await asyncio.sleep(8)
				success, u_before, u_after = await run_agentrouter_browser_oauth_checkin(
					account, account_name, provider_config
				)
				if success:
					return success, u_before, u_after
			return False, None, None

		user_cookies = parse_cookies(account.cookies)
		if not user_cookies:
			print(f'[FAILED] {account_name}: Invalid configuration format')
			return False, None, None
		print(f'[AUTH] {account_name}: Using auth method -> session cookies')
		return await asyncio.to_thread(
			run_check_in_requests,
			user_cookies,
			account,
			account_name,
			provider_config,
			use_proxy=provider_config.use_proxy,
			auth_method='session cookies',
		)

	# 4. 其它传统站点：账密优先，其次静态 cookies
	all_cookies = None
	resolved_api_user: str | None = None
	resolved_token: str | None = None
	user_profile_fallback: dict | None = None
	auth_method = 'session cookies'

	if account.has_login_credentials():
		login_id = account.username or account.email
		print(f'[INFO] {account_name}: Attempting credential login ({login_id}) (priority)...')
		assert login_id is not None and account.password is not None
		login_result = await login_with_credentials(
			account_name,
			provider_config,
			account.provider,
			login_id,
			account.password,
		)
		if login_result:
			all_cookies = login_result.cookies
			resolved_api_user = login_result.api_user
			resolved_token = login_result.access_token
			user_profile_fallback = login_result.user_profile
			auth_method = 'credentials'
		else:
			print(f'[FAILED] {account_name}: Credential login failed, will not use stale session cookies')
			return False, None, None
	else:
		user_cookies = parse_cookies(account.cookies)
		if not user_cookies:
			print(f'[FAILED] {account_name}: Invalid configuration format')
			return False, None, None
		all_cookies = await prepare_cookies(account_name, provider_config, user_cookies)
		auth_method = 'session cookies'

	if not all_cookies:
		return False, None, None

	print(f'[AUTH] {account_name}: Using auth method -> {auth_method}')

	return await asyncio.to_thread(
		run_check_in_requests,
		all_cookies,
		account,
		account_name,
		provider_config,
		api_user_override=resolved_api_user,
		use_proxy=provider_config.use_proxy,
		token=resolved_token,
		auth_method=auth_method,
		user_profile_fallback=user_profile_fallback,
	)


DEFAULT_AGENTROUTER_BACKUP_DOMAIN = 'https://ps.air-outer.com'


def _build_user_info(user_data: dict) -> dict:
	"""从用户接口响应构建标准化余额信息字典。"""
	quota = round(user_data.get('quota', 0) / 500000, 2)
	used_quota = round(user_data.get('used_quota', 0) / 500000, 2)
	return {
		'success': True,
		'quota': quota,
		'used_quota': used_quota,
		'display': f':money: Current balance: ${quota}, Used: ${used_quota}',
	}


async def _clear_agentrouter_session_state(page, context) -> None:
	"""在发起 OAuth 登录前显式退出登录并清理 localStorage 与残留 session cookie，避免进入账号绑定模式或触发 state 校验异常。"""
	await page.evaluate('''async () => {
		try {
			await fetch('/api/user/logout', { method: 'GET', credentials: 'include' });
		} catch (_) {}
		try {
			localStorage.removeItem('user');
			localStorage.removeItem('__agwt_rt');
		} catch (_) {}
	}''')
	try:
		existing_cookies = await context.cookies()
		kept_cookies = [c for c in existing_cookies if c.get('name') != 'session']
		if len(kept_cookies) != len(existing_cookies):
			await context.clear_cookies()
			if kept_cookies:
				await context.add_cookies(kept_cookies)
	except Exception:  # nosec B110
		pass


async def _evaluate_with_429_retry(page, script: str, arg=None, *, label: str = 'request') -> dict:
	"""在页面内执行 JS 请求并对 HTTP 429 限流进行退避重试。"""
	result: dict = {}
	for attempt in range(RATE_LIMIT_ATTEMPTS):
		if arg is None:
			result = await page.evaluate(script)
		else:
			result = await page.evaluate(script, arg)
		if result.get('status') != 429:
			return result
		if attempt == RATE_LIMIT_ATTEMPTS - 1:
			break
		backoff = RATE_LIMIT_BACKOFF_SECONDS * (attempt + 1)
		print(f'[WARN] AgentRouter {label} hit 429 rate limit, retrying in {backoff}s...')
		await asyncio.sleep(backoff)
	return result


async def run_agentrouter_browser_oauth_checkin(
	account: AccountConfig,
	account_name: str,
	provider_config,
) -> tuple[bool, dict | None, dict | None]:
	"""使用浏览器沙盒直连 AgentRouter，在已过 WAF 页面内部静默执行 OAuth 换码与签到。"""
	print(f'[PROCESSING] {account_name}: Starting browser for in-page OAuth silent check-in...')
	provider_name = provider_config.name or 'agentrouter'
	settings = load_browser_login_settings(
		account_name,
		provider_name,
		persist_profile=provider_config.persist_profile,
	)
	timeout_ms = settings.wait_timeout_ms

	print(
		f'[INFO] {account_name}: Provider proxy={"enabled" if provider_config.use_proxy else "disabled"} '
		f'({provider_name})'
	)

	try:
		context = await launch_login_context(settings, use_proxy=provider_config.use_proxy)
	except Exception as e:
		print(f'[FAILED] {account_name}: Browser launch failed: {e}')
		return False, None, None

	page = None
	before_info: dict | None = None
	try:
		user_cookies = parse_cookies(account.cookies)
		primary_domain = provider_config.domain.rstrip('/')
		backup_domain = (getattr(provider_config, 'backup_domain', None) or DEFAULT_AGENTROUTER_BACKUP_DOMAIN).rstrip('/')
		candidate_domains = [primary_domain]
		if backup_domain and backup_domain != primary_domain:
			candidate_domains.append(backup_domain)

		page = await context.new_page()
		await prepare_browser_page(page)

		api_user_header = account.api_user or ''
		js_user = '''async (uid) => {
			try {
				const headers = uid ? {'new-api-user': String(uid)} : {};
				const r = await fetch('/api/user/self', { headers });
				const t = await r.text();
				try { return JSON.parse(t); } catch (_) { return { success: false, status: r.status, error: t.slice(0, 100) }; }
			} catch (e) {
				return { success: false, error: String(e) };
			}
		}'''
		js_init = '''async () => {
			try {
				const sReq = await fetch('/api/status');
				const sText = await sReq.text();
				let sData = {};
				try { sData = JSON.parse(sText); } catch (_) {}

				const stReq = await fetch('/api/oauth/state?mode=login');
				const stText = await stReq.text();
				let stData = {};
				try { stData = JSON.parse(stText); } catch (_) {}

				const status = stReq.status === 429 || sReq.status === 429 ? 429 : stReq.status;
				return {
					success: stData?.success && !!stData?.data,
					status,
					state: stData?.data,
					github_client_id: sData?.data?.github_client_id,
					linuxdo_client_id: sData?.data?.linuxdo_client_id,
					error: stData?.message || (stText.startsWith('<!') ? 'WAF challenge blocking API' : 'Failed to fetch oauth state'),
				};
			} catch (e) {
				return { success: false, error: String(e) };
			}
		}'''

		selected_domain = primary_domain
		oauth_init: dict = {}

		for idx, active_domain in enumerate(candidate_domains):
			has_fallback = idx < len(candidate_domains) - 1
			if user_cookies and before_info is None:
				domain_clean = active_domain.replace('https://', '').replace('http://', '').split('/')[0]
				await context.add_cookies([
					{
						'name': k,
						'value': v,
						'domain': domain_clean,
						'path': '/',
					}
					for k, v in user_cookies.items()
				])

			login_url = f'{active_domain}{provider_config.login_path}'
			try:
				await navigate_login_page(
					page,
					login_url,
					timeout_ms,
					provider=provider_name,
					account_name=account_name,
				)
			except Exception as nav_exc:
				if has_fallback:
					print(f'[WARN] {account_name}: Primary domain {active_domain} navigation failed ({nav_exc}), trying backup domain...')
					continue
				raise

			# 1. 若已有静态 session，先查询签到前余额用于差值核算，但绝不短路跳过 OAuth 登录发奖
			if before_info is None and user_cookies:
				initial_user = await page.evaluate(js_user, api_user_header)
				if initial_user.get('success') and initial_user.get('data'):
					before_info = _build_user_info(initial_user['data'])
					print(f'[INFO] {account_name}: Pre-OAuth balance -> {before_info["display"]}')

			# 2. 未配置 OAuth 会话时绝不伪造签到成功
			if not account.has_oauth_session():
				print(f'[WARN] {account_name}: AgentRouter 签到奖励仅在 OAuth/账号重新登录时发放，当前仅提供静态 Cookie，未触发发奖。')
				await context.close()
				return False, before_info, before_info

			# 3. 显式登出并清理 localStorage (user / __agwt_rt) 与旧 session cookie，确保以 mode=login 触发签到
			await _clear_agentrouter_session_state(page, context)

			oauth_init = await _evaluate_with_429_retry(page, js_init, label='oauth/state')
			if oauth_init.get('success') and oauth_init.get('state'):
				selected_domain = active_domain
				break

			err_msg = oauth_init.get('error', 'Failed to fetch oauth state')
			if has_fallback:
				print(f'[WARN] {account_name}: In-page OAuth state fetch failed on {active_domain} ({err_msg}), trying backup domain...')
				continue

			print(f'[FAILED] {account_name}: In-page OAuth state fetch failed: {err_msg}')
			if page is not None:
				await save_login_screenshot(page, provider_name, account_name, 'oauth-state-error', force=True)
			await context.close()
			return False, before_info, before_info

		if not oauth_init.get('success') or not oauth_init.get('state'):
			print(f'[FAILED] {account_name}: In-page OAuth state fetch failed on all domains')
			if page is not None:
				await save_login_screenshot(page, provider_name, account_name, 'oauth-state-error', force=True)
			await context.close()
			return False, before_info, before_info

		state = oauth_init['state']
		oauth_client = AgentRouterOAuthClient(
			domain=selected_domain,
			backup_domain=backup_domain,
			github_client_id=oauth_init.get('github_client_id') or DEFAULT_GITHUB_CLIENT_ID,
			linuxdo_client_id=oauth_init.get('linuxdo_client_id') or DEFAULT_LINUXDO_CLIENT_ID,
		)

		proxy_url = get_proxy_server(use_proxy=provider_config.use_proxy)
		if account.github_session:
			oauth_provider = 'github'
			code = await asyncio.to_thread(
				oauth_client.authorize_github,
				account.github_session,
				state,
				proxy_url=proxy_url,
			)
		elif account.linuxdo_session:
			oauth_provider = 'linuxdo'
			code = await oauth_client.authorize_linuxdo(
				account.linuxdo_session,
				state,
				use_proxy=provider_config.use_proxy,
				account_name=account_name,
			)
		else:
			await context.close()
			return False, before_info, before_info

		# 4. 页面内部执行 OAuth 回调登录
		js_login = '''async (args) => {
			try {
				const endpoint = '/api/oauth/' + args.provider + '?code=' + encodeURIComponent(args.code) + '&state=' + encodeURIComponent(args.state) + '&mode=login';
				const r = await fetch(endpoint);
				const t = await r.text();
				try {
					const parsed = JSON.parse(t);
					if (parsed && typeof parsed === 'object' && parsed.status === undefined) {
						parsed.status = r.status;
					}
					return parsed;
				} catch (_) {
					return { success: false, status: r.status, error: t.slice(0, 100) };
				}
			} catch (e) {
				return { success: false, error: String(e) };
			}
		}'''
		login_res = await _evaluate_with_429_retry(
			page,
			js_login,
			{'provider': oauth_provider, 'code': code, 'state': state},
			label='oauth/callback',
		)

		if not login_res.get('success'):
			print(f'[FAILED] {account_name}: OAuth login callback failed: {login_res.get("message") or login_res.get("error")}')
			if page is not None:
				await save_login_screenshot(page, provider_name, account_name, 'oauth-callback-error', force=True)
			await context.close()
			return False, before_info, before_info

		# 5. 页面内部查询最新用户余额，返回真实签到前后对比
		login_data = login_res.get('data') or {}
		uid = str(login_data.get('id') or account.api_user or '')
		user_res = await page.evaluate(js_user, uid)

		user_data = user_res.get('data') or login_data or {}
		after_info = _build_user_info(user_data)
		print(after_info['display'])
		if login_data.get('checked_in'):
			print(f'[SUCCESS] {account_name}: AgentRouter OAuth silent check-in completed! Reward added to balance.')
		else:
			print(f'[SUCCESS] {account_name}: AgentRouter OAuth silent check-in completed!')
		await context.close()
		return True, before_info, after_info

	except Exception as e:
		print(f'[FAILED] {account_name}: Browser OAuth check-in error: {e}')
		if page is not None:
			await save_login_screenshot(page, provider_name, account_name, 'oauth-error', force=True)
		if context is not None:
			await context.close()
		return False, before_info, before_info



async def run_agentrouter_oauth_checkin(
	all_cookies: dict,
	account: AccountConfig,
	account_name: str,
	provider_config,
) -> tuple[bool, dict | None, dict | None]:
	"""通过 AgentRouter 的 OAuth 静默授权重登录流程完成真实签到。"""
	try:
		proxy_url = get_proxy_server(use_proxy=provider_config.use_proxy)
		oauth_client = AgentRouterOAuthClient(domain=provider_config.domain)

		client_kwargs: dict = {'http2': True, 'timeout': 30.0}
		if proxy_url:
			client_kwargs['proxy'] = proxy_url
			if is_debug_enabled():
				print(f'[INFO] {account_name}: HTTP client proxy enabled: {proxy_url}')
			else:
				print(f'[INFO] {account_name}: HTTP client proxy enabled')
		elif provider_config.use_proxy:
			print(f'[WARN] {account_name}: Provider requires proxy but CHECKIN_PROXY_URL is not set')

		with httpx.Client(**client_kwargs) as client:
			if all_cookies:
				client.cookies.update(all_cookies)
			headers = get_browser_headers(domain=provider_config.domain)
			if account.api_user:
				headers[provider_config.api_user_key] = account.api_user

			user_info_url = f'{provider_config.domain}{provider_config.user_info_path}'
			user_info_before = get_user_info(client, headers, user_info_url)
			if user_info_before and user_info_before.get('success'):
				print(user_info_before['display'])

			# 1. 获取签名 state
			state = oauth_client.fetch_oauth_state(client)

			# 2. 授权换 code
			if account.github_session:
				oauth_provider = 'github'
				code = await asyncio.to_thread(
					oauth_client.authorize_github,
					account.github_session,
					state,
					proxy_url=proxy_url,
				)
			elif account.linuxdo_session:
				oauth_provider = 'linuxdo'
				code = await oauth_client.authorize_linuxdo(
					account.linuxdo_session,
					state,
					use_proxy=provider_config.use_proxy,
					account_name=account_name,
				)
			else:
				print(f'[FAILED] {account_name}: Missing OAuth session token')
				return False, user_info_before, user_info_before

			# 3. 回调登录发奖
			success, user_data, checked_in, msg = oauth_client.callback_login(
				client,
				provider=oauth_provider,
				code=code,
				state=state,
			)

			if not success:
				print(f'[FAILED] {account_name}: OAuth login callback failed - {msg}')
				return False, user_info_before, user_info_before

			uid = str(user_data.get('id') or '')
			if uid:
				headers[provider_config.api_user_key] = uid

			user_info_after = get_user_info(client, headers, user_info_url)

			if checked_in:
				print(f'[SUCCESS] {account_name}: OAuth check-in successful! Reward added to balance.')
			else:
				print(f'[INFO] {account_name}: OAuth login succeeded, already checked in today.')

			return True, user_info_before, user_info_after

	except Exception as e:
		print(f'[FAILED] {account_name}: OAuth check-in error: {e}')
		return False, None, None

def run_check_in_requests(
	all_cookies: dict,
	account: AccountConfig,
	account_name: str,
	provider_config,
	*,
	api_user_override: str | None = None,
	use_proxy: bool = False,
	token: str | None = None,
	auth_method: str = 'session cookies',
	user_profile_fallback: dict | None = None,
) -> tuple[bool, dict | None, dict | None]:
	"""执行 HTTP 签到请求（同步，避免在 async 上下文中使用阻塞 httpx）。"""
	try:
		client_kwargs: dict = {'http2': True, 'timeout': 30.0}
		proxy_url = get_proxy_server(use_proxy=use_proxy)
		if proxy_url:
			client_kwargs['proxy'] = proxy_url
			if is_debug_enabled():
				print(f'[INFO] {account_name}: HTTP client proxy enabled: {proxy_url}')
			else:
				print(f'[INFO] {account_name}: HTTP client proxy enabled')
		elif use_proxy:
			print(f'[WARN] {account_name}: Provider requires proxy but CHECKIN_PROXY_URL is not set')

		with httpx.Client(**client_kwargs) as client:
			client.cookies.update(all_cookies)

			is_new_api = provider_config.sign_in_path == NEW_API_CHECKIN_PATH
			provider_domain = provider_config.domain.rstrip('/') if is_new_api else provider_config.domain
			headers = {'Accept': 'application/json'} if is_new_api else get_browser_headers(domain=provider_config.domain)
			if is_new_api and not token and all_cookies.get(NEW_API_REFRESH_COOKIE_NAME):
				refreshed_token, refresh_error = exchange_refresh_cookie(client, provider_domain)
				if refreshed_token:
					token = refreshed_token
				else:
					result = CheckinResult('failed', f'刷新会话令牌失败，未发送签到请求。{refresh_error}')
					print(f'[FAILED] {account_name}: {result.message}')
					return False, None, {'new_api_checkin': result}
			api_user = api_user_override or account.api_user
			if api_user and not (is_new_api and token):
				headers[provider_config.api_user_key] = api_user
			if token:
				headers['Authorization'] = f'Bearer {token}'

			user_info_url = f'{provider_domain}{provider_config.user_info_path}'
			user_info_before = get_user_info(client, headers, user_info_url)
			if user_info_before and user_info_before.get('success'):
				print(user_info_before['display'])
			elif user_info_before:
				print(user_info_before.get('error', 'Unknown error'))

			if is_new_api:
				if user_info_before and user_info_before.get('success'):
					result = execute_new_api_checkin(client, provider_domain + NEW_API_CHECKIN_PATH, headers)
				else:
					reason = user_info_before.get('error') if user_info_before else '无法读取账户资料'
					result = CheckinResult('failed', f'账户资料验证失败，未发送签到请求。{reason}')
				level = 'SUCCESS' if result.success else 'FAILED'
				print(f'[{level}] {account_name}: {result.message}')
				user_info_after = user_info_before
				if result.state in ('awarded', 'confirmed'):
					user_info_after = get_user_info(client, headers, user_info_url)
				return result.success, user_info_before, {**(user_info_after or {}), 'new_api_checkin': result}

			if provider_config.needs_manual_check_in():
				success = execute_check_in(client, account_name, provider_config, headers)
				user_info_after = get_user_info(client, headers, user_info_url)
				if not success and user_info_before and user_info_after and user_info_before.get('success') and user_info_after.get('success'):
					before_q = user_info_before.get('quota', 0)
					after_q = user_info_after.get('quota', 0)
					if after_q > before_q:
						print(f'[SUCCESS] {account_name}: Check-in reward confirmed by balance increase (+${after_q - before_q:.2f})')
						success = True
				return success, user_info_before, user_info_after

			if provider_config.name == 'agentrouter':
				if auth_method == 'credentials':
					user_info_after = get_user_info(client, headers, user_info_url)
					if user_info_after and user_info_after.get('success'):
						print(f'[SUCCESS] {account_name}: AgentRouter credential login & check-in completed!')
						return True, user_info_before, user_info_after
					if user_profile_fallback:
						fallback_info = _build_user_info(user_profile_fallback)
						print(fallback_info['display'])
						print(f'[SUCCESS] {account_name}: AgentRouter credential login & check-in completed!')
						return True, fallback_info, fallback_info
					return False, user_info_before, user_info_after
				print(f'[WARN] {account_name}: AgentRouter 签到奖励在登录鉴权时由服务端发放（官方 FAQ：需要退出后重新登录才会到账）。')
				print(f'[WARN] {account_name}: 当前仅提供了静态 Session Cookie，未触发登录事件，额度不会增长。')
				print(f'[HINT] {account_name}: 请在账号配置中添加账号密码或 "github_session"/"linuxdo_session" 以自动签到。')
				return False, user_info_before, user_info_before

			user_info_after = get_user_info(client, headers, user_info_url)
			if user_info_after and user_info_after.get('success'):
				print(f'[INFO] {account_name}: Check-in completed automatically (triggered by user info request)')
				return True, user_info_before, user_info_after
			error = user_info_after.get('error', 'Unknown error') if user_info_after else 'Unknown error'
			print(f'[FAILED] {account_name}: Auto check-in failed - {error}')
			return False, user_info_before, user_info_after

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred during check-in process - {str(e)[:50]}...')
		return False, None, None


def write_step_summary(rows: list[dict], success_count: int, total_count: int) -> None:
	"""向 GitHub Actions 顶部摘要页面写入 Markdown 表格（不包含任何敏感凭据）。"""
	summary_path = os.getenv('GITHUB_STEP_SUMMARY', '').strip()
	if not summary_path:
		return
	proxy_node = os.getenv('CHECKIN_PROXY_NODE', '').strip() or 'direct / unset'
	exec_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
	lines = [
		'### AnyRouter & AgentRouter 自动签到摘要',
		'',
		f'- 执行时间: `{exec_time}`',
		f'- 锁定节点: `{proxy_node}`',
		f'- 汇总结果: **{success_count}/{total_count}** 成功',
		'',
		'| 账号 | 平台 | 状态 | 余额 / 已用 | 说明 |',
		'| :--- | :--- | :---: | :--- | :--- |',
	]
	for row in rows:
		lines.append(
			f"| {row['name']} | {row['provider']} | {row['status']} | {row['balance']} | {row['note']} |"
		)
	lines.append('')
	try:
		with open(summary_path, 'a', encoding='utf-8') as f:
			f.write('\n'.join(lines))
	except Exception as exc:
		print(f'[WARN] Failed to write GITHUB_STEP_SUMMARY: {exc}')


async def main():
	"""主函数"""
	if is_debug_enabled():
		print('[INFO] DEBUG_MODE enabled')
		proxy_server = os.getenv('CHECKIN_PROXY_URL', '').strip()
		if proxy_server:
			print(f'[INFO] Proxy endpoint available: {proxy_server} (enabled per provider use_proxy)')
		else:
			print('[INFO] CHECKIN_PROXY_URL not set; providers with use_proxy=true will run without proxy')
	else:
		print('[INFO] Debug mode disabled (set DEBUG_MODE=true to enable screenshots and verbose logs)')

	print('[SYSTEM] AnyRouter.top multi-account auto check-in script started')
	print(f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

	app_config = AppConfig.load_from_env()
	print(f'[INFO] Loaded {len(app_config.providers)} provider configuration(s)')
	if is_debug_enabled():
		for provider_name, provider in sorted(app_config.providers.items()):
			print(f'[INFO] Provider "{provider_name}": use_proxy={provider.use_proxy}')

	accounts = load_accounts_config()
	if not accounts:
		error_msg = '[FAILED] Unable to load account configuration, program exits'
		print(error_msg)
		notify.push_message('AnyRouter Check-in Alert', error_msg, msg_type='text')
		sys.exit(1)

	print(f'[INFO] Found {len(accounts)} account configurations')

	last_balance_hash = load_balance_hash()

	success_count = 0
	total_count = len(accounts)
	notification_content = []
	current_balances = {}
	account_check_in_details = {}
	step_summary_rows: list[dict] = []
	notified_accounts: set[str] = set()
	need_notify = False
	balance_changed = False

	for i, account in enumerate(accounts):
		account_key = f'account_{i + 1}'
		if i > 0:
			jitter_secs = random.randint(5, 18)
			print(f'[INFO] Account jitter: waiting {jitter_secs}s before next account...')
			await asyncio.sleep(jitter_secs)
		try:
			success, user_info_before, user_info_after = await check_in_account(account, i, app_config)
			new_api_checkin = user_info_after.get('new_api_checkin') if user_info_after else None
			if success:
				success_count += 1

			account_name = account.get_display_name(i)
			balance_str = '-'
			if user_info_after and user_info_after.get('success'):
				balance_str = f"${user_info_after['quota']:.2f} / ${user_info_after['used_quota']:.2f}"
			note_str = new_api_checkin.message if new_api_checkin else ('已通过' if success else '失败（请查看截图/日志）')
			step_summary_rows.append(
				{
					'name': account_name,
					'provider': account.provider,
					'status': 'SUCCESS' if success else 'FAILED',
					'balance': balance_str,
					'note': note_str.replace('|', '/').replace('\n', ' '),
				}
			)

			should_notify_this_account = new_api_checkin is not None and new_api_checkin.state in (
				'awarded',
				'confirmed',
			)
			need_notify = need_notify or should_notify_this_account

			if not success:
				should_notify_this_account = True
				need_notify = True
				account_name = account.get_display_name(i)
				print(f'[NOTIFY] {account_name} failed, will send notification')

			if user_info_after and user_info_after.get('success'):
				current_quota = user_info_after['quota']
				current_used = user_info_after['used_quota']
				current_balances[account_key] = {'quota': current_quota, 'used': current_used}

				if user_info_before and user_info_before.get('success'):
					before_quota = user_info_before['quota']
					before_used = user_info_before['used_quota']
					after_quota = user_info_after['quota']
					after_used = user_info_after['used_quota']

					total_before = before_quota + before_used
					total_after = after_quota + after_used

					check_in_reward = 0 if new_api_checkin else total_after - total_before
					usage_increase = after_used - before_used
					balance_change = after_quota - before_quota

					account_check_in_details[account_key] = {
						'name': account.get_display_name(i),
						'before_quota': before_quota,
						'before_used': before_used,
						'after_quota': after_quota,
						'after_used': after_used,
						'check_in_reward': check_in_reward,
						'usage_increase': usage_increase,
						'balance_change': balance_change,
						'success': success,
					}

			if should_notify_this_account:
				account_name = account.get_display_name(i)
				status = '[SUCCESS]' if success else '[FAIL]'
				account_result = f'{status} {account_name}'
				if new_api_checkin:
					account_result += f'\n{new_api_checkin.message}'
				if user_info_after and user_info_after.get('success'):
					account_result += f'\n{user_info_after["display"]}'
				elif user_info_after:
					account_result += f'\n{user_info_after.get("error", "Unknown error")}'
				notification_content.append(account_result)
				notified_accounts.add(account_name)

		except Exception as e:
			account_name = account.get_display_name(i)
			print(f'[FAILED] {account_name} processing exception: {e}')
			step_summary_rows.append(
				{
					'name': account_name,
					'provider': account.provider,
					'status': 'FAILED',
					'balance': '-',
					'note': f'exception: {str(e)[:60]}'.replace('|', '/').replace('\n', ' '),
				}
			)
			need_notify = True
			notification_content.append(f'[FAIL] {account_name} exception: {str(e)[:50]}...')
			notified_accounts.add(account_name)

	current_balance_hash = generate_balance_hash(current_balances) if current_balances else None
	if current_balance_hash:
		if last_balance_hash is None:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] First run detected, will send notification with current balances')
		elif current_balance_hash != last_balance_hash:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] Balance changes detected, will send notification')
		else:
			print('[INFO] No balance changes detected')

	if balance_changed:
		for i, account in enumerate(accounts):
			account_key = f'account_{i + 1}'
			if account_key in account_check_in_details:
				detail = account_check_in_details[account_key]
				account_name = detail['name']
				# Exact-name check, not substring: a short account name must not be skipped.
				if account_name not in notified_accounts:
					notification_content.append(format_check_in_notification(detail))
					notified_accounts.add(account_name)

	if current_balance_hash:
		save_balance_hash(current_balance_hash)

	write_step_summary(step_summary_rows, success_count, total_count)

	if need_notify and notification_content:
		summary = [
			'[STATS] Check-in result statistics:',
			f'[SUCCESS] Success: {success_count}/{total_count}',
			f'[FAIL] Failed: {total_count - success_count}/{total_count}',
		]

		if success_count == total_count:
			summary.append('[SUCCESS] All accounts check-in successful!')
		elif success_count > 0:
			summary.append('[WARN] Some accounts check-in successful')
		else:
			summary.append('[ERROR] All accounts check-in failed')

		time_info = f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}'

		notify_content = '\n\n'.join([time_info, '\n'.join(notification_content), '\n'.join(summary)])
		screenshot_paths = take_pending_screenshots()
		if screenshot_paths:
			github_run_id = os.getenv('GITHUB_RUN_ID', '').strip()
			github_repo = os.getenv('GITHUB_REPOSITORY', '').strip()
			screenshot_hint = f'[SCREENSHOT] {len(screenshot_paths)} debug screenshot(s) saved'
			if github_run_id and github_repo:
				run_url = f'https://github.com/{github_repo}/actions/runs/{github_run_id}'
				screenshot_hint += f'. Download artifact `checkin-screenshots-{github_run_id}` from: {run_url}'
			else:
				screenshot_hint += ' to `checkin_screenshots/`'
			notify_content += f'\n\n{screenshot_hint}'

		print(notify_content)
		notify.push_message('AnyRouter Check-in Alert', notify_content, msg_type='text')
		print('[NOTIFY] Notification sent due to failures or balance changes')
	else:
		print('[INFO] All accounts successful and no balance changes detected, notification skipped')

	sys.exit(0 if success_count == total_count else 1)


def run_main():
	"""运行主函数的包装函数"""
	try:
		asyncio.run(main())
	except KeyboardInterrupt:
		print('\n[WARNING] Program interrupted by user')
		sys.exit(1)
	except Exception as e:
		print(f'\n[FAILED] Error occurred during program execution: {e}')
		sys.exit(1)


if __name__ == '__main__':
	run_main()
