"""代理配置：读取环境变量并供浏览器 / HTTP 客户端使用。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

_clean_node_index = 0


def get_proxy_server(*, use_proxy: bool = True) -> str | None:
	"""按平台配置读取 CHECKIN_PROXY_URL；use_proxy=False 时不返回代理地址。"""
	if not use_proxy:
		return None
	server = os.getenv('CHECKIN_PROXY_URL', '').strip()
	return server or None


def get_playwright_proxy(*, use_proxy: bool = True) -> dict[str, str] | None:
	server = get_proxy_server(use_proxy=use_proxy)
	if not server:
		return None
	parsed = urlsplit(server)
	if not parsed.username:
		return {'server': server}
	host = parsed.hostname or ''
	if ':' in host and not host.startswith('['):
		host = f'[{host}]'
	if parsed.port:
		host = f'{host}:{parsed.port}'
	return {
		'server': urlunsplit((parsed.scheme, host, parsed.path, parsed.query, parsed.fragment)),
		'username': unquote(parsed.username),
		'password': unquote(parsed.password or ''),
	}


def rotate_clean_proxy_node(
	controller_url: str = 'http://127.0.0.1:9090',
	timeout: float = 3.0,
) -> str | None:
	"""从 clean_nodes.json 轮换到下一个干净的代理节点并清空旧连接。"""
	global _clean_node_index
	nodes_file = os.getenv('CHECKIN_CLEAN_NODES_FILE', '').strip()
	if not nodes_file:
		return None
	path = Path(nodes_file)
	if not path.is_file():
		return None
	try:
		nodes = json.loads(path.read_text(encoding='utf-8'))
	except Exception:
		return None
	if not isinstance(nodes, list) or len(nodes) < 2:
		return None

	_clean_node_index = (_clean_node_index + 1) % len(nodes)
	target = nodes[_clean_node_index]
	name = target.get('name') if isinstance(target, dict) else None
	if not isinstance(name, str) or not name.strip():
		return None
	route = target.get('route', '') if isinstance(target, dict) else ''

	try:
		import urllib.request

		ctrl_base = controller_url.rstrip('/')
		body = json.dumps({'name': name}).encode('utf-8')
		put_req = urllib.request.Request(
			f'{ctrl_base}/proxies/CHECKIN',
			data=body,
			headers={'Content-Type': 'application/json'},
			method='PUT',
		)
		with urllib.request.urlopen(put_req, timeout=timeout):
			pass
		del_req = urllib.request.Request(f'{ctrl_base}/connections', method='DELETE')
		try:
			with urllib.request.urlopen(del_req, timeout=timeout):
				pass
		except Exception:
			pass
		label = f'{name} ({route})' if route else name
		print(f'[INFO] Rotated CHECKIN proxy node -> {label}')
		return name
	except Exception as exc:
		print(f'[WARN] Failed to rotate CHECKIN proxy node to {name}: {exc}')
		return None


def heal_proxy_connection(
	controller_url: str = 'http://127.0.0.1:9090',
	timeout: float = 3.0,
	*,
	rotate_node: bool = False,
) -> bool:
	"""当遭遇 TCP 瞬断、ERR_CONNECTION_CLOSED 时，通过 Mihomo 外部控制接口清理僵死连接并触发节点重测。"""
	try:
		import urllib.request

		ctrl_base = controller_url.rstrip('/')

		if rotate_node:
			rotate_clean_proxy_node(controller_url=controller_url, timeout=timeout)

		# 1. 彻底清空僵死 TCP 连接池（防止 Chromium 复用已断开的 Socket）
		del_req = urllib.request.Request(f'{ctrl_base}/connections', method='DELETE')
		try:
			with urllib.request.urlopen(del_req, timeout=timeout):
				pass
		except Exception:
			pass

		# 2. 并发触发所有代理组测速自愈，促使 Mihomo 剔除超时节点并切换健康节点
		for group in ['CHECKIN_AUTO', 'CHECKIN_SG', 'CHECKIN_ALL', 'CHECKIN_ANY', 'CHECKIN']:
			try:
				url = f'{ctrl_base}/group/{group}/delay?timeout=3000'
				with urllib.request.urlopen(urllib.request.Request(url, method='GET'), timeout=timeout):
					pass
			except Exception:
				pass
		return True
	except Exception:
		return False

