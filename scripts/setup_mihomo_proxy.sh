#!/usr/bin/env bash
# 启动 mihomo 透明代理，支持多订阅热备、原生过滤、IP 去重测速与 AgentRouter 过盾节点锁定。
# 环境变量支持:
#   CHECKIN_PROXY_URL       已有的直接代理地址
#   PROXY_SUBSCRIPTION_URL  订阅链接（支持换行、逗号或竖线分隔多个订阅）
#   PROXY_TEST_URL          测速目标，默认 https://www.google.com/generate_204
#   PROXY_REQUIRED          true 时测速失败退出 1
#   PROXY_PORT              本地 mixed-port，默认 7890

set -euo pipefail

if [[ -n "${CHECKIN_PROXY_URL:-}" ]]; then
	PROXY_TEST_URL="${DIRECT_PROXY_TEST_URL:-https://agentrouter.org}"
	if curl -fsS -x "${CHECKIN_PROXY_URL}" --max-time 20 "${PROXY_TEST_URL}" -o /dev/null; then
		echo "[SUCCESS] Direct proxy is ready"
		if [[ -n "${GITHUB_ENV:-}" ]]; then
			echo "CHECKIN_PROXY_URL=${CHECKIN_PROXY_URL}" >> "${GITHUB_ENV}"
		fi
		exit 0
	fi
	echo "[FAILED] Direct proxy health check failed for ${PROXY_TEST_URL}"
	exit 1
fi

if [[ -z "${PROXY_SUBSCRIPTION_URL:-}" ]]; then
	echo "[INFO] PROXY_SUBSCRIPTION_URL not set, skip proxy setup"
	exit 0
fi

PROXY_DIR="${RUNNER_TEMP:-/tmp}/checkin-proxy"
PROXY_PORT="${PROXY_PORT:-7890}"
PROXY_TEST_URL="${PROXY_TEST_URL:-https://www.google.com/generate_204}"
MIHOMO_VERSION="${MIHOMO_VERSION:-v1.19.27}"
PROXY_REQUIRED="${PROXY_REQUIRED:-false}"

RUNNER_DIRECT_IP=$(curl -s --max-time 6 "https://api.ipify.org" 2>/dev/null || echo "")
echo "[INFO] Runner direct public IP: ${RUNNER_DIRECT_IP:-unknown}"

mkdir -p "${PROXY_DIR}"
cd "${PROXY_DIR}"

# Split PROXY_SUBSCRIPTION_URL on newlines, commas, or pipes
mapfile -t SUB_URLS < <(python3 -c '
import os, re
raw = os.environ.get("PROXY_SUBSCRIPTION_URL", "")
for item in re.split(r"[\r\n,|]+", raw):
    u = item.strip()
    if u:
        print(u)
')

SUB_NAMES=()
SUB_IDX=0
for sub_url in "${SUB_URLS[@]}"; do
	SUB_IDX=$((SUB_IDX + 1))
	sub_file="sub_${SUB_IDX}.yaml"
	echo "[INFO] Pre-fetching subscription #${SUB_IDX}..."
	if curl --retry 3 --retry-delay 2 --retry-all-errors --http1.1 -fsSL -k -H "User-Agent: ClashMeta" -o "${sub_file}" "${sub_url}"; then
		if [[ -s "${sub_file}" ]]; then
			SUB_NAMES+=("sub_${SUB_IDX}")
			echo "[INFO] Subscription #${SUB_IDX} downloaded ($(wc -c < "${sub_file}") bytes)"
		else
			echo "[WARN] Subscription #${SUB_IDX} is empty, skipping"
			rm -f "${sub_file}"
		fi
	else
		echo "[WARN] Failed to fetch subscription #${SUB_IDX}, skipping"
		rm -f "${sub_file}"
	fi
done

if [[ "${#SUB_NAMES[@]}" -eq 0 ]]; then
	echo "[FAILED] No subscription could be downloaded"
	if [[ "${PROXY_REQUIRED}" == "true" ]]; then
		exit 1
	fi
	exit 0
fi

echo "[INFO] Downloading mihomo ${MIHOMO_VERSION}..."
ARCHIVE="mihomo-linux-amd64-${MIHOMO_VERSION}.gz"
if ! curl --retry 3 --retry-delay 5 --retry-all-errors -fsSL -o "${ARCHIVE}" \
	"https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/${ARCHIVE}"; then
	echo "[WARN] Failed to download mihomo ${MIHOMO_VERSION}, skip proxy setup"
	if [[ "${PROXY_REQUIRED}" == "true" ]]; then
		exit 1
	fi
	exit 0
fi
gunzip -f "${ARCHIVE}"
chmod +x "mihomo-linux-amd64-${MIHOMO_VERSION}"
MIHOMO_BIN="${PROXY_DIR}/mihomo-linux-amd64-${MIHOMO_VERSION}"

# Generate config.yaml with native multi-subscription providers and exclude-filter
{
	cat <<EOF
mixed-port: ${PROXY_PORT}
allow-lan: false
ipv6: false
mode: rule
log-level: info
unified-delay: true
external-controller: 127.0.0.1:9090

proxy-providers:
EOF
	for sname in "${SUB_NAMES[@]}"; do
		cat <<EOF
  ${sname}:
    type: file
    path: ./${sname}.yaml
    exclude-filter: "(?i)剩余|距离下次|重置|到期|套餐|建议|防丢|放丢失|官网:|https?://|Expire|Traffic"
    health-check:
      enable: true
      interval: 120
      url: https://www.gstatic.com/generate_204
EOF
	done
	cat <<EOF

proxy-groups:
  - name: CHECKIN_AUTO
    type: url-test
    url: "${PROXY_TEST_URL}"
    interval: 60
    tolerance: 150
    lazy: false
    use:
EOF
	for sname in "${SUB_NAMES[@]}"; do
		echo "      - ${sname}"
	done
	cat <<EOF

  - name: CHECKIN
    type: select
    proxies:
      - CHECKIN_AUTO
    use:
EOF
	for sname in "${SUB_NAMES[@]}"; do
		echo "      - ${sname}"
	done
	cat <<EOF

rules:
  - MATCH,CHECKIN
EOF
} > config.yaml

echo "[INFO] Starting mihomo on 127.0.0.1:${PROXY_PORT}..."
nohup "${MIHOMO_BIN}" -d "${PROXY_DIR}" -f config.yaml > mihomo.log 2>&1 &
echo $! > mihomo.pid

PROXY_URL="http://127.0.0.1:${PROXY_PORT}"

echo "[INFO] Benchmarking all proxy nodes and probing AgentRouter WAF pass..."
set +e
python3 - <<PYEOF
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request

CTRL = "http://127.0.0.1:9090"
PROXY_URL = "${PROXY_URL}"
TEST_URL = "${PROXY_TEST_URL}"
RUNNER_DIRECT_IP = "${RUNNER_DIRECT_IP}"
GITHUB_ENV = os.environ.get("GITHUB_ENV", "")
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"


def ctrl_req(path, method="GET", body=None, timeout=10):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(f"{CTRL}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def get_alive_nodes():
    data = ctrl_req("/proxies")
    proxies = data.get("proxies", {})
    ignored = {"DIRECT", "REJECT", "COMPATIBLE", "PASS", "CHECKIN", "CHECKIN_AUTO", "GLOBAL"}
    alive = []
    dead = []
    for name, info in proxies.items():
        if name in ignored:
            continue
        ptype = str(info.get("type", ""))
        if ptype in ("Selector", "URLTest", "Fallback", "LoadBalance", "Direct", "Reject", "Compatible", "Pass"):
            continue
        history = info.get("history") or []
        delay = history[-1].get("delay", 0) if history else 0
        if isinstance(delay, (int, float)) and delay > 0:
            alive.append((name, ptype, int(delay)))
        else:
            dead.append((name, ptype))
    return alive, dead


alive_nodes = []
dead_nodes = []
for _ in range(3):
    try:
        q = urllib.parse.urlencode({"url": TEST_URL, "timeout": "5000"})
        ctrl_req(f"/group/CHECKIN_AUTO/delay?{q}", timeout=12)
    except Exception:
        pass
    time.sleep(2)
    try:
        alive_nodes, dead_nodes = get_alive_nodes()
    except Exception:
        alive_nodes, dead_nodes = [], []
    if alive_nodes:
        break

print(f"[INFO] Node benchmark summary: {len(alive_nodes)} alive, {len(dead_nodes)} dead/timeout")
if not alive_nodes:
    print("[FAILED] Proxy health check failed: 0 alive nodes across subscriptions")
    sys.exit(2)


def sort_key(item):
    name, ptype, delay = item
    proto_rank = 1 if "hysteria" in ptype.lower() else 0
    quality_rank = 0 if any(k in name for k in ("原生", "直连", "专线", "IEPL", "IPLC")) else 1
    upper = name.upper()
    if "SG" in upper or "SINGAPORE" in name or "新加坡" in name:
        region_rank = 0
    elif "HK" in upper or "HONG" in upper or "香港" in name:
        region_rank = 1
    elif "TW" in upper or "TAIWAN" in upper or "台湾" in name:
        region_rank = 2
    elif "JP" in upper or "JAPAN" in upper or "日本" in name:
        region_rank = 3
    elif "US" in upper or "AMERICA" in upper or "美国" in name:
        region_rank = 4
    else:
        region_rank = 5
    return (quality_rank, proto_rank, region_rank, delay)


alive_nodes.sort(key=sort_key)


def curl_get(url, max_time=10, ua=None):
    cmd = ["curl", "-sL", "-x", PROXY_URL, "--max-time", str(max_time)]
    if ua:
        cmd.extend(["-H", f"User-Agent: {ua}"])
    cmd.append(url)
    res = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    return res.returncode, res.stdout.strip()


def write_env_and_exit(selected_label="", clean_nodes_file=""):
    print("[INFO] Proxy is scoped to CHECKIN_PROXY_URL (browser/python only, not global HTTP_PROXY)")
    if GITHUB_ENV:
        with open(GITHUB_ENV, "a", encoding="utf-8") as f:
            f.write(f"CHECKIN_PROXY_URL={PROXY_URL}\n")
            if clean_nodes_file:
                f.write(f"CHECKIN_CLEAN_NODES_FILE={clean_nodes_file}\n")
            if selected_label:
                f.write(f"CHECKIN_PROXY_NODE={selected_label}\n")
    sys.exit(0)


fastest_valid = None
clean_nodes = []
seen_ips = set()
max_unique_ip_probes = 18
max_clean_nodes = 4

for name, ptype, delay in alive_nodes:
    if len(clean_nodes) >= max_clean_nodes:
        print(f"[INFO] Collected {len(clean_nodes)} clean nodes (cap={max_clean_nodes}), stopping probe loop")
        break
    if len(seen_ips) >= max_unique_ip_probes:
        print(f"[INFO] Reached max unique IP probe cap ({max_unique_ip_probes}), stopping probe loop")
        break
    try:
        ctrl_req("/proxies/CHECKIN", method="PUT", body={"name": name})
        ctrl_req("/connections", method="DELETE")
    except Exception as exc:
        print(f"[WARN] Failed to switch to {name}: {exc}")
        continue

    rc_ip, out_ip = curl_get("https://api.ipify.org", max_time=8)
    if rc_ip != 0 or not out_ip or (RUNNER_DIRECT_IP and out_ip == RUNNER_DIRECT_IP):
        print(f"[PROBE] {name} ({ptype}, {delay}ms) -> ip check failed (ip={out_ip!r})")
        continue

    if fastest_valid is None:
        fastest_valid = name

    if out_ip in seen_ips:
        print(f"[SKIP] {name} ({ptype}, {delay}ms) -> duplicate exit IP {out_ip}, skipping")
        continue
    seen_ips.add(out_ip)

    _, info_raw = curl_get("http://ip-api.com/line?fields=country,isp,query", max_time=6)
    info_parts = [p.strip() for p in info_raw.splitlines() if p.strip()]
    route_desc = " / ".join(info_parts) if info_parts else out_ip

    _, body = curl_get("https://agentrouter.org", max_time=10, ua=UA)
    title_match = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    title = title_match.group(1).strip() if title_match else ""
    has_waf = bool(re.search(r"Access Verification|Please slide to verify|请进行验证", body, re.IGNORECASE))
    print(f"[PROBE] {name} ({ptype}, {delay}ms) -> {route_desc} | title={title!r} | waf={has_waf}")

    if "Agent Router" in title and not has_waf:
        clean_nodes.append({"name": name, "type": ptype, "route": route_desc})
        print(f"[INFO] Clean AgentRouter candidate #{len(clean_nodes)}: {name} ({ptype}, {route_desc})")

if clean_nodes:
    primary = clean_nodes[0]
    clean_nodes_file = os.path.join(os.getcwd(), "clean_nodes.json")
    with open(clean_nodes_file, "w", encoding="utf-8") as f:
        json.dump(clean_nodes, f, ensure_ascii=False, indent=2)
    try:
        ctrl_req("/proxies/CHECKIN", method="PUT", body={"name": primary["name"]})
        ctrl_req("/connections", method="DELETE")
    except Exception as exc:
        print(f"[WARN] Failed to lock primary clean node {primary['name']}: {exc}")
    selected_label = f"{primary['name']} ({primary['route']})"
    print(f"[SUCCESS] Proxy is ready: {PROXY_URL}")
    print(f"[SUCCESS] Locked clean AgentRouter proxy node pool ({len(clean_nodes)} node(s)); primary: {selected_label}")
    write_env_and_exit(selected_label=selected_label, clean_nodes_file=clean_nodes_file)

fallback_node = fastest_valid or alive_nodes[0][0]
try:
    ctrl_req("/proxies/CHECKIN", method="PUT", body={"name": fallback_node})
    ctrl_req("/connections", method="DELETE")
except Exception:
    pass
print(f"[WARN] All {len(seen_ips)} probed exit IPs triggered AgentRouter WAF challenge; keeping fastest alive node: {fallback_node}")
print(f"[SUCCESS] Proxy is ready (WAF-challenged): {PROXY_URL}")
write_env_and_exit(selected_label=f"{fallback_node} (WAF-challenged)")
PYEOF
SELECTOR_RC=$?
set -e

if [[ "${SELECTOR_RC}" -ne 0 ]]; then
	tail -n 40 mihomo.log || true
	if [[ -f mihomo.pid ]]; then
		kill "$(cat mihomo.pid)" 2>/dev/null || true
	fi
	if [[ "${PROXY_REQUIRED}" == "true" ]]; then
		exit 1
	fi
	exit 0
fi
