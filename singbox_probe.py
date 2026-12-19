# -*- coding: utf-8 -*-
"""
singbox_probe.py — 基于 sing-box 内核的真实延迟探测模块
=====================================================
解决裸 TCP 探测的硬伤：Hysteria2 / TUIC / AnyTLS / VLESS-Reality 等
UDP / 特殊协议用 TCP connect 必然超时，测不准。本模块改用 sing-box 的
Clash API（external_controller）对每个 outbound 做真实 urltest，
能准确测出所有协议节点的真实延迟。

对外暴露：
  - parse_link_to_item(link)       单个分享链接 -> {tag, outbound, link, proto}
  - load_subscription(url/text)    订阅链接/文本 -> [item...]
  - run_probe(items, kernel, ...)  启动内核、逐个测延迟、关闭内核 -> [result...]
  - probe_links(links, kernel,...) 便捷：解析+探测 一步到位

依赖：仅 Python 标准库（subprocess / json / base64 / urllib / tempfile）
"""
import os
import re
import io
import sys
import csv
import json
import base64
import time
import shutil
import socket
import threading
import urllib.parse
import urllib.request
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor

# sing-box 内核默认位置（复用 v2rayN 自带，无需下载）
DEFAULT_KERNEL = r"C:\v2rayN-windows-64\bin\sing_box\sing-box.exe"

# 延迟测试的探测 URL（走代理出口，HK/JP 节点可直连）
DEFAULT_TEST_URL = "https://www.gstatic.com/generate_204"
DEFAULT_TEST_TIMEOUT_MS = 5000

# 常见协议前缀
PROTO_PREFIXES = ("vmess://", "vless://", "trojan://", "ss://", "ssr://",
                 "hysteria2://", "hy2://", "tuic://", "anytls://")

# v1.9.17：这些进程拉起的 sing-box 内核一律不碰（命令行常为空串，会被当僵尸）
_FOREIGN_KERNEL_PARENTS = {"v2rayn.exe", "v2rayn-core.exe", "clash.exe",
                           "mihomo.exe", "clash-verge.exe", "sing-box.exe"}

# TUIC 合法拥塞控制算法（sing-box 1.14 只认这三个）
# ⚠️ 订阅/手填链接里出现 none 等非法值会让内核配置加载 FATAL → 整轮节点全灭
#    （2026-11-04 v1.9.10 事故根因）。解析与建配置时统一回退 bbr。
VALID_TUIC_CC = ("bbr", "cubic", "new_reno")


# ============================================================ 工具函数
def _b64decode(s):
    """容错 base64 解码（自动补 pad）"""
    s = s.strip()
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None


def _clean_tag(name, used):
    """生成 sing-box 合法且唯一的 tag"""
    tag = (name or "node").strip()
    # 去掉会干扰 clash api 的字符（保留中文/字母数字/._-）
    tag = re.sub(r"[^\w\u4e00-\u9fff\.\-]", "_", tag)
    if not tag:
        tag = "node"
    base = tag
    i = 1
    while tag in used:
        i += 1
        tag = f"{base}_{i}"
    used.add(tag)
    return tag


# ============================================================ 分享链接解析 -> sing-box outbound
def parse_link_to_item(link):
    """
    解析单条分享链接 -> dict(tag, outbound, link, proto)
    解析失败返回 None
    """
    link = (link or "").strip()
    if not link:
        return None
    proto = None
    for p in PROTO_PREFIXES:
        if link.lower().startswith(p):
            proto, rest = p[:-3], link[len(p):]
            break
    if proto is None:
        return None

    remark = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
        remark = urllib.parse.unquote(frag)

    used = set()

    if proto == "vmess":
        # ⚠️ v1.9.17 P1：vmess 有两种形态，_parse_vmess 只认旧式 base64 JSON。
        # 本工具导出订阅时会把旧式转成标准 URI（vmess://uuid@host:port?...），
        # 于是「自己导出的订阅自己解析不出来」——实测 10 条订阅里 3 条 vmess
        # parse_link_to_item 返回 None。这会让：① 导出后再导入/回测全部丢节点；
        # ② linkmap 里存了标准 URI 的 vmess 时测速阶段直接少节点。
        # 这里按 v2rayN 的 Resolve() 判据分流：含 '@' 走标准 URI，否则走 base64。
        if "@" in rest.split("?", 1)[0]:
            return _parse_vmess_std(rest, remark, used, link)
        return _parse_vmess(rest, remark, used, link)

    # 其余均为 URI 格式：scheme://userinfo@host:port?query
    # 先拆 query
    query = {}
    if "?" in rest:
        rest, q = rest.split("?", 1)
        query = {k: v[0] for k, v in urllib.parse.parse_qs(q).items()}
    # 拆 userinfo@host:port
    if "@" in rest:
        userinfo, hostport = rest.split("@", 1)
    else:
        userinfo, hostport = "", rest
    # 拆 host:port（兼容 IPv6 [::]:port）
    if "]:" in hostport:
        host, port = hostport.rsplit(":", 1)
        host = host.strip("[]")
    elif ":" in hostport:
        host, port = hostport.rsplit(":", 1)
    else:
        return None
    try:
        port = int(port)
    except Exception:
        return None

    if proto == "vless":
        it = _parse_vless(userinfo, host, port, query, remark, used, link)
    elif proto == "trojan":
        it = _parse_trojan(userinfo, host, port, query, remark, used, link)
    elif proto in ("hysteria2", "hy2"):
        it = _parse_hysteria2(userinfo, host, port, query, remark, used, link)
    elif proto == "tuic":
        it = _parse_tuic(userinfo, host, port, query, remark, used, link)
    elif proto == "anytls":
        it = _parse_anytls(userinfo, host, port, query, remark, used, link)
    elif proto == "ss":
        it = _parse_ss(rest, query, remark, used, link)
    else:
        return None
    if it is not None:
        _mark_ech(it, query)   # v1.9.8: 标记 v2rayN 私有 ECH 格式（标准内核 FATAL）→ 测速跳过
    return it
    return None


def _tls_block(query, allow_insecure_key="allow_insecure"):
    """根据 query 生成 sing-box tls 块"""
    sni = query.get("sni") or query.get("peer") or query.get("host")
    insecure = (str(query.get(allow_insecure_key, "0")).lower() in ("1", "true", "yes")
                or str(query.get("insecure", "0")).lower() in ("1", "true", "yes"))
    block = {"enabled": True}
    if sni:
        block["server_name"] = sni
    if insecure:
        block["insecure"] = True
    alpn = query.get("alpn")
    if alpn:
        block["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
    fp = query.get("fp") or query.get("fingerprint")
    if fp:
        block["utls"] = {"enabled": True, "fingerprint": fp}
    pin = query.get("pinSHA256") or query.get("pin")
    if pin:
        block["certificate_public_key_sha256"] = pin
    return block


def _mark_ech(item, query):
    """标记 v2rayN 私有 ECH 格式节点（ech=domain+https://resolver）。

    标准 sing-box core 不接受该格式（会 FATAL：invalid ECH configs pem），
    v2rayN 用魔改内核才能连。NodeTracker 跳过这类节点的测速，避免：
      ① outbound 初始化失败（比 delay=0 更糟）
      ② 整批 delay=0 污染可用率统计
    这些节点在 v2rayN 里可用，只是本工具标准内核无法测。"""
    if not isinstance(item, dict):
        return
    ech = query.get("ech")
    if ech and ("+https://" in ech or "+http://" in ech):
        item["needs_ech"] = True


def _sanitize_tuic_cc(ob):
    """校验/修正 TUIC 的 congestion_control（v1.9.11 防全灭）。

    sing-box 1.14 只接受 bbr / cubic / new_reno。订阅或手填链接里的
    none 等非法值会让内核配置加载 FATAL，导致**整轮节点全灭**（不是单个
    节点失败），危害极大。这里统一回退到 bbr，保证节点仍可测。

    返回 True 表示发生了修正（非法值 → bbr）。
    只改 outbound，不新增未知字段（sing-box 对未知字段会报错）。
    """
    if not isinstance(ob, dict) or ob.get("type") != "tuic":
        return False
    cc = ob.get("congestion_control")
    if cc is None:
        ob["congestion_control"] = "bbr"
        return True
    cc = str(cc).strip().lower()
    if cc in VALID_TUIC_CC:
        if cc != ob.get("congestion_control"):
            ob["congestion_control"] = cc
        return False
    ob["congestion_control"] = "bbr"
    return True


def _transport(net, query):
    """根据 net/type + query 生成 sing-box transport 块"""
    net = (net or "tcp").lower()
    if net in ("ws", "websocket"):
        t = {"type": "ws", "path": query.get("path", "/")}
        h = query.get("host") or query.get("Host")
        if h:
            t["headers"] = {"Host": h}
        return t
    if net == "grpc":
        t = {"type": "grpc"}
        if query.get("serviceName") or query.get("path"):
            t["service_name"] = query.get("serviceName") or query.get("path")
        return t
    if net in ("h2", "http"):
        t = {"type": "http", "path": [query.get("path", "/")]}
        h = query.get("host") or query.get("Host")
        if h:
            t["host"] = [h]
        return t
    # tcp / kcp / quic 等：返回 None（默认 tcp 无需 transport）
    return None


def _parse_vmess_std(rest, remark, used, link):
    """
    v1.9.17 P1：解析标准 URI 形态的 vmess（vmess://uuid@host:port?query）。

    键名严格对齐 v2rayN 源码（ServiceLib/Handler/Fmt/VmessFmt.cs → ResolveStdVmess
    + BaseFmt.ResolveUriQuery，2026-12-06 核对）：
      · encryption = VMess 加密方式（scy），不是 TLS！security 才是 TLS 类型
        （XTLS/Xray-core#716 4.2.2）
      · security / sni / alpn / fp / type / host / path / headerType / seed /
        serviceName / authority / mode 走 ResolveUriQuery
      · ⚠️ ResolveUriQuery **不读 allowInsecure** —— 标准 URI 形态无法携带
        「允许不安全」。所以导出侧对需要 insecure 的 vmess 不能转标准 URI
        （见 node_stability_tracker._vmess_to_std_uri）。这里解析时仍然兼容
        allowInsecure 参数（部分客户端/面板会写），不影响本工具导出。
    """
    query = {}
    if "?" in rest:
        rest, q = rest.split("?", 1)
        query = {k: v[0] for k, v in urllib.parse.parse_qs(q).items()}
    if "@" not in rest:
        return None
    userinfo, hostport = rest.split("@", 1)
    # 兼容 IPv6 [::]:port
    if "]:" in hostport:
        host, port = hostport.rsplit(":", 1)
        host = host.strip("[]")
    elif ":" in hostport:
        host, port = hostport.rsplit(":", 1)
    else:
        return None
    try:
        port = int(port)
    except Exception:
        return None
    uid = urllib.parse.unquote(userinfo).strip()
    if not (uid and host and port):
        return None

    tag = _clean_tag(remark, used)
    ob = {
        "type": "vmess",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uid,
        "alter_id": int(query.get("aid") or 0),
        # encryption 才是 scy；v2rayN 对非法值回退默认 auto
        "security": (query.get("encryption") or "").strip() or "auto",
    }
    # type = 传输层；v2rayN 用 "tcp" 表示 raw（Global.RawNetworkAlias）
    net = (query.get("type") or "tcp").strip().lower()
    if net == "tcp":
        net = "tcp"
    t = _transport(net, query)
    if t:
        ob["transport"] = t

    # security 才是 TLS 类型（tls / reality / none）
    sec = (query.get("security") or "").strip().lower()
    if sec in ("tls", "reality"):
        ob["tls"] = {"enabled": True}
        sni = (query.get("sni") or "").strip()
        if sni:
            ob["tls"]["server_name"] = sni
        # 标准 URI 官方不读 allowInsecure，但兼容其它客户端写的该参数
        for _k in ("allowInsecure", "insecure", "skip-cert-verify"):
            _v = query.get(_k)
            if _v is not None and str(_v).strip().lower() in ("1", "true", "yes", "on"):
                ob["tls"]["insecure"] = True
                break
        fp = (query.get("fp") or "").strip()
        if fp:
            ob["tls"]["utls"] = {"enabled": True, "fingerprint": fp}
        alpn = (query.get("alpn") or "").strip()
        if alpn:
            ob["tls"]["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
    return {"tag": tag, "outbound": ob, "link": link, "proto": "vmess"}


def _parse_vmess(b64, remark, used, link):
    raw = _b64decode(b64)
    if not raw:
        return None
    try:
        d = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return None
    tag = _clean_tag(remark or d.get("ps", ""), used)
    ob = {
        "type": "vmess",
        "tag": tag,
        "server": d.get("add", ""),
        "server_port": int(d.get("port") or 0),
        "uuid": d.get("id", ""),
        "alter_id": int(d.get("aid", 0)),
        "security": d.get("scy") or "auto",
    }
    net = (d.get("net") or "tcp").lower()
    t = _transport(net, d)
    if t:
        ob["transport"] = t
    if str(d.get("tls", "")).lower() in ("tls", "reality"):
        sni = d.get("sni") or d.get("host")
        ob["tls"] = {"enabled": True}
        if sni:
            ob["tls"]["server_name"] = sni
        # ⚠️ v1.9.15 P0 修复：旧版完全不读 insecure / skip-cert-verify，导致走
        # Cloudflare 橙云的自建 vmess（证书链非系统受信）在 NodeTracker 里必然
        # 证书校验失败 → 测速判死、污染可用率统计。v2rayN 勾了「允许不安全」能用，
        # 本工具却测不通。vmess JSON 字段名各家不一，全部兼容。
        # ⚠️ v1.9.16 P0 修复：verify_cert 语义与其它字段**相反**（true = 要校验）。
        # 旧版把它混进通用循环，`verify_cert=true/1` 会先命中真值分支并错误地置
        # insecure=True —— 这是安全性降级（关掉了本该有的证书校验）。
        # 现在正向字段走通用循环，verify_cert 单独按反向语义处理。
        for _k in ("insecure", "allowInsecure", "allow_insecure",
                   "skip-cert-verify", "skipCertVerify"):
            _v = d.get(_k)
            if _v is None:
                continue
            if str(_v).strip().lower() in ("1", "true", "yes", "on"):
                ob["tls"]["insecure"] = True
                break
        if "insecure" not in ob["tls"]:
            _vc = d.get("verify_cert")
            if _vc is not None and str(_vc).strip().lower() in ("0", "false", "no", "off"):
                ob["tls"]["insecure"] = True      # verify_cert=false 等价于跳过校验
        # uTLS 指纹（缺 chrome 指纹会被 Reality / 严校验服务端拒绝）
        fp = d.get("fp") or d.get("fingerprint")
        if fp:
            ob["tls"]["utls"] = {"enabled": True, "fingerprint": str(fp).strip()}
        alpn = d.get("alpn")
        if alpn:
            ob["tls"]["alpn"] = [a.strip() for a in str(alpn).split(",") if a.strip()]
    if not ob["server"] or not ob["server_port"]:
        return None
    return {"tag": tag, "outbound": ob, "link": link, "proto": "vmess"}


def _b64url_raw(s):
    """
    把 reality public_key 归一成 sing-box 要求的「raw URL-safe base64」。

    ⚠️ 实测（2026-11-04，sing-box 1.14.4）：内核只认 base64.RawURLEncoding，
    即字母表必须是 `-`/`_` 且【不能带 `=` 填充】。而 v2rayN / sing-box 导出、
    各家订阅常见的 reality 链接用的是标准 base64（`+`/`/`，且补 `=`），
    例如 `W8p01zKYvID6W31+pWr0XCvNop7JJFBBsXf+ltmYSBM=`：
      · 原样喂给内核 → FATAL "decode public_key: illegal base64 data at input byte 15"
      · 只换字母表留 `=` → FATAL "…at input byte 43"
    一个坏 pbk 就让整个 outbounds 加载失败 → 内核起不来 → 整轮节点全灭，
    和 TUIC congestion_control=none 是同一类事故，所以在这里统一消毒。
    已是 raw url-safe 的值（43 字符无填充）做replace/rstrip 都是无操作，安全。
    """
    s = (s or "").strip()
    if not s:
        return s
    return s.replace("+", "-").replace("/", "_").rstrip("=")


def _sanitize_reality_pbk(ob):
    """最后防线：确保 outbound 里的 reality.public_key 是内核认的格式（原地改写）"""
    try:
        r = (ob.get("tls") or {}).get("reality") or {}
        pk = r.get("public_key")
        if pk and isinstance(pk, str):
            fixed = _b64url_raw(pk)
            if fixed != pk:
                r["public_key"] = fixed
                return True
    except Exception:
        pass
    return False


# sing-box 1.14 的 VLESS 只认这一个 flow 值（实测：xtls-rx-vision / vision /
# xtls-rprx-vision-udp443 全部 FATAL "unsupported flow"）。xtls-rx-vision 是
# 市面上订阅里很常见的旧写法/错写法，一个就能让整轮全灭 → 归一化掉。
VLESS_FLOW_OK = ("xtls-rprx-vision",)
VLESS_FLOW_ALIAS = {"xtls-rx-vision": "xtls-rprx-vision"}

# sing-box 的 hysteria2 obfs 只认 salamander（实测：其它值 FATAL "unknown obfs type"）
HY2_OBFS_OK = ("salamander",)
HY2_OBFS_FALLBACK = "salamander"


def _sanitize_hy2_obfs(ob):
    """最后防线：hysteria2 obfs 只保留内核认的类型（原地改写）"""
    try:
        o = ob.get("obfs")
        if not isinstance(o, dict):
            return False
        t = str(o.get("type") or "").strip().lower()
        if not t:
            return False
        if t in HY2_OBFS_OK:
            return False
        print(f"[消毒] hysteria2 obfs {t!r} 内核不支持 → {HY2_OBFS_FALLBACK!r}")
        o["type"] = HY2_OBFS_FALLBACK
        return True
    except Exception:
        return False


def _sanitize_vless_flow(ob):
    """
    最后防线：VLESS flow 归一化（原地改写）。
    已知旧写法 → 映射成内核认的值；内核不认的一律摘掉。
    取舍：宁可这个节点少个流控（仍能连），也不能让一条坏 flow 搞死整轮。
    """
    f = ob.get("flow")
    if not f:
        return False
    f = str(f).strip()
    if f in VLESS_FLOW_OK:
        return False
    fixed = VLESS_FLOW_ALIAS.get(f.lower())
    if fixed:
        ob["flow"] = fixed
        print(f"[消毒] VLESS flow {f!r} → {fixed!r}")
        return True
    ob.pop("flow", None)
    print(f"[消毒] VLESS flow {f!r} 内核不支持，已摘除（避免整轮全灭）")
    return True


def _parse_vless(userinfo, host, port, query, remark, used, link):
    security = (query.get("security") or "none").lower()
    tag = _clean_tag(remark, used)
    ob = {
        "type": "vless",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": userinfo,
        "packet_encoding": "xudp",
    }
    flow = query.get("flow")
    if flow:
        # v1.9.12: 旧写法 xtls-rx-vision 在此就归一化（build_config 里还有最后防线）
        ob["flow"] = VLESS_FLOW_ALIAS.get(str(flow).strip().lower(), str(flow).strip())
    t = _transport(query.get("type", "tcp"), query)
    if t:
        ob["transport"] = t
    if security in ("tls", "reality"):
        tls = _tls_block(query)
        if security == "reality":
            pbk = query.get("pbk")
            sid = query.get("sid") or ""
            r = {"enabled": True}
            if pbk:
                r["public_key"] = _b64url_raw(pbk)   # v1.9.12: 消毒成 raw url-safe
            if sid:
                r["short_id"] = sid
            tls["reality"] = r
            tls.pop("insecure", None)
        ob["tls"] = tls
    return {"tag": tag, "outbound": ob, "link": link, "proto": "vless"}


def _parse_trojan(userinfo, host, port, query, remark, used, link):
    tag = _clean_tag(remark, used)
    ob = {
        "type": "trojan",
        "tag": tag,
        "server": host,
        "server_port": port,
        "password": userinfo,
        "tls": _tls_block(query),
    }
    t = _transport(query.get("type", "tcp"), query)
    if t:
        ob["transport"] = t
    return {"tag": tag, "outbound": ob, "link": link, "proto": "trojan"}


def _parse_hysteria2(userinfo, host, port, query, remark, used, link):
    tag = _clean_tag(remark, used)
    ob = {
        "type": "hysteria2",
        "tag": tag,
        "server": host,
        "server_port": port,
        "password": userinfo,
        "tls": _tls_block(query),
    }
    obfs = query.get("obfs")
    if obfs:
        # v1.9.12: sing-box 只认 salamander，别的值直接 FATAL "unknown obfs type"
        # → 一个坏值搞死整轮。不认的一律退化成 salamander（比整轮全灭好得多）。
        ob["obfs"] = {"type": str(obfs).strip().lower()
                      if str(obfs).strip().lower() in HY2_OBFS_OK else HY2_OBFS_FALLBACK,
                      "password": query.get("obfs-password", "")}
    return {"tag": tag, "outbound": ob, "link": link, "proto": "hysteria2"}


def _parse_tuic(userinfo, host, port, query, remark, used, link):
    # userinfo = uuid:password
    uuid, _, password = userinfo.partition(":")
    tag = _clean_tag(remark, used)
    ob = {
        "type": "tuic",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "password": password,
        "congestion_control": query.get("congestion_control", "bbr"),
        "tls": _tls_block(query),
    }
    # v1.9.11: 非法 cc（如 none）会让内核配置 FATAL → 整轮全灭，统一回退 bbr
    cc_fixed = _sanitize_tuic_cc(ob)
    item = {"tag": tag, "outbound": ob, "link": link, "proto": "tuic"}
    if cc_fixed:
        item["cc_normalized"] = True   # 仅记录在 item 层，不写进 sing-box 配置
    return item


def _parse_anytls(userinfo, host, port, query, remark, used, link):
    tag = _clean_tag(remark, used)
    ob = {
        "type": "anytls",
        "tag": tag,
        "server": host,
        "server_port": port,
        "password": userinfo,
        "tls": _tls_block(query),
    }
    return {"tag": tag, "outbound": ob, "link": link, "proto": "anytls"}


def _parse_ss(rest, query, remark, used, link):
    # 去掉可能存在的 @host:port（已在 rest 中，但 userinfo 形式不同）
    # ss:// 形式：base64(method:password)@host:port 或 method:password@host:port
    # 或 新形式 base64(method:password@host:port)
    body = rest
    host, port = "", 0
    if "@" in body:
        left, right = body.split("@", 1)
        method, password = _ss_creds(left)
        if "]:" in right:
            host, p = right.rsplit(":", 1)
            host = host.strip("[]")
        elif ":" in right:
            host, p = right.rsplit(":", 1)
        else:
            return None
        try:
            port = int(p)
        except Exception:
            return None
    else:
        # 整段是 base64(method:password@host:port)
        raw = _b64decode(body)
        if not raw:
            return None
        txt = raw.decode("utf-8", "replace")
        if "@" not in txt:
            return None
        creds, hp = txt.rsplit("@", 1)
        method, password = _ss_creds(creds)
        if "]:" in hp:
            host, p = hp.rsplit(":", 1)
            host = host.strip("[]")
        else:
            host, p = hp.rsplit(":", 1)
        try:
            port = int(p)
        except Exception:
            return None
    if not host or not port or not method or not password:
        return None
    tag = _clean_tag(remark, used)
    ob = {
        "type": "shadowsocks",
        "tag": tag,
        "server": host,
        "server_port": port,
        "method": method,
        "password": password,
    }
    # 简单 obfs 插件（shadowsocks-plugin，sing-box 支持）
    plugin = query.get("plugin")
    if plugin and plugin.startswith("obfs"):
        opts = query.get("plugin-opts", "")
        obfs_host = "www.bing.com"
        obfs_type = "http"
        for kv in opts.split(";"):
            if "=" in kv:
                k, v = kv.split("=", 1)
                if k.strip() == "obfs-host":
                    obfs_host = v.strip()
                elif k.strip() == "obfs":
                    obfs_type = v.strip()
        ob["plugin"] = "shadowsocks-plugin"
        ob["plugin_opts"] = f"obfs={obfs_type};obfs-host={obfs_host}"
    return {"tag": tag, "outbound": ob, "link": link, "proto": "ss"}


def _ss_creds(left):
    """解析 ss 的 method:password。
    v1.9.21 审计 L6：旧版 base64 解码失败时把整段当明文，且默认返回
    ("aes-256-gcm","")——密文被误当明文/凭据为空时静默生成坏节点。
    现在明文 fallback 必须通过启发式校验（含冒号、method 形如加密套件名、
    password 非空），否则返回 ("","")，由 _parse_ss 直接丢弃该链接。"""
    raw = _b64decode(left)
    if raw:
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            txt = raw.decode("utf-8", "replace")
    else:
        txt = left or ""
    if ":" in txt:
        m, p = txt.split(":", 1)
        m, p = m.strip(), p.strip()
        if (m and p and len(m) <= 40
                and re.fullmatch(r"[A-Za-z0-9_\-]+", m)):
            return m, p
    return "", ""


# ============================================================ 订阅加载
_SUB_MAX_BYTES = 8 * 1024 * 1024      # v1.9.21 审计 L7：单份订阅上限（防超大响应 OOM）


def _decode_subscription_text(text):
    """把订阅文本拆成多条分享链接；支持 base64 / 纯文本 / 混合"""
    text = text.strip()
    if not text:
        return []
    links = []
    # 1) 尝试 base64（整段）
    if not text.startswith(("vmess://", "vless://", "trojan://", "ss://",
                            "hysteria2://", "tuic://", "anytls://", "{", "proxies:")):
        raw = _b64decode(text.replace("\n", "").replace(" ", ""))
        if raw:
            try:
                decoded = raw.decode("utf-8", "replace")
                if "://" in decoded:
                    text = decoded
            except Exception:
                pass
    # 2) 按行拆
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(PROTO_PREFIXES):
            links.append(line)
        elif line.startswith("{"):
            # 可能是 sing-box json 订阅
            try:
                cfg = json.loads(line)
                links.extend(_sb_json_to_links(cfg))
            except Exception:
                pass
    return links


def _parse_clash_yaml_proxies(text):
    """v1.8：零依赖解析 Clash YAML 的 proxies 段（只取该段列表项）。

    免费订阅源一大半是 Clash YAML（proxies: ...），NodeTracker 原来只认 URI，
    这类源拉到内容也解析出 0 节点。简易解析器只处理 proxies 段规整的
    `- key: value` 行，遇到顶层新键（无缩进）即停止。
    嵌套块（ws-opts/reality-opts 等）用缩进栈拍平为点分键：
    `ws-opts.path` / `ws-opts.headers.Host`。返回 [dict...]。
    """
    lines = text.splitlines()
    # 定位 proxies: 段（允许前有注释/空行）
    start = None
    for i, ln in enumerate(lines):
        if ln.strip() == "proxies:":
            start = i + 1
            break
    if start is None:
        return []
    items, cur, stack = [], None, []   # stack: [(indent, key)] 点分键前缀链
    for ln in lines[start:]:
        if not ln.strip() or ln.strip().startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip())
        s = ln.strip()
        # 顶层新键才结束 proxies 段；⚠️ 列表项可以与 proxies: 同缩进（列 0），
        # 那也是本段内容不是新键（Q3dlaXpoaQ/V2rayN_Clash_Node_Getter 就是这种）
        if indent == 0 and not s.startswith("- "):
            break
        if s.startswith("- "):
            s = s[2:].strip()
            cur, stack = {}, []
            items.append(cur)
        if cur is None or ":" not in s:
            continue
        while stack and indent <= stack[-1][0]:
            stack.pop()
        k, _, v = s.partition(":")
        k, v = k.strip(), v.strip()
        if v.startswith(("'", '"')) and v.endswith(("'", '"')) and len(v) >= 2:
            v = v[1:-1]
        prefix = "".join(p[1] + "." for p in stack)
        if v:
            cur[prefix + k] = v          # 叶子属性：不入栈（否则会变成下层键前缀）
        else:
            # ⚠️ 入栈存「相对键 k」而非 prefix+k：prefix 由整条栈现场拼出，
            # 存完整键会导致每层重复叠加（ws-opts.ws-opts.headers.Host）
            stack.append((indent, k))
    return [p for p in items if p.get("server") and p.get("port")]


def _truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _clash_tls(p):
    """clash proxy dict → sing-box tls 块（无 tls 需求返回 None）"""
    tls_on = _truthy(p.get("tls")) or bool(p.get("servername") or p.get("sni")) \
        or "reality-opts" in p or "reality-opts" in str(p.get("reality", ""))
    if not tls_on:
        return None
    sni = p.get("servername") or p.get("sni") or p.get("server_name") or ""
    block = {"enabled": True}
    if sni:
        block["server_name"] = sni
    if _truthy(p.get("skip-cert-verify")) or _truthy(p.get("allowInsecure")):
        block["insecure"] = True
    fp = p.get("client-fingerprint")
    if fp:
        block["utls"] = {"enabled": True, "fingerprint": fp}
    # reality（clash.meta 用 reality-opts 嵌套块；简易解析器已拍平其子键）
    pub = p.get("reality-opts.public-key") or p.get("public-key")
    sid = p.get("reality-opts.short-id") or p.get("short-id")
    if pub:
        block["reality"] = {"enabled": True, "public_key": pub}
        if sid:
            block["reality"]["short_id"] = sid
    alpn = p.get("alpn")
    if alpn:
        block["alpn"] = [a.strip() for a in str(alpn).split(",") if a.strip()]
    return block


def _clash_transport(p):
    """clash proxy dict → sing-box transport 块（tcp 返回 None）"""
    net = (p.get("network") or p.get("type") or "tcp").lower()
    if net == "ws":
        t = {"type": "ws"}
        path = p.get("ws-opts.path") or p.get("path")
        if path:
            t["path"] = path
        host = p.get("ws-opts.headers.Host") or p.get("ws-opts.headers.host") \
            or p.get("host")
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "grpc":
        t = {"type": "grpc"}
        svc = p.get("grpc-opts.grpc-service-name") or p.get("serviceName")
        if svc:
            t["service_name"] = svc
        return t
    if net in ("h2", "http"):
        t = {"type": "http", "path": [p.get("h2-opts.path") or p.get("path") or "/"]}
        host = p.get("h2-opts.host") or p.get("host")
        if host:
            t["host"] = [str(host)]
        return t
    return None


def _clash_proxy_to_item(p, used):
    """clash proxy dict → parse_link_to_item 同构 item；不支持的类型返回 None"""
    t = (p.get("type") or "").lower()
    tag = _clean_tag(p.get("name") or "", used)
    try:
        port = int(str(p.get("port") or "0"))
    except Exception:
        return None
    server = p.get("server") or ""
    if not server or not port:
        return None
    ob = {"tag": tag, "server": server, "server_port": port}
    if t == "vmess":
        ob.update({
            "type": "vmess",
            "uuid": p.get("uuid") or "",
            "alter_id": int(str(p.get("alterId") or 0) or 0),
            "security": p.get("cipher") or "auto",
        })
    elif t == "vless":
        ob.update({"type": "vless", "uuid": p.get("uuid") or "",
                   "packet_encoding": "xudp"})
        if p.get("flow"):
            ob["flow"] = p.get("flow")
    elif t == "trojan":
        ob.update({"type": "trojan", "password": p.get("password") or ""})
    elif t == "ss":
        ob.update({"type": "shadowsocks",
                   "method": p.get("cipher") or p.get("method") or "",
                   "password": p.get("password") or ""})
    elif t in ("hysteria2", "hy2"):
        ob.update({"type": "hysteria2", "password": p.get("password") or ""})
        if p.get("obfs"):
            ob["obfs"] = {"type": str(p.get("obfs")).lower(),
                          "password": p.get("obfs-password") or ""}
    elif t == "tuic":
        ob.update({"type": "tuic", "uuid": p.get("uuid") or "",
                   "password": p.get("password") or ""})
        if p.get("congestion-controller"):
            ob["congestion_control"] = p.get("congestion-controller")
        _sanitize_tuic_cc(ob)   # v1.9.11: Clash YAML 的 cc 也可能非法 → 回退 bbr
        if p.get("udp-relay-mode"):
            ob["udp_relay_mode"] = p.get("udp-relay-mode")
    elif t == "anytls":
        ob.update({"type": "anytls", "password": p.get("password") or ""})
    else:
        return None
    tls = _clash_tls(p)
    if tls:
        ob["tls"] = tls
    tr = _clash_transport(p)
    if tr:
        ob["transport"] = tr
    # ⚠️ v1.9.15 P1 修复：旧版 link = type://server（如 vmess://1.2.3.4），无 uuid /
    # 端口 / 传输参数 / 备注。这种残废链接会写进 linkmap，一旦节点进最终组，导出的
    # 订阅里就是一条条不可用的废链接（67 个源里一大半是 Clash YAML）。
    # 改为用 outbound_to_link 还原完整链接；还原失败才退回带端口的最小形式。
    link = outbound_to_link(ob)
    if not link:
        link = "{}://{}:{}#{}".format(ob.get("type", t), server, port,
                                     urllib.parse.quote(tag))
    return {"tag": tag, "outbound": ob, "link": link, "proto": t}


def _sb_json_to_links(cfg):
    """sing-box 配置订阅 -> 还原分享链接（尽力而为，用于输出）"""
    out = []
    for ob in cfg.get("outbounds", []):
        l = outbound_to_link(ob)
        if l:
            out.append(l)
    return out


def _http_get_via_curl(url, proxy="", timeout=30):
    """v1.8：经 curl.exe 子进程拉取（原生支持 socks5h/http 代理）。
    Windows 10 1803+ 自带 C:\\Windows\\System32\\curl.exe。失败返回 None。
    timeout 默认 30s：经代理拉 3MB 大源（SoliSpirit 等）20s 会超时误杀。
    v1.9.21 审计 L7：--max-filesize 限制单份订阅体积（防恶意超大响应打爆内存）。"""
    exe = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"),
                       "System32", "curl.exe")
    if not os.path.exists(exe):
        return None
    cmd = [exe, "-sL", "--max-time", str(int(timeout)),
           "--max-filesize", str(_SUB_MAX_BYTES),
           "-A", "Mozilla/5.0", url]
    if proxy:
        cmd[1:1] = ["-x", proxy]
    try:
        # CREATE_NO_WINDOW：GUI 程序起 curl.exe 不弹黑窗（并发 8 × 67 源会弹一屏）
        r = subprocess.run(cmd, capture_output=True, timeout=timeout + 10,
                           creationflags=0x08000000 if os.name == "nt" else 0)
        if r.returncode == 0 and r.stdout and len(r.stdout) <= _SUB_MAX_BYTES:
            return r.stdout.decode("utf-8", "replace")
    except Exception:
        pass
    return None


def load_subscription(url_or_text, proxy=""):
    """加载订阅：http(s) 链接或本地文本，返回 [item...]

    proxy: v1.8 拉源代理，如 `socks5h://127.0.0.1:10809` / `http://127.0.0.1:10809`。
    空 = 直连。配了代理时优先走 curl.exe（SOCKS 必须），curl 不可用再回退
    urllib（仅 HTTP 代理支持，SOCKS 会静默变直连——所以 socks 场景 curl 必需）。
    """
    text = url_or_text.strip()
    if text.lower().startswith(("http://", "https://")):
        if proxy:
            body = _http_get_via_curl(text, proxy)
            if body is not None:
                text = body
            else:
                # curl 不可用：HTTP 代理可用 urllib ProxyHandler；SOCKS 只能直连碰运气
                try:
                    if proxy.lower().startswith(("socks", "socks5")):
                        print(f"[订阅] curl.exe 不可用，SOCKS 代理 {proxy} 无法经 urllib 使用，回退直连")
                    else:
                        opener = urllib.request.build_opener(
                            urllib.request.ProxyHandler(
                                {"http": proxy, "https": proxy}))
                        req = urllib.request.Request(
                            text, headers={"User-Agent": "Mozilla/5.0"})
                        with opener.open(req, timeout=20) as resp:
                            _b = resp.read(_SUB_MAX_BYTES + 1)
                            if len(_b) > _SUB_MAX_BYTES:
                                print(f"[订阅] 响应超过 {_SUB_MAX_BYTES} 字节上限，已丢弃 {text}")
                                return []
                            text = _b.decode("utf-8", "replace")
                except Exception as e:
                    print(f"[订阅] 拉取失败 {text}: {e}")
                    return []
        else:
            try:
                req = urllib.request.Request(text, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    _b = resp.read(_SUB_MAX_BYTES + 1)
                    if len(_b) > _SUB_MAX_BYTES:
                        print(f"[订阅] 响应超过 {_SUB_MAX_BYTES} 字节上限，已丢弃 {text}")
                        return []
                    text = _b.decode("utf-8", "replace")
            except Exception as e:
                print(f"[订阅] 拉取失败 {text}: {e}")
                return []
    # v1.8：Clash YAML 订阅（proxies: 段）直接转 items，不经 URI 链路
    if text.lstrip().startswith("proxies:") or "\nproxies:" in text:
        items, used = [], set()
        for p in _parse_clash_yaml_proxies(text):
            it = _clash_proxy_to_item(p, used)
            if it:
                items.append(it)
        return items
    links = _decode_subscription_text(text)
    items = []
    for l in links:
        it = parse_link_to_item(l)
        if it:
            items.append(it)
    return items


# ============================================================ sing-box 配置生成
def build_config(items, api_port=9090, secret="sbprobe", speed_port=None):
    """
    由 items 生成 sing-box 配置 dict
    speed_port 非 None 时额外开启 mixed 入口 + 路由，用于真实下载测速
    """
    outbounds = [{"type": "direct", "tag": "direct"}]
    node_tags = []
    for it in items:
        ob = dict(it["outbound"])
        _sanitize_tuic_cc(ob)      # v1.9.11: 最后防线，防非法 cc 让内核 FATAL 整轮全灭
        _sanitize_reality_pbk(ob)  # v1.9.12: 最后防线，防标准 base64 的 pbk 让内核 FATAL
        _sanitize_vless_flow(ob)   # v1.9.12: 最后防线，防旧写法 flow 让内核 FATAL
        _sanitize_hy2_obfs(ob)     # v1.9.12: 最后防线，防未知 obfs 类型让内核 FATAL
        node_tags.append(ob["tag"])
        outbounds.append(ob)
    # selector 聚合所有节点（clash api 需要可见 + 速度测试时切换用）
    outbounds.append({
        "type": "selector",
        "tag": "PROXY",
        "outbounds": node_tags,
    })
    inbounds = []
    route = {"auto_detect_interface": True}
    if speed_port:
        inbounds.append({
            "type": "mixed", "tag": "speed-in",
            "listen": "127.0.0.1", "listen_port": speed_port,
        })
        route = {"final": "PROXY", "auto_detect_interface": True}
    cfg = {
        "log": {"level": "warn", "timestamp": False},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{api_port}",
                "secret": secret,
            }
        },
    }
    return cfg


# ============================================================ 内核运行 + 延迟/速度探测
_NO_PROXY_OPENER = None


def _local_opener():
    """
    访问本机 Clash API 用的 opener —— 强制禁用系统代理。

    ⚠️ 这是「整轮全灭」的头号根因：开着 v2rayN 的系统代理时，urllib 会把
    127.0.0.1:9090 的请求也发给代理，代理连不回本机 → 返回 502 Bad Gateway →
    _wait_api 判定「内核未就绪」→ 一整轮节点全部判失败。
    """
    global _NO_PROXY_OPENER
    if _NO_PROXY_OPENER is None:
        _NO_PROXY_OPENER = urllib.request.build_opener(
            urllib.request.ProxyHandler({}))
    return _NO_PROXY_OPENER


def _api_get(base, secret, path, timeout=8):
    url = base + path
    req = urllib.request.Request(url)
    if secret:
        req.add_header("Authorization", "Bearer " + secret)
    try:
        with _local_opener().open(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


def _api_put(base, secret, path, data, timeout=8):
    req = urllib.request.Request(url=base + path, data=json.dumps(data).encode(),
                                method="PUT")
    req.add_header("Content-Type", "application/json")
    if secret:
        req.add_header("Authorization", "Bearer " + secret)
    try:
        with _local_opener().open(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


def _port_free(port, host="127.0.0.1"):
    """端口是否可用（用于避免多开实例抢同一个 API 端口导致整轮全灭）"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
        return True
    except OSError:
        return False


def _find_free_port(start, tries=200):
    """从 start 起找第一个空闲端口"""
    for p in range(start, start + tries):
        if _port_free(p):
            return p
    return start


_ACTIVE_PIDS = set()      # 本次进程启动过的内核 PID


def _kernel_pid_file():
    try:
        base = (sys._MEIPASS if getattr(sys, "frozen", False)
                else os.path.dirname(os.path.abspath(__file__)))
        return os.path.join(base, ".kernel_pids")
    except Exception:
        return None


def _save_pids():
    p = _kernel_pid_file()
    if not p:
        return
    try:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(sorted(_ACTIVE_PIDS), f)
    except Exception:
        pass


# ---- 内核 stderr 落盘（v1.9.12）--------------------------------------------
# 背景：2026-11-04「整轮 300 节点全灭」事故里，3 个 TUIC 节点带了非法
# congestion_control=none → sing-box 配置加载 FATAL → 内核根本起不来。
# 但 run_probe 把 stderr 丢进了 DEVNULL，FATAL 原因凭空消失，只能靠手工复现
# 才查到。这里改为把 stderr 写临时文件：既不会像 PIPE 那样被 warning 塞满
# 憋死内核，又能在启动失败时把根因取回来（GUI 下 print 不可见，必须落盘）。
LAST_KERNEL_ERROR = {"text": "", "ts": ""}   # 最近一次内核启动失败的 stderr 尾部


def _kernel_err_log_path():
    """内核错误日志位置：打包后 = exe 目录，源码跑 = 源码目录"""
    try:
        base = (os.path.dirname(sys.executable) if getattr(sys, "frozen", False)
                else os.path.dirname(os.path.abspath(__file__)))
    except Exception:
        base = os.getcwd()
    return os.path.join(base, "kernel_errors.log")


def _read_kernel_err(err_path, max_chars=1200):
    """读内核 stderr 尾部（FATAL 原因总在最后几行）"""
    try:
        with open(err_path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 8192))
            raw = f.read()
        txt = raw.decode("utf-8", "replace").strip()
        return txt[-max_chars:] if txt else ""
    except Exception:
        return ""


def _record_kernel_error(err_path):
    """把内核 stderr 尾部存到模块全局 + 追加到 kernel_errors.log（GUI 可见）"""
    txt = _read_kernel_err(err_path)
    if not txt:
        return ""
    LAST_KERNEL_ERROR["text"] = txt
    LAST_KERNEL_ERROR["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        _log = _kernel_err_log_path()
        _sep = "" if (not os.path.exists(_log) or os.path.getsize(_log) == 0) else "\n"
        with open(_log, "a", encoding="utf-8") as f:
            f.write(f"{_sep}[{LAST_KERNEL_ERROR['ts']}] sing-box 内核启动失败\n"
                    f"{txt}\n{'-' * 60}")
    except Exception:
        pass
    print(f"[内核] 启动失败，stderr 尾部：\n{txt}")
    return txt


def _kernel_cmdlines():
    """返回 {pid: 命令行}（只列 sing-box.exe）；查不到就返回空 → 安全优先，不做清理"""
    if sys.platform != "win32":
        return {}
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-CimInstance Win32_Process -Filter \"Name='sing-box.exe'\" | "
             "Select-Object ProcessId,CommandLine | ConvertTo-Csv -NoTypeInformation"],
            capture_output=True, text=True, timeout=15,
            creationflags=0x08000000)
        txt = out.stdout or ""
    except Exception:
        return {}
    res = {}
    try:
        for row in csv.reader(io.StringIO(txt)):
            if len(row) >= 2 and row[0].strip().isdigit():
                res[int(row[0].strip())] = row[1]
    except Exception:
        return {}
    return res


def _kernel_parents():
    """
    v1.9.17：返回 {sing-box pid: 父进程名}，用来把 v2rayN 的内核从「空命令行」里摘出来。

    背景（实测 2026-12-06）：v2rayN 启动的 sing-box.exe 在 Get-CimInstance 下
    CommandLine **就是空串**（不是过渡态，是常态），而 kill_stale_kernels 的判据
    (2) 正是「命令行空串 = 我们的僵尸」→ 每次 NodeTracker 启动/开轮都会把用户
    正在用的 v2rayN 内核杀掉，代理当场断线。注释里「v2rayN 内核命令行正常」的
    安全边界假设不成立。
    判据改为：空命令行时看父进程 —— 父进程是 v2rayN 就绝不碰。
    """
    if sys.platform != "win32":
        return {}
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-CimInstance Win32_Process | "
             "Select-Object ProcessId,ParentProcessId,Name | "
             "ConvertTo-Csv -NoTypeInformation"],
            capture_output=True, text=True, timeout=20,
            creationflags=0x08000000)
        txt = out.stdout or ""
    except Exception:
        return {}
    name_of, parent_of = {}, {}
    try:
        for row in csv.reader(io.StringIO(txt)):
            if len(row) >= 3 and row[0].strip().isdigit():
                pid = int(row[0].strip())
                ppid = row[1].strip()
                name_of[pid] = row[2].strip()
                parent_of[pid] = int(ppid) if ppid.isdigit() else 0
    except Exception:
        return {}
    return {pid: name_of.get(parent_of.get(pid, 0), "")
            for pid, nm in name_of.items() if nm.lower() == "sing-box.exe"}


def kill_stale_kernels():
    """
    清理上次异常退出（被强杀/崩溃）残留的 sing-box 内核。

    ⚠️ 关键：只杀自己的内核，绝不碰 v2rayN 的。识别方式：
      1) 命令行含 sbprobe_ —— 我们自己的临时配置目录（常规僵尸）
      2) 命令行查出来是空串 **且父进程不是 v2rayN** —— Windows 上进程退出过渡态
         /僵尸，Get-CimInstance 返回空命令行，纯靠(1)会漏杀；这类正是「卡住下一轮
         端口 → 整轮全 0」的元凶。
    ⚠️ v1.9.17：实测 v2rayN 的内核命令行本身就是空串，旧版会把它当僵尸杀掉 →
      用户代理当场断线。现在空串必须再看父进程；父进程查询失败时【保守不杀】
      （漏杀僵尸只影响本轮测速，误杀 v2rayN 内核会让用户直接断网）。
    """
    cmds = _kernel_cmdlines()
    if not cmds:
        return 0
    # v1.9.17：只有「含 sbprobe_」是无条件自己的；空命令行必须再过父进程这一关
    _has_empty = any(not (c or "").strip() for c in cmds.values())
    parents = {}
    if _has_empty:
        try:
            parents = _kernel_parents()
        except Exception:
            parents = {}
        if not parents:
            # 父进程查不到 → 无法区分僵尸与 v2rayN 内核 → 保守不杀任何空命令行进程
            cmds = {pid: c for pid, c in cmds.items() if "sbprobe_" in (c or "")}
    killed = 0
    for pid, cmd in cmds.items():
        c = (cmd or "").strip()
        if "sbprobe_" in c:
            pass                                   # 明确是我们自己的临时内核
        elif c == "":
            # v1.9.17：v2rayN 的内核命令行就是空串，父进程是 v2rayN 时绝不碰
            if (parents.get(pid) or "").lower() in _FOREIGN_KERNEL_PARENTS:
                continue
        else:
            continue                               # 有正常命令行且不含 sbprobe_ → 别人的
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                           capture_output=True, timeout=8,
                           creationflags=0x08000000)
            killed += 1
        except Exception:
            pass
    return killed


def _wait_api(base, secret, timeout=12):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        try:
            req = urllib.request.Request(base + "/version")
            if secret:
                req.add_header("Authorization", "Bearer " + secret)
            with _local_opener().open(req, timeout=3) as r:
                if r.status == 200:
                    return True
                last = f"HTTP {r.status}"
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code} {e.reason}"   # 502 = 被系统代理劫持
        except Exception as e:
            last = f"{type(e).__name__}: {e}"
        time.sleep(0.4)
    hint = ""
    if last and "502" in str(last):
        hint = ("  ← 502 说明请求被系统代理劫持了（v2rayN 开着系统代理时，"
                "本机 API 请求也会被发出去）")
    print(f"[内核] Clash API 未就绪（{last}）{hint}")
    return False


def _speed_through_proxy(proxy_url, url, bytes_target=5_000_000, timeout=15):
    """通过本地代理下载测速，返回 KB/s

    v1.9.18 P2 修复（1+2 方案）：
      1) 计时从「首字节到达」开始，剔除 TLS 握手 + 代理建链 + CF TTFB。
         实测 TTFB 1.8~2.6s（节点延迟仅 631ms），旧算法把它算进分母 → 速度
         系统性低估 23~39%。
      2) 目标量 2MB → 5MB，避开 TCP 慢启动主导区（实测 1MB→142 / 2MB→305 /
         5MB→736 KB/s，短流严重低估稳态带宽）。
      总时长仍有硬上限，防慢速节点无限拖延。
    """
    try:
        handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        op = urllib.request.build_opener(handler)
        if url and "/__down" in url:
            # v1.9.18：URL 的 bytes 参数必须与真实读取目标一致。
            # 旧版 URL 写 3000000、实际只读 2000000 就提前断开，口径不明。
            url = re.sub(r"([?&]bytes=)\d+", rf"\g<1>{int(bytes_target)}", url)
            # v1.9.14 P0 修复：CF /__down 对同一 URL 的密集请求会返回 200 空 body，
            # 每次请求带唯一随机参数，绕开 CF 的 URL 级缓存/去重。
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}_nt={time.time_ns()}-{threading.get_ident()}"
        req = urllib.request.Request(url, headers={"User-Agent": "sbprobe-speed"})
        t0 = time.time()
        deadline = t0 + max(float(timeout) * 3, 30)   # 总时长硬上限
        got = 0
        t_first = None
        first_len = 0
        with op.open(req, timeout=timeout) as resp:
            while got < bytes_target:
                if time.time() > deadline:
                    break
                chunk = resp.read(65536)
                if not chunk:
                    break
                if t_first is None:
                    t_first = time.time()   # 首字节到达：计时起点
                    first_len = len(chunk)
                got += len(chunk)
        t_end = time.time()
        transferred = got - first_len
        dt = (t_end - t_first) if t_first is not None else 0.0
        if dt <= 0.05 or transferred <= 0:
            # 只收到首块 / 极慢节点：回退总时长口径，避免除零或虚高
            dt = t_end - t0
            transferred = got
        return (transferred / 1024.0) / dt if dt > 0 else 0.0
    except Exception:
        return 0.0


def run_probe(items, kernel=DEFAULT_KERNEL, api_port=9090, secret="sbprobe",
              test_url=DEFAULT_TEST_URL, test_timeout_ms=DEFAULT_TEST_TIMEOUT_MS,
              per_node_timeout=8, startup_timeout=15,
              measure_speed=False, speed_port=None, concurrency=20, speed_top_n=20,
              speed_url="https://speed.cloudflare.com/__down?bytes=5000000",
              speed_bytes=5_000_000, speed_timeout=15, speed_budget=0.0,
              progress_cb=None, cancel_cb=None, repeat=1, skip_delay=False):
    """
    启动 sing-box -> 并发测延迟 -> 对延迟最快的 top-N 实测下载速度 -> 关闭内核
    两阶段设计（v1.5）：
      阶段1  延迟测试：Clash API 并发 urltest（concurrency 路），831 节点 ~2 分钟
      阶段2  速度测试：selector 全局唯一无法并发，仅对延迟最快 speed_top_n 个
             节点串行实测下载，避免整体耗时爆炸
    返回: ([{"tag","link","proto","delay_ms":int|None,"speed_kbs":float,"ok":bool,
              "speed_tested":bool}], cancelled)
      progress_cb(done, total, phase): phase="delay"/"speed"，每完成一个节点回调
      cancel_cb(): 返回 True 时中止（取消的节点不出现在结果里，已测的保留）
      skip_delay: v1.9.15 —— 阶段B 纯测速时置 True，跳过延迟重测。旧版无条件执行
        _test_delay，只想要速度的调用方白白重测一遍延迟（30 节点×并发 10 纯浪费），
        且重测时抖掉的节点直接拿不到速度数据。
      speed_budget: v1.9.22 P1-6 —— 阶段2 总时间预算（秒），<=0 表示不限。预算耗尽
        即停止测速，未测节点保留 speed_tested=False（不冒充“已测速 0 KB/s”）。
    """
    if not items:
        return [], False
    # 每轮开头清掉上轮的错误，避免旧 FATAL 被当成新一轮的报错重复提示
    LAST_KERNEL_ERROR["text"] = ""
    LAST_KERNEL_ERROR["ts"] = ""
    if not os.path.exists(kernel):
        print(f"[内核] 未找到 sing-box: {kernel}")
        return ([{"tag": it["tag"], "link": it["link"], "proto": it["proto"],
                 "delay_ms": None, "speed_kbs": 0.0, "ok": False,
                 "speed_tested": False} for it in items], False)
    err_path = ""   # 提前占位：build_config/mkdtemp 抛异常时 except 也要能安全引用

    # ⚠️ tag 必须全局唯一（v1.9.12）：同名 tag 会让 sing-box 报
    # "duplicate outbound/endpoint tag" → 配置加载 FATAL → 内核起不来 → 整轮全灭。
    # 这个唯一化原先只在 node_stability_tracker._worker 里做，run_probe 作为公开
    # 入口（probe_links / 外部脚本直接调它）自己不做，等于同一个坑还留着一条侧门：
    # 2026-11-04 验证 stderr 捕获时实测复现过（18 个自有节点 tag 全是 "node" → 全灭）。
    # 必须【原地】改写 it["outbound"]["tag"]：build_config、结果字典、_fail 读的都是
    # 这个字段，只改副本会让返回结果的 tag 与调用方持有的 item 对不上。
    _tag_seen = {}
    for it in items:
        ob = it.get("outbound") or {}
        base = str(ob.get("tag") or "node").strip() or "node"
        n = _tag_seen.get(base, 0)
        _tag_seen[base] = n + 1
        new_tag = base if n == 0 else f"{base}_{n}"
        ob["tag"] = new_tag
        if "tag" in it:          # 顶层 tag 与 outbound.tag 初始同值，一并同步保持一致
            it["tag"] = new_tag

    # ⚠️ 端口必须自适应：同时开两个 exe（或别的程序占了 9090）时，
    # 后启动的内核绑不上端口 → Clash API 起不来 → 整轮节点全部判定失败却没有任何提示
    api_port_used = api_port  # 保留原始端口，供启动竞态重试时换端口
    if not _port_free(api_port):
        api_port = _find_free_port(api_port + 1)
    if measure_speed:
        if not speed_port:
            speed_port = api_port + 1000
        if not _port_free(speed_port):
            speed_port = _find_free_port(speed_port + 1)
    cfg = build_config(items, api_port, secret, speed_port=speed_port if measure_speed else None)
    tmp = tempfile.mkdtemp(prefix="sbprobe_")
    cfg_path = os.path.join(tmp, "config.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)

    base = f"http://127.0.0.1:{api_port}"
    proxy_url = f"http://127.0.0.1:{speed_port}" if measure_speed else None

    # stderr 写临时文件（不能用 PIPE：大量失败节点时内核 warning 会塞满 64KB
    # 管道缓冲区，内核写日志被阻塞 → 整体冻住、所有 API 超时）
    err_path = os.path.join(tmp, "kernel_stderr.log")
    _err_handles = []

    def _spawn():
        fh = open(err_path, "wb")
        _err_handles.append(fh)
        p = subprocess.Popen(
            [kernel, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL, stderr=fh,
            creationflags=0x08000000,  # CREATE_NO_WINDOW
        )
        _ACTIVE_PIDS.add(p.pid)
        _save_pids()
        return p

    proc = None
    try:
        proc = _spawn()
        if not _wait_api(base, secret, startup_timeout):
            # 首次启动竞态（端口/SOCKET 释放延迟，或大规模节点内核起慢）：
            # 换端口重启一次，兜住「偶发整轮全灭」
            print("[内核] 首次启动未就绪，换端口重试一次…")
            if proc:
                try:
                    proc.terminate(); proc.wait(timeout=5)
                except Exception:
                    pass
            api_port = _find_free_port(api_port_used + 1)
            if measure_speed:
                speed_port = api_port + 1000
                if not _port_free(speed_port):
                    speed_port = _find_free_port(speed_port + 1)
            cfg = build_config(items, api_port, secret,
                               speed_port=speed_port if measure_speed else None)
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
            base = f"http://127.0.0.1:{api_port}"
            proxy_url = (f"http://127.0.0.1:{speed_port}" if measure_speed else None)
            proc = _spawn()
            if not _wait_api(base, secret, startup_timeout):
                print("[内核] 重试后仍无法就绪（配置错误或服务异常）")
                try:
                    proc.terminate(); proc.wait(timeout=5)
                except Exception:
                    pass
                # v1.9.12: 取回 FATAL 根因（TUIC cc=none 那类配置错误就靠这个定位）
                _record_kernel_error(err_path)
                return [_fail(it) for it in items], False

        proxies = _api_get(base, secret, "/proxies", timeout=8)
        valid = set(proxies.get("proxies", {}).keys()) if proxies else set()

        results = []
        cancelled = False
        total = len(items)
        done_lock = threading.Lock()
        done_count = [0]

        # ---------- 阶段1：并发延迟测试 ----------
        def _test_delay(it):
            # v1.9.15 skip_delay：阶段B 只想要速度，延迟在阶段A 已测过，不再重测
            if skip_delay:
                return it, None, True
            # 任务真正开跑前再查一次取消（此时可能还在队列里排队）
            if cancel_cb and cancel_cb():
                return None  # 已取消：该节点不测、不出结果
            tag = it["outbound"]["tag"]
            delays = []
            # repeat>1：同一节点连测多次取中位数，抵消单次抖动的误判（精测模式）
            for _ in range(max(1, int(repeat or 1))):
                if cancel_cb and cancel_cb():
                    break
                if tag in valid:
                    ep = f"/proxies/{urllib.parse.quote(tag, safe='')}/delay" + \
                         f"?url={urllib.parse.quote(test_url, safe='')}&timeout={test_timeout_ms}"
                    d = _api_get(base, secret, ep, timeout=per_node_timeout)
                    if d and isinstance(d, dict):
                        dl = d.get("delay")
                        if isinstance(dl, (int, float)) and dl > 0:
                            delays.append(int(dl))
            if delays:
                delays.sort()
                return it, delays[len(delays) // 2], True     # 中位数
            return it, None, False

        workers = max(1, min(int(concurrency or 1), 64))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_test_delay, it) for it in items]
            for f in futures:
                try:
                    r = f.result()
                except Exception:
                    continue
                if r is None:   # 被取消跳过的节点
                    cancelled = True
                    continue
                it, delay, ok = r
                results.append({"tag": it["outbound"]["tag"], "link": it["link"],
                                "proto": it["proto"],
                                "host": it["outbound"].get("server", ""),
                                "port": it["outbound"].get("server_port", ""),
                                "delay_ms": delay, "speed_kbs": 0.0, "ok": ok,
                                "speed_tested": False})
                with done_lock:
                    done_count[0] += 1
                    n = done_count[0]
                if progress_cb:
                    try:
                        progress_cb(n, total, "delay")
                    except Exception:
                        pass
        results.sort(key=lambda r: (not r["ok"], r["delay_ms"] if r["delay_ms"] else 10**9))

        # ---------- 阶段2：仅对延迟最快的 top-N 实测下载速度 ----------
        if measure_speed and proxy_url and not cancelled and speed_top_n > 0:
            tops = [r for r in results if r["ok"]][:int(speed_top_n)]
            _budget = float(speed_budget or 0.0)
            _sp_t0 = time.time()
            for i, r in enumerate(tops, 1):
                if cancel_cb and cancel_cb():
                    cancelled = True
                    break
                # v1.9.22 P1-6：总时间预算耗尽即停（避免串行测速拖过下一轮定时）；
                # 未真正调用测速的节点保持 speed_tested=False，不得冒充“已测 0 KB/s”。
                if _budget > 0 and (time.time() - _sp_t0) >= _budget:
                    break
                _api_put(base, secret, "/proxies/PROXY", {"name": r["tag"]}, timeout=5)
                sp = _speed_through_proxy(proxy_url, speed_url,
                                          speed_bytes, speed_timeout)
                r["speed_kbs"] = round(sp, 1)
                r["speed_tested"] = True
                if progress_cb:
                    try:
                        progress_cb(i, len(tops), "speed")
                    except Exception:
                        pass
        return results, cancelled
    except Exception as e:
        print(f"[内核] 运行异常: {e}")
        _record_kernel_error(err_path)
        return [_fail(it) for it in items], False
    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass
            _ACTIVE_PIDS.discard(proc.pid)
            _save_pids()
        for _fh in _err_handles:
            try:
                _fh.close()
            except Exception:
                pass
        try:
            shutil.rmtree(tmp, ignore_errors=True)
        except Exception:
            pass


def _fail(it):
    return {"tag": it["outbound"]["tag"], "link": it["link"],
            "proto": it["proto"], "host": it["outbound"].get("server", ""),
            "port": it["outbound"].get("server_port", ""), "delay_ms": None,
            "speed_kbs": 0.0, "ok": False, "speed_tested": False}


def probe_links(links, kernel=DEFAULT_KERNEL, **kw):
    """便捷入口：分享链接列表 -> 探测结果"""
    items = []
    for l in links:
        it = parse_link_to_item(l)
        if it:
            items.append(it)
    return run_probe(items, kernel=kernel, **kw)


# ============================================================ outbound -> 分享链接（用于输出订阅）
def outbound_to_link(ob):
    """把 sing-box outbound 尽力还原成分享链接（保证输出订阅可用）"""
    t = ob.get("type")
    tag = ob.get("tag", "node")
    host = ob.get("server", "")
    port = ob.get("server_port", 0)
    name = urllib.parse.quote(tag)
    if t == "vmess":
        d = {
            "v": "2", "ps": tag, "add": host, "port": port,
            "id": ob.get("uuid", ""), "aid": ob.get("alter_id", 0),
            "scy": ob.get("security", "auto"), "net": "tcp",
            "type": "none", "host": "", "path": "", "tls": "",
        }
        tr = ob.get("transport")
        if tr:
            nt = tr.get("type")
            if nt == "ws":
                d["net"] = "ws"
                d["path"] = tr.get("path", "/")
                d["host"] = (tr.get("headers") or {}).get("Host", "")
            elif nt == "grpc":
                d["net"] = "grpc"
                d["path"] = tr.get("service_name", "")
            elif nt == "http":
                d["net"] = "h2"
                d["path"] = (tr.get("path") or ["/"])[0]
                d["host"] = (tr.get("host") or [""])[0]
        if ob.get("tls"):
            d["tls"] = "tls"
            d["sni"] = (ob.get("tls") or {}).get("server_name", "")
        b = base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
        return "vmess://" + b + "#" + name
    if t == "vless":
        tls = ob.get("tls") or {}
        # security 只写一次：reality 优先，否则按是否 tls
        if tls.get("reality", {}).get("enabled"):
            sec = "reality"
        else:
            sec = "tls" if tls else "none"
        q = f"encryption=none&security={sec}"
        if ob.get("flow"):
            q += f"&flow={ob['flow']}"
        tr = ob.get("transport")
        if tr:
            nt = tr.get("type")
            if nt == "ws":
                q += f"&type=ws&path={tr.get('path','/')}"
                if (tr.get("headers") or {}).get("Host"):
                    q += f"&host={tr['headers']['Host']}"
            elif nt == "grpc":
                q += f"&type=grpc&serviceName={tr.get('service_name','')}"
            elif nt == "http":
                q += f"&type=h2&path={(tr.get('path') or ['/'])[0]}"
                if (tr.get("host") or [""])[0]:
                    q += f"&host={tr['host'][0]}"
        if tls.get("server_name"):
            q += f"&sni={tls['server_name']}"
        if tls.get("utls", {}).get("fingerprint"):
            q += f"&fp={tls['utls']['fingerprint']}"
        if tls.get("reality", {}).get("enabled"):
            if tls["reality"].get("public_key"):
                q += f"&pbk={tls['reality']['public_key']}"
            if tls["reality"].get("short_id"):
                q += f"&sid={tls['reality']['short_id']}"
        if tls.get("insecure"):
            q += "&allow_insecure=1"
        if tls.get("alpn"):
            q += f"&alpn={','.join(tls['alpn'])}"
        return f"vless://{ob.get('uuid','')}@{host}:{port}?{q}#{name}"
    if t == "trojan":
        tls = ob.get("tls") or {}
        q = ""
        if tls.get("server_name"):
            q += f"sni={tls['server_name']}"
        if tls.get("insecure"):
            q += "&allow_insecure=1"
        if tls.get("alpn"):
            q += f"&alpn={','.join(tls['alpn'])}"
        tr = ob.get("transport")
        if tr and tr.get("type") == "ws":
            q += f"&type=ws&path={tr.get('path','/')}"
            if (tr.get("headers") or {}).get("Host"):
                q += f"&host={tr['headers']['Host']}"
        q = q.strip("&")
        return f"trojan://{ob.get('password','')}@{host}:{port}?{q}#{name}"
    if t == "hysteria2":
        tls = ob.get("tls") or {}
        q = ""
        if tls.get("server_name"):
            q += f"sni={tls['server_name']}"
        if tls.get("insecure"):
            q += "&insecure=1"
        if tls.get("alpn"):
            q += f"&alpn={','.join(tls['alpn'])}"
        obfs = ob.get("obfs")
        if obfs:
            q += f"&obfs={obfs.get('type','')}&obfs-password={obfs.get('password','')}"
        q = q.strip("&")
        return f"hysteria2://{ob.get('password','')}@{host}:{port}?{q}#{name}"
    if t == "tuic":
        tls = ob.get("tls") or {}
        q = f"congestion_control={ob.get('congestion_control','bbr')}"
        if tls.get("server_name"):
            q += f"&sni={tls['server_name']}"
        if tls.get("insecure"):
            q += "&allow_insecure=1"
        if tls.get("alpn"):
            q += f"&alpn={','.join(tls['alpn'])}"
        return f"tuic://{ob.get('uuid','')}:{ob.get('password','')}@{host}:{port}?{q}#{name}"
    if t == "anytls":
        tls = ob.get("tls") or {}
        q = ""
        if tls.get("server_name"):
            q += f"sni={tls['server_name']}"
        if tls.get("insecure"):
            q += "&insecure=1"
        q = q.strip("&")
        return f"anytls://{ob.get('password','')}@{host}:{port}?{q}#{name}"
    if t == "shadowsocks":
        cred = base64.b64encode(f"{ob.get('method','aes-256-gcm')}:{ob.get('password','')}".encode()).decode()
        return f"ss://{cred}@{host}:{port}#{name}"
    return None


if __name__ == "__main__":
    # 自测：解析样例链接
    sample = ("vless://00000000-0000-0000-0000-000000000000@example.com:41241"
              "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=example.com"
              "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
              "&sid=00000000&type=tcp#Demo-Reality")
    it = parse_link_to_item(sample)
    print(json.dumps(it["outbound"], ensure_ascii=False, indent=2))
    # 还原链接
    print("还原:", outbound_to_link(it["outbound"]))
