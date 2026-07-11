# -*- coding: utf-8 -*-
"""IOC(침해지표) 추출 — 위협 인텔/CERT용 방어 도구.

리포트·로그 텍스트에서 IP·도메인·URL·해시·이메일·CVE를 뽑는다.
방어자가 흔히 쓰는 defang 표기(hxxp, [.] 등)를 refang 후 추출한다.
"""

import re

# defang → 정상 복원 규칙
_REFANG = [
    (re.compile(r"h(?:xx|XX)p", re.I), "http"),
    (re.compile(r"\[\.\]"), "."),
    (re.compile(r"\(\.\)"), "."),
    (re.compile(r"\[dot\]", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\[at\]", re.I), "@"),
]

_PATTERNS = [
    ("cve", re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)),
    ("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("sha1", re.compile(r"\b[a-fA-F0-9]{40}\b")),
    ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b")),
    ("email", re.compile(r"\b[\w.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+\b")),
    ("url", re.compile(r"\bhttps?://[^\s\"'<>()]+", re.I)),
]

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")

# 도메인처럼 보이지만 실제로는 파일명인 확장자(예: AnyDesk.exe) — 오탐 제거용.
# .com 등 실제 TLD와 겹치지 않는 실행/바이너리 확장자만 포함한다.
_FILE_EXT = {
    "exe", "dll", "dat", "bin", "sys", "bat", "cmd", "ps1", "psm1", "vbs",
    "vbe", "scr", "lnk", "msi", "tmp", "dmp", "iso", "jar", "hta", "cpl", "ocx",
}


def refang(text):
    """defang된 텍스트를 정상 표기로 복원."""
    for rx, repl in _REFANG:
        text = rx.sub(repl, text)
    return text


def _valid_ipv4(ip):
    parts = ip.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def extract(raw, do_refang=True):
    """텍스트에서 IOC를 종류별로 추출해 dict(정렬·중복제거) 반환."""
    text = refang(raw) if do_refang else raw
    iocs = {}
    # 앞선 종류를 지운 뒤 다음 종류를 찾아 중복(도메인이 URL/이메일에 포함 등)을 방지
    for name, rx in _PATTERNS:
        found = rx.findall(text)
        iocs[name] = sorted(set(found))
        text = rx.sub(" ", text)
    ips = sorted({ip for ip in _IPV4.findall(text) if _valid_ipv4(ip)})
    iocs["ipv4"] = ips
    for ip in ips:
        text = text.replace(ip, " ")
    iocs["domain"] = sorted({
        d for d in _DOMAIN.findall(text)
        if d.rsplit(".", 1)[-1].lower() not in _FILE_EXT
    })
    return iocs


def defang_ioc(value):
    """공유 시 안전하도록 IOC를 defang 처리."""
    value = value.replace("http", "hxxp")
    # 마지막 점을 [.]로 (도메인/IP 클릭 방지 최소 처리)
    return re.sub(r"\.", "[.]", value)
