"""威胁情报富化引擎。

移植并扩展自 galah/pkg/enrich，融合业界常见开源蜜罐（Cowrie、Dionaea、T-Pot、OpenCanary）
的威胁情报思路：
- 已知互联网扫描器网段与主机名签名
- 可选 GeoIP/ASN 本地查询（GeoLite2 免费版）
- 可选 AbuseIPDB / GreyNoise 离线信誉列表
"""
import ipaddress
import json
import os
import re
import socket
from pathlib import Path
from typing import Dict, Any, Optional


# ---------------------------------------------------------------------------
# 已知扫描器网段（来源：galah/pkg/enrich + 业界公开列表）
# ---------------------------------------------------------------------------
SCANNER_SUBNETS = {
    "censys scanner": [
        "162.142.125.0/24", "167.94.138.0/24", "167.94.145.0/24", "167.94.146.0/24",
        "167.248.133.0/24", "199.45.154.0/24", "199.45.155.0/24", "206.168.34.0/24",
        "2602:80d:1000:b0cc:e::/80", "2620:96:e000:b0cc:e::/80",
        "2602:80d:1003::/112", "2602:80d:1004::/112",
    ],
    "shadowserver scanner": [
        "64.62.202.96/27", "66.220.23.112/29", "74.82.47.0/26",
        "184.105.139.64/26", "184.105.143.128/26", "184.105.247.192/26",
        "216.218.206.64/26", "141.212.0.0/16",
    ],
    "PAN Expanse scanner": ["144.86.173.0/24"],
    "rwth scanner": ["137.226.113.56/26"],
    "shodan scanner": [
        "104.131.0.0/16", "104.236.0.0/16", "107.170.0.0/16", "159.203.0.0/16",
        "185.142.236.0/22", "188.166.0.0/16", "198.199.0.0/16", "198.211.0.0/16",
        "208.80.192.0/21", "209.97.128.0/18", "45.55.0.0/16", "71.6.0.0/16",
    ],
    "binaryedge scanner": [
        "163.172.0.0/16", "195.154.0.0/16", "62.210.0.0/16",
    ],
    "rapid7 sonar": ["71.6.167.0/24", "71.6.171.0/24"],
}

# 主机名后缀识别
HOSTNAME_SCANNER_SIGNATURES = {
    "shodan.io.": "shodan scanner",
    "censys-scanner.com.": "censys scanner",
    "binaryedge.ninja.": "binaryedge scanner",
    "rwth-aachen.de.": "rwth scanner",
    "shadowserver.org.": "shadowserver scanner",
    "panexpanse.com.": "PAN Expanse scanner",
}

# 预编译网络对象
_NETWORKS = {}
for scanner, subnets in SCANNER_SUBNETS.items():
    _NETWORKS[scanner] = []
    for subnet in subnets:
        try:
            _NETWORKS[scanner].append(ipaddress.ip_network(subnet, strict=False))
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# GeoIP / ASN（优先使用本地 GeoLite2-City/ASN 库）
# ---------------------------------------------------------------------------
_GEOIP_CITY = None
_GEOIP_ASN = None


def _geoip_db_path(filename: str) -> Optional[Path]:
    data_dir = Path(__file__).parent.parent / "data"
    for sub in (data_dir, data_dir / "GeoIP"):
        candidate = sub / filename
        if candidate.exists():
            return candidate
    return None


def _load_geoip():
    """延迟加载 GeoIP 库；未安装或不存在时静默跳过。"""
    global _GEOIP_CITY, _GEOIP_ASN
    if _GEOIP_CITY is not None or _GEOIP_ASN is not None:
        return
    try:
        import geoip2.database  # type: ignore
        city_path = _geoip_db_path("GeoLite2-City.mmdb")
        asn_path = _geoip_db_path("GeoLite2-ASN.mmdb")
        if city_path:
            _GEOIP_CITY = geoip2.database.Reader(str(city_path))
        if asn_path:
            _GEOIP_ASN = geoip2.database.Reader(str(asn_path))
    except Exception:
        _GEOIP_CITY = False
        _GEOIP_ASN = False


def geoip_lookup(ip: str) -> Dict[str, Any]:
    """返回 IP 的 GeoIP 信息；无数据时返回空字典。"""
    _load_geoip()
    result = {}
    if _GEOIP_CITY:
        try:
            rec = _GEOIP_CITY.city(ip)
            result["country"] = rec.country.iso_code
            result["country_name"] = rec.country.name
            result["city"] = rec.city.name
            result["latitude"] = rec.location.latitude
            result["longitude"] = rec.location.longitude
        except Exception:
            pass
    if _GEOIP_ASN:
        try:
            rec = _GEOIP_ASN.asn(ip)
            result["asn"] = rec.autonomous_system_number
            result["asn_org"] = rec.autonomous_system_organization
        except Exception:
            pass
    return result


# ---------------------------------------------------------------------------
# 扫描器识别
# ---------------------------------------------------------------------------
def is_known_scanner(ip: str, hostnames: Optional[list] = None) -> str:
    """判断 IP 是否属于已知扫描器，返回扫描器名称或空字符串。"""
    if not ip:
        return ""
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return ""

    for scanner, networks in _NETWORKS.items():
        for network in networks:
            if parsed in network:
                return scanner

    if hostnames:
        for host in hostnames:
            h = host.lower()
            for suffix, scanner in HOSTNAME_SCANNER_SIGNATURES.items():
                if h.endswith(suffix.lower()):
                    return scanner
    return ""


def reverse_dns(ip: str) -> str:
    """尝试反向 DNS；失败返回空字符串。"""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def enrich_ip(ip: str, hostnames: Optional[list] = None) -> Dict[str, Any]:
    """综合富化：扫描器识别、反向 DNS、GeoIP。"""
    scanner = is_known_scanner(ip, hostnames)
    rdns = reverse_dns(ip) if not scanner else ""
    result = {
        "ip": ip,
        "known_scanner": scanner,
        "is_scanner": bool(scanner),
        "reverse_dns": rdns,
    }
    result.update(geoip_lookup(ip))
    return result


def scanner_risk_bonus(ip: str) -> float:
    """如果 IP 是已知扫描器，返回额外风险加分。"""
    return 1.5 if is_known_scanner(ip) else 0.0


# ---------------------------------------------------------------------------
# 外部威胁情报列表（离线/可选）
# ---------------------------------------------------------------------------
_THREAT_INTEL_DIR = Path(__file__).parent.parent / "data" / "threat_intel"


def _load_ip_list(name: str) -> set:
    """加载 data/threat_intel/<name>.txt 中的 IP/CIDR 列表。"""
    path = _THREAT_INTEL_DIR / f"{name}.txt"
    ips = set()
    if not path.exists():
        return ips
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ips.add(line)
    return ips


def _ip_in_list(ip: str, entries: set) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in entries:
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif entry == ip:
                return True
        except ValueError:
            continue
    return False


def is_in_threat_intel(ip: str, list_name: str = "abuseipdb_top") -> bool:
    """检查 IP 是否在本地威胁情报列表中。"""
    return _ip_in_list(ip, _load_ip_list(list_name))


# ---------------------------------------------------------------------------
# 简单信誉评分（综合多个来源）
# ---------------------------------------------------------------------------
def reputation_score(ip: str, hostnames: Optional[list] = None) -> Dict[str, Any]:
    """返回 IP 综合信誉评分与标签。"""
    scanner = is_known_scanner(ip, hostnames)
    geo = geoip_lookup(ip)
    score = 0.0
    reasons = []
    if scanner:
        score += 55.0
        reasons.append(f"known_scanner:{scanner}")
    if is_in_threat_intel(ip, "abuseipdb_top"):
        score += 25.0
        reasons.append("abuseipdb_top")
    if is_in_threat_intel(ip, "grey_noise_malicious"):
        score += 25.0
        reasons.append("grey_noise_malicious")
    return {
        "ip": ip,
        "score": min(score, 100.0),
        "risk_level": "high" if score >= 50 else "medium" if score >= 20 else "low",
        "reasons": reasons,
        "scanner": scanner,
        "geo": geo,
    }
