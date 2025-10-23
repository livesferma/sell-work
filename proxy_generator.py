"""Proxy generation utilities."""
from __future__ import annotations

import base64
import binascii
import bisect
import ipaddress
import json
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, List, Sequence
from urllib import error as urllib_error
from urllib import request as urllib_request
from urllib.parse import parse_qs, unquote, urlparse

IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?!$)|$)){4}\b"
)

_DOMAIN_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN_PATTERN = rf"(?:{_DOMAIN_LABEL}\.)+{_DOMAIN_LABEL}"
_HOST_PATTERN = rf"(?:\d{{1,3}}(?:\.\d{{1,3}}){{3}}|{_DOMAIN_PATTERN}|localhost|{_DOMAIN_LABEL})"
HOST_PORT_PATTERN = re.compile(rf"(?P<host>{_HOST_PATTERN}):(?P<port>\d{{1,5}})")


@dataclass
class ProxyConfig:
    """Configuration for generating proxy entries."""

    protocol: str
    username: str = ""
    password: str = ""
    start_port: int = 10000
    proxies_per_ip: int = 1
    max_latency_ms: int = 1000
    override_ip: str | None = None

    def validate(self) -> None:
        if self.protocol.lower() not in {"http", "socks5"}:
            raise ValueError("Protocol must be either 'http' or 'socks5'.")

        if not (0 < self.start_port <= 65535):
            raise ValueError("Start port must be between 1 and 65535.")

        if self.proxies_per_ip <= 0:
            raise ValueError("Number of proxies per IP must be positive.")

        if not (0 < self.max_latency_ms <= 10000):
            raise ValueError("Max latency should be between 1 and 10000 milliseconds.")

        if self.override_ip is not None and not IPV4_PATTERN.fullmatch(self.override_ip.strip()):
            raise ValueError("Override IP must be a valid IPv4 address.")


@dataclass
class Endpoint:
    """Combination of host and port extracted from a document."""

    host: str
    port: int
    source: str | None = None


@dataclass
class ShareLink:
    """Representation of a subscription share link."""

    scheme: str
    host: str
    port: int
    params: dict[str, str]
    user_id: str | None = None
    password: str | None = None
    remark: str | None = None
    raw: str = ""

    @property
    def endpoint(self) -> Endpoint:
        return Endpoint(self.host, self.port, source=self.raw)


@dataclass
class ProxyRecord:
    """Represents a generated proxy entry with optional latency info."""

    uri: str
    latency_ms: float | None = None
    source: Endpoint | None = None


@dataclass
class ProxyBatch:
    """Result of proxy generation including diagnostics."""

    records: List[ProxyRecord]
    tested: int = 0
    reachable: int = 0
    within_latency: int = 0

    @property
    def too_slow(self) -> int:
        return max(self.reachable - self.within_latency, 0)

    @property
    def unreachable(self) -> int:
        return max(self.tested - self.reachable, 0)


@dataclass
class DocumentData:
    """Parsed data from an input document."""

    ips: List[str]
    endpoints: List[Endpoint]
    share_links: List[ShareLink]
    line_count: int = 0


@dataclass
class HubSettings:
    """Settings for generating a local V2Ray/Xray hub configuration."""

    inbound_protocol: str = "socks"
    username: str = ""
    password: str = ""
    start_port: int = 10000
    proxy_count: int = 1
    max_latency_ms: int = 1000
    listen_ip: str = "0.0.0.0"
    core_path: str = ""
    geoip_path: str = ""
    max_restart_attempts: int = 5
    db_enabled: bool = True
    db_host: str = ""
    db_port: int = 3306
    db_user: str = ""
    db_password: str = ""
    db_name: str = ""
    db_table: str = ""
    db_proxy_ip: str = ""

    def normalize(self) -> None:
        self.inbound_protocol = self.inbound_protocol.lower()
        if self.inbound_protocol == "socks5":
            self.inbound_protocol = "socks"
        self.core_path = (self.core_path or "").strip()
        self.geoip_path = (self.geoip_path or "").strip()
        self.db_host = (self.db_host or "").strip()
        self.db_user = (self.db_user or "").strip()
        self.db_password = self.db_password or ""
        self.db_name = (self.db_name or "").strip()
        self.db_table = (self.db_table or "").strip()
        self.db_proxy_ip = (self.db_proxy_ip or "").strip()
        self.db_enabled = bool(self.db_enabled)
        try:
            port = int(self.db_port)
        except (TypeError, ValueError):
            port = 3306
        self.db_port = max(1, min(65535, port))
        try:
            attempts = int(self.max_restart_attempts)
        except (TypeError, ValueError):
            attempts = 5
        self.max_restart_attempts = max(1, min(50, attempts))

    def validate(self) -> None:
        self.normalize()
        if self.inbound_protocol not in {"socks", "http"}:
            raise ValueError("Тип входящего прокси должен быть socks или http.")
        if not (0 < self.start_port <= 65535):
            raise ValueError("Начальный порт должен быть в диапазоне 1-65535.")
        if self.proxy_count < 1:
            raise ValueError("Количество прокси должно быть не меньше 1.")
        max_port = self.start_port + max(0, self.proxy_count - 1)
        if max_port > 65535:
            raise ValueError(
                "Расчёт портов вышел за предел 65535. Уменьшите количество прокси или начальный порт."
            )
        if not (1 <= self.max_latency_ms <= 60000):
            raise ValueError("Допустимая задержка должна быть от 1 до 60000 мс.")
        listen = (self.listen_ip or "").strip()
        self.listen_ip = listen or "0.0.0.0"
        if self.max_restart_attempts < 1:
            raise ValueError("Количество попыток перезапуска должно быть положительным.")
        if not (1 <= self.db_port <= 65535):
            raise ValueError("Порт базы данных должен быть в диапазоне 1-65535.")
        if self.db_enabled and self.db_table:
            missing = [
                label
                for label, value in (
                    ("сервер", self.db_host),
                    ("пользователь", self.db_user),
                    ("база", self.db_name),
                )
                if not (value or "").strip()
            ]
            if missing:
                raise ValueError(
                    "Параметры подключения к базе данных заполнены не полностью: "
                    + ", ".join(missing)
                )


@dataclass
class SelectedProxy:
    """Information about a proxy included in the hub configuration."""

    link: ShareLink
    latency_ms: float
    local_port: int
    peer_ip: str | None = None
    country: str | None = None


@dataclass
class ProbeOutcome:
    """Result of probing a remote endpoint."""

    latency_ms: float | None
    peer_ip: str | None = None


@dataclass
class CandidateProxy:
    """Proxy candidate with latency metadata prepared for selection."""

    link: ShareLink
    latency_ms: float
    peer_ip: str | None = None
    country: str | None = None


@dataclass
class HubBuildResult:
    """Result of building a hub configuration."""

    config: dict
    selected: List[SelectedProxy]
    tested: int
    reachable: int
    meta: dict[str, Any]
    candidates: List[CandidateProxy]


def extract_ipv4_addresses(lines: Iterable[str]) -> List[str]:
    """Extract distinct IPv4 addresses while preserving order."""

    seen = set()
    ips: List[str] = []
    for line in lines:
        for match in IPV4_PATTERN.findall(line):
            if match not in seen:
                seen.add(match)
                ips.append(match)
    return ips


def _safe_b64decode(payload: str) -> str:
    padding = "=" * ((4 - len(payload) % 4) % 4)
    decoded = base64.urlsafe_b64decode((payload + padding).encode("utf-8"))
    return decoded.decode("utf-8", errors="ignore")


def _parse_url_endpoint(line: str) -> Endpoint | None:
    parsed = urlparse(line.strip())
    if parsed.hostname and parsed.port:
        return Endpoint(parsed.hostname, parsed.port, source=line)
    return None


def _parse_vless_link(line: str) -> ShareLink | None:
    stripped = line.strip()
    parsed = urlparse(stripped)
    if parsed.scheme.lower() != "vless" or not parsed.hostname or not parsed.port:
        return None

    params = {key: values[-1] for key, values in parse_qs(parsed.query).items() if values}
    remark = unquote(parsed.fragment) if parsed.fragment else None

    return ShareLink(
        scheme="vless",
        host=parsed.hostname,
        port=parsed.port,
        params=params,
        user_id=parsed.username or None,
        password=parsed.password or None,
        remark=remark,
        raw=stripped,
    )


def _parse_vmess_endpoint(line: str) -> Endpoint | None:
    link = _parse_vmess_link(line)
    return link.endpoint if link else None


def _parse_vmess_link(line: str) -> ShareLink | None:
    payload = line.strip()[len("vmess://") :]
    if not payload:
        return None
    try:
        decoded = _safe_b64decode(payload)
    except (ValueError, binascii.Error):
        return None

    try:
        data = json.loads(decoded)
    except json.JSONDecodeError:
        return None

    host = data.get("add") or data.get("host")
    port = data.get("port")
    user_id = data.get("id")
    if not host or port is None or not user_id:
        return None

    try:
        port_value = int(str(port))
    except (TypeError, ValueError):
        return None

    if not (0 < port_value <= 65535):
        return None

    params: dict[str, str] = {}
    for key in ("net", "type", "host", "path", "tls", "sni", "alpn", "security", "encryption", "aid", "scy"):
        value = data.get(key)
        if value is None:
            continue
        params[key] = str(value)

    remark = data.get("ps")

    return ShareLink(
        scheme="vmess",
        host=str(host),
        port=port_value,
        params=params,
        user_id=str(user_id),
        password=None,
        remark=str(remark) if remark else None,
        raw=line.strip(),
    )


def _parse_ss_endpoint(line: str) -> Endpoint | None:
    link = _parse_ss_link(line)
    return link.endpoint if link else None


def _parse_ss_link(line: str) -> ShareLink | None:
    stripped = line.strip()
    parsed = urlparse(stripped)
    host = parsed.hostname
    port = parsed.port
    username = parsed.username
    password = parsed.password

    if host and port:
        params = {"method": username} if username else {}
        remark = unquote(parsed.fragment) if parsed.fragment else None
        return ShareLink(
            scheme="ss",
            host=host,
            port=port,
            params=params,
            user_id=username,
            password=password,
            remark=remark,
            raw=stripped,
        )

    payload = stripped[len("ss://") :]
    if not payload:
        return None

    payload = payload.split("#", 1)[0]
    try:
        decoded = _safe_b64decode(payload)
    except (ValueError, binascii.Error):
        return None

    if "@" in decoded:
        credentials, host_port = decoded.rsplit("@", 1)
    else:
        credentials = ""
        host_port = decoded

    method = None
    passwd = None
    if credentials:
        if ":" in credentials:
            method, passwd = credentials.split(":", 1)
        else:
            method = credentials

    match = HOST_PORT_PATTERN.search(host_port)
    if not match:
        return None

    host_value = match.group("host")
    port_value = int(match.group("port"))
    if not (0 < port_value <= 65535):
        return None

    params = {"method": method} if method else {}
    return ShareLink(
        scheme="ss",
        host=host_value,
        port=port_value,
        params=params,
        user_id=method,
        password=passwd,
        raw=stripped,
    )


def _parse_trojan_link(line: str) -> ShareLink | None:
    stripped = line.strip()
    parsed = urlparse(stripped)
    if parsed.scheme.lower() != "trojan" or not parsed.hostname or not parsed.port:
        return None

    params = {key: values[-1] for key, values in parse_qs(parsed.query).items() if values}
    remark = unquote(parsed.fragment) if parsed.fragment else None

    return ShareLink(
        scheme="trojan",
        host=parsed.hostname,
        port=parsed.port,
        params=params,
        user_id=parsed.username or None,
        password=parsed.password or None,
        remark=remark,
        raw=stripped,
    )


def _parse_host_port_fallback(line: str) -> Endpoint | None:
    match = HOST_PORT_PATTERN.search(line)
    if not match:
        return None

    host = match.group("host")
    port = int(match.group("port"))
    if not (0 < port <= 65535):
        return None

    return Endpoint(host, port, source=line)


def extract_endpoints(lines: Iterable[str], share_links: Sequence[ShareLink] | None = None) -> List[Endpoint]:
    """Extract host/port combinations from subscription-style links."""

    source_lines = list(lines)
    endpoints: List[Endpoint] = []
    seen: set[tuple[str, int]] = set()

    share_items = list(share_links) if share_links is not None else extract_share_links(source_lines)
    for link in share_items:
        key = (link.host, link.port)
        if key not in seen:
            seen.add(key)
            endpoints.append(link.endpoint)

    for line in source_lines:
        stripped = line.strip()
        if not stripped:
            continue

        endpoint = _parse_host_port_fallback(stripped)
        if endpoint and (endpoint.host, endpoint.port) not in seen:
            seen.add((endpoint.host, endpoint.port))
            endpoints.append(endpoint)

    return endpoints


def extract_share_links(lines: Iterable[str]) -> List[ShareLink]:
    """Extract share links from a document preserving duplicates."""

    share_links: List[ShareLink] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue

        lower = stripped.lower()
        link: ShareLink | None
        if lower.startswith("vless://"):
            link = _parse_vless_link(stripped)
        elif lower.startswith("vmess://"):
            link = _parse_vmess_link(stripped)
        elif lower.startswith("ss://"):
            link = _parse_ss_link(stripped)
        elif lower.startswith("trojan://"):
            link = _parse_trojan_link(stripped)
        else:
            link = None

        if link:
            share_links.append(link)

    return share_links


def read_document(file_path: Path) -> DocumentData:
    """Read IPv4 addresses and endpoints from the given file."""

    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    with file_path.open("r", encoding="utf-8", errors="ignore") as file:
        lines = file.readlines()

    line_count = sum(1 for line in lines if line.strip())
    ips = extract_ipv4_addresses(lines)
    share_links = extract_share_links(lines)
    endpoints = extract_endpoints(lines, share_links=share_links)
    return DocumentData(
        ips=ips,
        endpoints=endpoints,
        share_links=share_links,
        line_count=line_count,
    )


def read_ips_from_file(file_path: Path) -> List[str]:
    """Compatibility helper returning only IPv4 addresses from a file."""

    return read_document(file_path).ips


def build_proxy_entry(protocol: str, ip: str, port: int, username: str = "", password: str = "") -> str:
    """Create a single proxy URI."""

    auth_part = ""
    if username and password:
        auth_part = f"{username}:{password}@"
    elif username and not password:
        auth_part = f"{username}@"
    elif password and not username:
        auth_part = f":{password}@"

    return f"{protocol.lower()}://{auth_part}{ip}:{port}"


def _probe_endpoint(endpoint: Endpoint, timeout: float) -> ProbeOutcome:
    """Measure latency to the given endpoint using a TCP handshake."""

    start = time.perf_counter()
    try:
        with socket.create_connection((endpoint.host, endpoint.port), timeout=timeout) as sock:
            elapsed = (time.perf_counter() - start) * 1000.0
            peer_ip: str | None = None
            try:
                peer = sock.getpeername()
                if isinstance(peer, tuple) and peer:
                    peer_ip = peer[0]
                elif isinstance(peer, str):
                    peer_ip = peer
            except OSError:
                peer_ip = None
            return ProbeOutcome(latency_ms=elapsed, peer_ip=peer_ip)
    except OSError:
        return ProbeOutcome(latency_ms=None, peer_ip=None)


def _probe_concurrently(
    items: Sequence[Any], timeout: float, endpoint_getter: Callable[[Any], Endpoint]
) -> list[tuple[int, Any, ProbeOutcome]]:
    """Probe multiple items in parallel using a thread pool."""

    indexed = list(enumerate(items))
    if not indexed:
        return []

    max_workers = min(max(1, len(indexed)), 64)
    results: list[tuple[int, Any, ProbeOutcome]] = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {
            executor.submit(_probe_endpoint, endpoint_getter(item), timeout): (idx, item)
            for idx, item in indexed
        }
        for future in as_completed(future_map):
            idx, item = future_map[future]
            try:
                outcome = future.result()
            except Exception:
                outcome = ProbeOutcome(latency_ms=None, peer_ip=None)
            results.append((idx, item, outcome))

    results.sort(key=lambda entry: entry[0])
    return results


def _generate_from_endpoints(endpoints: Sequence[Endpoint], config: ProxyConfig) -> ProxyBatch:
    endpoints = list(endpoints)
    tested = len(endpoints)
    reachable = 0
    within = 0
    records: List[ProxyRecord] = []

    timeout = max(0.3, min(10.0, config.max_latency_ms / 1000.0 + 0.3))

    for _, endpoint, outcome in _probe_concurrently(endpoints, timeout, lambda ep: ep):
        latency = outcome.latency_ms
        if latency is None:
            continue

        reachable += 1
        if latency <= config.max_latency_ms:
            host = config.override_ip or endpoint.host
            uri = build_proxy_entry(config.protocol, host, endpoint.port, config.username, config.password)
            records.append(ProxyRecord(uri=uri, latency_ms=latency, source=endpoint))
            within += 1

    if not records:
        raise ValueError(
            "Ни один порт из документа не прошёл проверку задержки. Увеличьте лимит или проверьте подключение."
        )

    return ProxyBatch(records=records, tested=tested, reachable=reachable, within_latency=within)


def _generate_from_ips(ips: Sequence[str], config: ProxyConfig) -> ProxyBatch:
    if not ips and not config.override_ip:
        raise ValueError("No IPv4 addresses were found in the selected document.")

    base_ips = list(ips)
    if config.override_ip:
        if base_ips:
            target_ips = [config.override_ip for _ in base_ips]
        else:
            target_ips = [config.override_ip]
    else:
        target_ips = base_ips

    records: List[ProxyRecord] = []
    for idx, ip in enumerate(target_ips):
        for offset in range(config.proxies_per_ip):
            port = config.start_port + idx * config.proxies_per_ip + offset
            if port > 65535:
                raise ValueError("Calculated port exceeds the maximum allowed value of 65535.")
            uri = build_proxy_entry(config.protocol, ip, port, config.username, config.password)
            records.append(ProxyRecord(uri=uri))

    count = len(records)
    return ProxyBatch(records=records, tested=count, reachable=count, within_latency=count)


def generate_proxies(
    ips: Sequence[str],
    config: ProxyConfig,
    endpoints: Sequence[Endpoint] | None = None,
) -> ProxyBatch:
    """Generate proxy entries using document endpoints when available."""

    config.validate()

    if endpoints:
        return _generate_from_endpoints(endpoints, config)

    return _generate_from_ips(ips, config)


def format_proxies_with_latency(records: Sequence[ProxyRecord], max_latency_ms: int) -> List[str]:
    """Append latency metadata to proxy strings."""

    formatted: List[str] = []
    for record in records:
        if record.latency_ms is None:
            formatted.append(f"{record.uri}  # <= {max_latency_ms}ms")
        else:
            formatted.append(f"{record.uri}  # {record.latency_ms:.0f}ms")
    return formatted


def _remove_empty_values(value):  # type: ignore[no-untyped-def]
    """Recursively remove empty lists/dicts and None values."""

    if isinstance(value, dict):
        cleaned = {}
        for key, val in value.items():
            pruned = _remove_empty_values(val)
            if pruned is not None and pruned != {} and pruned != []:
                cleaned[key] = pruned
        return cleaned
    if isinstance(value, list):
        cleaned_list = []
        for item in value:
            pruned = _remove_empty_values(item)
            if pruned is not None and pruned != {} and pruned != []:
                cleaned_list.append(pruned)
        return cleaned_list
    if value is None or value == "":
        return None
    return value


def _build_inbound_config(
    settings: HubSettings, local_port: int, tag: str, listen_host: str | None = None
) -> dict:
    protocol = settings.inbound_protocol
    host = (listen_host or settings.listen_ip or "0.0.0.0").strip() or "0.0.0.0"
    inbound: dict = {
        "tag": tag,
        "listen": host,
        "port": local_port,
        "protocol": protocol,
    }

    accounts: List[dict] = []
    if settings.username or settings.password:
        accounts.append({"user": settings.username or "", "pass": settings.password or ""})

    if protocol == "socks":
        inbound_settings: dict = {"udp": True}
        if accounts:
            inbound_settings["auth"] = "password"
            inbound_settings["accounts"] = accounts
        else:
            inbound_settings["auth"] = "noauth"
        inbound["settings"] = inbound_settings
    else:
        inbound_settings = {"allowTransparent": False}
        if accounts:
            inbound_settings["auth"] = "password"
            inbound_settings["accounts"] = accounts
        inbound["settings"] = inbound_settings

    inbound["sniffing"] = {"enabled": True, "destOverride": ["http", "tls"]}
    return _remove_empty_values(inbound)


def _can_bind_host(listen_ip: str) -> bool:
    """Return True if the current machine can bind to the provided host."""

    host = (listen_ip or "").strip()
    if not host:
        host = "0.0.0.0"

    for family, sockaddr in _resolve_listen_addresses(host):
        if family == socket.AF_INET6:
            bind_addr = (sockaddr[0], 0, 0, 0)
        else:
            bind_addr = (sockaddr[0], 0)

        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                try:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except OSError:
                    pass
            sock.bind(bind_addr)
        except OSError:
            sock.close()
            continue
        sock.close()
        return True

    return False


def _select_listen_host(listen_ip: str) -> tuple[str, str | None]:
    """Return a bindable listen host and optionally the original value."""

    requested = (listen_ip or "").strip() or "0.0.0.0"
    if _can_bind_host(requested):
        return requested, None

    for fallback in ("0.0.0.0", "127.0.0.1"):
        if fallback == requested:
            continue
        if _can_bind_host(fallback):
            return fallback, requested

    raise ValueError(
        "Не удалось привязать ни к одному адресу прослушивания. "
        "Измените IP или проверьте сетевые настройки."
    )


def _resolve_listen_addresses(listen_ip: str) -> list[tuple[int, tuple]]:
    """Return socket families and addresses for probing a listen IP."""

    host = (listen_ip or "0.0.0.0").strip() or "0.0.0.0"
    try:
        infos = socket.getaddrinfo(host, 0, type=socket.SOCK_STREAM)
    except socket.gaierror:
        infos = []

    resolved: list[tuple[int, tuple]] = []
    for family, socktype, proto, _, sockaddr in infos:
        if socktype != socket.SOCK_STREAM:
            continue
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        resolved.append((family, sockaddr))

    if not resolved:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        if family == socket.AF_INET6:
            sockaddr = (host, 0, 0, 0)
        else:
            sockaddr = (host, 0)
        resolved.append((family, sockaddr))

    unique: list[tuple[int, tuple]] = []
    seen = set()
    for family, sockaddr in resolved:
        key = (family, sockaddr[0])
        if key in seen:
            continue
        seen.add(key)
        unique.append((family, sockaddr))
    return unique


def _is_port_available(port: int, listen_ip: str) -> bool:
    """Check whether a TCP port can be bound on the specified interface."""

    for family, sockaddr in _resolve_listen_addresses(listen_ip):
        if family == socket.AF_INET6:
            bind_addr = (sockaddr[0], port, 0, 0)
        else:
            bind_addr = (sockaddr[0], port)

        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                try:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except OSError:
                    pass
            sock.bind(bind_addr)
        except OSError:
            sock.close()
            return False
        sock.close()

    return True


class _PortAllocator:
    """Iterate over free TCP ports starting from the configured base."""

    def __init__(self, listen_ip: str, start_port: int) -> None:
        self.listen_ip = listen_ip or "0.0.0.0"
        self.current = max(1, start_port)
        self.busy: List[int] = []
        self.reserved: List[int] = []

    def allocate(self) -> int:
        while self.current <= 65535:
            candidate = self.current
            self.current += 1
            if _is_port_available(candidate, self.listen_ip):
                self.reserved.append(candidate)
                return candidate
            self.busy.append(candidate)
        raise ValueError(
            "Не удалось найти свободные локальные TCP-порты. Измените начальный порт или уменьшите количество прокси."
        )


def assemble_runtime_config(
    candidates: Sequence[CandidateProxy], settings: HubSettings
) -> tuple[dict[str, Any], List[SelectedProxy], dict[str, Any]]:
    """Build Xray configuration and selected proxy list for given candidates."""

    if not candidates:
        raise ValueError("Нет выбранных серверов для формирования конфигурации.")

    inbounds: List[dict] = []
    outbounds: List[dict] = []
    rules: List[dict] = []
    selected: List[SelectedProxy] = []

    listen_host, replaced_from = _select_listen_host(settings.listen_ip or "0.0.0.0")
    allocator = _PortAllocator(listen_host, settings.start_port)
    allocated_ports: List[int] = []

    for index, candidate in enumerate(candidates):
        local_port = allocator.allocate()
        allocated_ports.append(local_port)

        selected_proxy = SelectedProxy(
            link=candidate.link,
            latency_ms=candidate.latency_ms,
            local_port=local_port,
            peer_ip=candidate.peer_ip,
            country=candidate.country,
        )
        selected.append(selected_proxy)

        inbound_tag = f"in-{local_port}"
        outbound_tag = f"proxy-{index}"
        inbounds.append(_build_inbound_config(settings, local_port, inbound_tag, listen_host))

        if candidate.link.scheme == "vless":
            outbound = _build_vless_outbound_config(candidate.link, outbound_tag)
        elif candidate.link.scheme == "vmess":
            outbound = _build_vmess_outbound_config(candidate.link, outbound_tag)
        elif candidate.link.scheme == "ss":
            outbound = _build_shadowsocks_outbound_config(candidate.link, outbound_tag)
        elif candidate.link.scheme == "trojan":
            outbound = _build_trojan_outbound_config(candidate.link, outbound_tag)
        else:  # pragma: no cover - safeguarded by earlier checks
            raise ValueError(f"Неизвестный тип ссылки: {candidate.link.scheme}")

        outbounds.append(outbound)
        rules.append({"type": "field", "inboundTag": [inbound_tag], "outboundTag": outbound_tag})

    direct_outbound = {"tag": "direct", "protocol": "freedom", "settings": {}}
    outbounds.insert(0, direct_outbound)

    routing: dict[str, Any] = {"domainStrategy": "AsIs", "rules": rules}

    config: dict[str, Any] = {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": routing,
    }

    meta = {
        "busy_ports": allocator.busy,
        "allocated_ports": allocated_ports,
        "listen_effective": listen_host,
    }
    if replaced_from:
        meta["listen_original"] = replaced_from
        meta["listen_warning"] = (
            f"Адрес прослушивания {replaced_from} недоступен. Используем {listen_host}."
        )

    return _remove_empty_values(config), selected, meta


def _normalize_stream_network(raw_value: str | None) -> str:
    """Return a valid Xray network type, falling back to TCP when unknown."""

    if not raw_value:
        return "tcp"

    cleaned = raw_value.strip().lower()
    # Удаляем декоративные символы ("-", "_") и пробелы, которые иногда добавляют генераторы ссылок.
    cleaned = re.sub(r"[^a-z0-9]", "", cleaned)

    if not cleaned or cleaned in {"0", "none", "default"}:
        return "tcp"

    aliases = {
        "mkcp": "kcp",
        "kcp": "kcp",
        "ws": "ws",
        "websocket": "ws",
        "grpc": "grpc",
        "http": "http",
        "h2": "http",
        "http2": "http",
        "splithttp": "http",
        "xhttp": "http",
        "quic": "quic",
        "tcp": "tcp",
    }

    return aliases.get(cleaned, "tcp")


def _build_stream_settings(link: ShareLink) -> dict:
    params = {key.lower(): value for key, value in link.params.items()}

    def _parse_bool(value: str | None) -> bool | None:
        if value is None:
            return None
        lowered = value.strip().lower()
        if not lowered:
            return None
        if lowered in {"1", "true", "yes", "on"}:
            return True
        if lowered in {"0", "false", "no", "off"}:
            return False
        return None

    def _parse_int(value: str | None) -> int | None:
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _select_server_name() -> str | None:
        for key in ("sni", "servername", "server", "peer"):
            candidate = params.get(key)
            if candidate and candidate.strip():
                return candidate.strip()
        host_param = params.get("host")
        if host_param and host_param.strip():
            host_candidate = host_param.split(",")[0].strip()
            if host_candidate:
                return host_candidate
        if link.host and not IPV4_PATTERN.fullmatch(link.host):
            return link.host
        return None

    network = _normalize_stream_network(
        params.get("net") or params.get("network") or params.get("type")
    )
    raw_security = (params.get("security") or params.get("tls") or "").strip().lower()
    if raw_security in {"", "0", "false", "none"}:
        security = "none"
    else:
        security = raw_security
    if security not in {"none", "tls", "xtls", "reality"}:
        security = "tls"

    stream: dict = {"network": network, "security": security}

    packet_encoding = params.get("packetencoding") or params.get("packet")
    if packet_encoding:
        stream["packetEncoding"] = packet_encoding

    if stream["security"] in {"tls", "xtls"}:
        tls_settings: dict = {}
        server_name = _select_server_name()
        if server_name:
            tls_settings["serverName"] = server_name
        fingerprint = params.get("fp") or params.get("fingerprint")
        if fingerprint:
            tls_settings["fingerprint"] = fingerprint
        allow_insecure = _parse_bool(
            params.get("allowinsecure") or params.get("skipcertverify") or params.get("insecure")
        )
        if allow_insecure is not None:
            tls_settings["allowInsecure"] = allow_insecure
        disable_root = _parse_bool(params.get("disablesystemroot"))
        if disable_root is not None:
            tls_settings["disableSystemRoot"] = disable_root
        alpn = params.get("alpn")
        if alpn:
            tls_settings["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
        if tls_settings:
            stream["tlsSettings"] = tls_settings
    elif stream["security"] == "reality":
        reality_settings: dict = {}
        server_name = _select_server_name()
        if server_name:
            reality_settings["serverName"] = server_name
        fingerprint = params.get("fp") or params.get("fingerprint")
        if fingerprint:
            reality_settings["fingerprint"] = fingerprint
        public_key = params.get("publickey") or params.get("pbk")
        if public_key:
            reality_settings["publicKey"] = public_key
        short_id = params.get("shortid") or params.get("sid")
        if short_id:
            reality_settings["shortId"] = short_id
        spider_x = params.get("spiderx") or params.get("spx")
        if spider_x:
            reality_settings["spiderX"] = spider_x
        allow_insecure = _parse_bool(params.get("allowinsecure"))
        if allow_insecure is not None:
            reality_settings["allowInsecure"] = allow_insecure
        stream["realitySettings"] = reality_settings
    else:
        stream["security"] = "none"

    if network == "grpc":
        grpc_settings: dict = {}
        service = params.get("servicename") or params.get("service") or params.get("path")
        if service:
            grpc_settings["serviceName"] = service.lstrip("/")
        mode = params.get("mode")
        if mode:
            grpc_settings["multiMode"] = mode.lower() in {"multi", "gun"}
        authority = params.get("authority")
        if authority:
            grpc_settings["authority"] = authority
        idle_timeout = _parse_int(params.get("idletimeout"))
        if idle_timeout is not None:
            grpc_settings["idle_timeout"] = idle_timeout
        ping_timeout = _parse_int(params.get("pingtimeout"))
        if ping_timeout is not None:
            grpc_settings["ping_timeout"] = ping_timeout
        stream["grpcSettings"] = grpc_settings
    elif network == "ws":
        ws_settings: dict = {}
        path = params.get("path")
        if path:
            ws_settings["path"] = path if path.startswith("/") else f"/{path}"
        host_header = params.get("host") or params.get("authority") or params.get("sni")
        if host_header:
            ws_settings.setdefault("headers", {})["Host"] = host_header.split(",")[0].strip()
        max_early_data = _parse_int(
            params.get("maxearlydata") or params.get("earlydata") or params.get("ed")
        )
        if max_early_data is not None:
            ws_settings["maxEarlyData"] = max_early_data
        early_header = params.get("earlydataheadername") or params.get("eh")
        if early_header:
            ws_settings["earlyDataHeaderName"] = early_header
        stream["wsSettings"] = ws_settings
    elif network == "http":
        http_settings: dict = {}
        host = params.get("host") or params.get("authority") or params.get("sni")
        if host:
            http_settings["host"] = [h.strip() for h in host.split(",") if h.strip()]
        path = params.get("path")
        if path:
            http_settings["path"] = path if path.startswith("/") else f"/{path}"
        method = params.get("method")
        if method:
            http_settings["method"] = method.upper()
        stream["httpSettings"] = http_settings
    elif network == "tcp":
        header_type = params.get("headertype") or params.get("type")
        if header_type and header_type.lower() == "http":
            http_settings: dict = {
                "header": {
                    "type": "http",
                    "request": {
                        "path": [params.get("path") or "/"],
                        "headers": {},
                    },
                }
            }
            host = params.get("host") or params.get("authority")
            if host:
                http_settings["header"]["request"]["headers"]["Host"] = [host]
            stream["tcpSettings"] = http_settings

    return _remove_empty_values(stream)


def _build_vless_outbound_config(link: ShareLink, tag: str) -> dict:
    if not link.user_id:
        raise ValueError("Ссылка VLESS не содержит идентификатор пользователя (UUID).")

    params = {key.lower(): value for key, value in link.params.items()}
    raw_encryption = (params.get("encryption") or "").strip()
    encryption = "none"
    if raw_encryption:
        normalized = raw_encryption.lower()
        match = re.match(r"(none|zero)", normalized)
        if match:
            # Ссылки иногда содержат шум (например, "none=/..."). Берём только допустимое значение из начала.
            encryption = match.group(1)
    user: dict = {
        "id": link.user_id,
        "encryption": encryption,
    }
    flow = params.get("flow")
    if flow:
        user["flow"] = flow
    level = params.get("level")
    if level:
        try:
            user["level"] = int(level)
        except ValueError:
            user["level"] = level

    outbound = {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": link.host,
                    "port": link.port,
                    "users": [user],
                }
            ]
        },
        "streamSettings": _build_stream_settings(link),
    }
    return _remove_empty_values(outbound)


def _build_vmess_outbound_config(link: ShareLink, tag: str) -> dict:
    if not link.user_id:
        raise ValueError("Ссылка VMess не содержит идентификатор пользователя.")

    params = {key.lower(): value for key, value in link.params.items()}
    user: dict = {
        "id": link.user_id,
        "security": params.get("scy") or params.get("security") or "auto",
    }
    alter_id = params.get("aid")
    if alter_id:
        try:
            user["alterId"] = int(alter_id)
        except ValueError:
            user["alterId"] = alter_id

    outbound = {
        "tag": tag,
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": link.host,
                    "port": link.port,
                    "users": [user],
                }
            ]
        },
        "streamSettings": _build_stream_settings(link),
    }
    return _remove_empty_values(outbound)


def _build_trojan_outbound_config(link: ShareLink, tag: str) -> dict:
    password = link.password or link.user_id
    if not password:
        raise ValueError("Ссылка Trojan не содержит пароль.")

    server_entry: dict = {
        "address": link.host,
        "port": link.port,
        "password": password,
    }
    flow = link.params.get("flow")
    if flow:
        server_entry["flow"] = flow
    email = link.remark
    if email:
        server_entry["email"] = email

    outbound = {
        "tag": tag,
        "protocol": "trojan",
        "settings": {"servers": [server_entry]},
        "streamSettings": _build_stream_settings(link),
    }
    return _remove_empty_values(outbound)


def _build_shadowsocks_outbound_config(link: ShareLink, tag: str) -> dict:
    method = link.params.get("method")
    if not method:
        raise ValueError("Ссылка Shadowsocks не содержит метод шифрования.")
    if not link.password:
        raise ValueError("Ссылка Shadowsocks не содержит пароль.")

    server_entry = {
        "address": link.host,
        "port": link.port,
        "method": method,
        "password": link.password,
    }

    outbound = {
        "tag": tag,
        "protocol": "shadowsocks",
        "settings": {"servers": [server_entry]},
    }
    return _remove_empty_values(outbound)


def _is_link_supported_for_runtime(link: ShareLink) -> tuple[bool, str | None]:
    """Check whether the link is compatible with the managed Xray/V2Ray runtime."""

    if link.scheme not in {"vless", "vmess", "ss", "trojan"}:
        return False, "Неизвестный тип ссылки."

    if link.scheme in {"vless", "vmess"} and not link.user_id:
        return False, "Ссылка не содержит идентификатор пользователя."

    params_lower = {key.lower(): value for key, value in link.params.items()}
    if params_lower.get("security", "").lower() == "reality":
        public_key = params_lower.get("publickey") or params_lower.get("pbk")
        if not public_key:
            return False, "REALITY-ссылка не содержит публичный ключ (pbk)."

    if link.scheme == "ss":
        method = link.params.get("method") or link.user_id
        if not method:
            return False, "Не указан метод шифрования Shadowsocks."
        if not link.password:
            return False, "Не указан пароль Shadowsocks."

    if link.scheme == "trojan" and not (link.password or link.user_id):
        return False, "Не указан пароль Trojan."

    return True, None


def build_v2ray_config(share_links: Sequence[ShareLink], settings: HubSettings) -> HubBuildResult:
    """Select suitable links and form a plan for the Xray/V2Ray core."""

    settings.validate()
    links = list(share_links)
    if not links:
        raise ValueError("В документе не найдено ни одной V2Ray-ссылки (vless/vmess/ss/trojan).")

    supported: List[ShareLink] = []
    skipped_notes: List[str] = []
    for link in links:
        ok, reason = _is_link_supported_for_runtime(link)
        if ok:
            supported.append(link)
        else:
            skipped_notes.append(
                f"{link.scheme}://{link.host}:{link.port} — {reason or 'не поддерживается'}"
            )

    if not supported:
        raise ValueError("Нет поддерживаемых ссылок для генерации конфигурации ядра Xray/V2Ray.")

    timeout = max(0.3, min(12.0, settings.max_latency_ms / 1000.0 + 0.5))
    tested = len(supported)
    reachable = 0
    within: List[tuple[ShareLink, float, str | None]] = []

    for _, link, outcome in _probe_concurrently(supported, timeout, lambda item: item.endpoint):
        latency = outcome.latency_ms
        if latency is None:
            continue
        reachable += 1
        if latency <= settings.max_latency_ms:
            within.append((link, latency, outcome.peer_ip))

    if not within:
        raise ValueError(
            "Ни один из серверов не уложился в указанный предел задержки. Увеличьте значение или проверьте подключение."
        )

    within.sort(key=lambda item: item[1])
    candidates: List[CandidateProxy] = [
        CandidateProxy(link=link, latency_ms=latency, peer_ip=peer_ip) for link, latency, peer_ip in within
    ]

    peer_ips = [candidate.peer_ip for candidate in candidates if candidate.peer_ip]
    countries, country_source = _resolve_countries_for_ips(peer_ips, settings.geoip_path or None)
    if countries:
        for candidate in candidates:
            if candidate.peer_ip and candidate.peer_ip in countries:
                candidate.country = countries[candidate.peer_ip]

    active_count = min(settings.proxy_count, len(candidates))
    if active_count <= 0:
        raise ValueError("Нет серверов, удовлетворяющих заданным условиям для запуска.")

    active_candidates = candidates[:active_count]
    config, selected, port_meta = assemble_runtime_config(active_candidates, settings)

    meta_block: dict[str, Any] = {
        "total_links": len(links),
        "supported": tested,
        "reachable": reachable,
        "within_latency": len(candidates),
        "selected": len(selected),
        "skipped": len(links) - tested,
        "max_restart_attempts": settings.max_restart_attempts,
    }
    if countries:
        meta_block["countries_resolved"] = len(countries)
    if country_source:
        meta_block["country_source"] = country_source
    reserve = len(candidates) - len(selected)
    if reserve > 0:
        meta_block["reserve"] = reserve
    if skipped_notes:
        meta_block["skipped_examples"] = skipped_notes[:5]

    if port_meta.get("busy_ports"):
        meta_block["busy_ports"] = list(port_meta["busy_ports"])
    if port_meta.get("allocated_ports"):
        meta_block["allocated_ports"] = list(port_meta["allocated_ports"])
    if port_meta.get("listen_effective"):
        meta_block["listen_effective"] = port_meta["listen_effective"]
    if port_meta.get("listen_original"):
        meta_block["listen_original"] = port_meta["listen_original"]
    if port_meta.get("listen_warning"):
        meta_block["listen_warning"] = port_meta["listen_warning"]

    return HubBuildResult(
        config=config,
        selected=selected,
        tested=tested,
        reachable=reachable,
        meta=meta_block,
        candidates=candidates,
    )


def _read_varint(buffer: memoryview, offset: int) -> tuple[int, int]:
    """Decode a protobuf-style varint from the given buffer."""

    result = 0
    shift = 0
    length = len(buffer)
    while True:
        if offset >= length:
            raise ValueError("Неожиданный конец файла при чтении varint")
        byte = buffer[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
        if shift >= 64:
            raise ValueError("Повреждённый varint в geoip.dat")


def _skip_field(buffer: memoryview, offset: int, wire_type: int) -> int:
    """Skip an unknown protobuf field and return the new offset."""

    if wire_type == 0:  # varint
        _, offset = _read_varint(buffer, offset)
        return offset
    if wire_type == 1:  # 64-bit
        return offset + 8
    if wire_type == 2:  # length-delimited
        size, offset = _read_varint(buffer, offset)
        return offset + size
    if wire_type == 5:  # 32-bit
        return offset + 4
    raise ValueError(f"Неизвестный тип protobuf-поля: {wire_type}")


class _GeoIPDatabase:
    """Minimal reader for geoip.dat files bundled with Xray/V2Ray."""

    def __init__(self, file_path: Path):
        data = file_path.read_bytes()
        self._records: List[tuple[int, int, str]] = []
        self._starts: List[int] = []
        self._parse(memoryview(data))

    def _parse(self, data: memoryview) -> None:
        offset = 0
        length = len(data)
        while offset < length:
            key, offset = _read_varint(data, offset)
            field = key >> 3
            wire = key & 7
            if field == 1 and wire == 2:
                size, offset = _read_varint(data, offset)
                entry_view = data[offset : offset + size]
                offset += size
                self._parse_entry(entry_view)
            else:
                offset = _skip_field(data, offset, wire)

        self._records.sort(key=lambda item: item[0])
        self._starts = [start for start, _, _ in self._records]

    def _parse_entry(self, entry: memoryview) -> None:
        offset = 0
        length = len(entry)
        country_code = ""
        cidrs: List[tuple[bytes, int]] = []

        while offset < length:
            key, offset = _read_varint(entry, offset)
            field = key >> 3
            wire = key & 7
            if field == 1 and wire == 2:
                size, offset = _read_varint(entry, offset)
                country_code = bytes(entry[offset : offset + size]).decode("utf-8", errors="ignore")
                offset += size
            elif field == 2 and wire == 2:
                size, offset = _read_varint(entry, offset)
                cidr_view = entry[offset : offset + size]
                offset += size
                cidr = self._parse_cidr(cidr_view)
                if cidr:
                    cidrs.append(cidr)
            else:
                offset = _skip_field(entry, offset, wire)

        if not country_code or not cidrs:
            return

        code = country_code.strip().upper()
        if not code:
            return

        for ip_bytes, prefix in cidrs:
            if len(ip_bytes) == 4:
                network = ipaddress.IPv4Network(
                    (ipaddress.IPv4Address(int.from_bytes(ip_bytes, "big")), prefix),
                    strict=False,
                )
                start = int(network.network_address)
                end = int(network.broadcast_address)
                self._records.append((start, end, code))

    def _parse_cidr(self, data: memoryview) -> tuple[bytes, int] | None:
        offset = 0
        length = len(data)
        ip_bytes = b""
        prefix: int | None = None

        while offset < length:
            key, offset = _read_varint(data, offset)
            field = key >> 3
            wire = key & 7
            if field == 1 and wire == 2:
                size, offset = _read_varint(data, offset)
                ip_bytes = bytes(data[offset : offset + size])
                offset += size
            elif field == 2 and wire == 0:
                prefix, offset = _read_varint(data, offset)
            else:
                offset = _skip_field(data, offset, wire)

        if ip_bytes and prefix is not None:
            return ip_bytes, prefix
        return None

    def lookup(self, ip: str) -> str | None:
        try:
            value = int(ipaddress.IPv4Address(ip))
        except ipaddress.AddressValueError:
            return None

        if not self._records:
            return None

        index = bisect.bisect_right(self._starts, value) - 1
        while index >= 0:
            start, end, code = self._records[index]
            if start <= value <= end:
                return code
            index -= 1
        return None


_GEOIP_CACHE: dict[Path, _GeoIPDatabase | None] = {}


def _load_geoip_database(path_str: str | None) -> _GeoIPDatabase | None:
    if not path_str:
        return None

    try:
        candidate = Path(path_str).expanduser().resolve()
    except OSError:
        return None

    if candidate in _GEOIP_CACHE:
        return _GEOIP_CACHE[candidate]

    if not candidate.is_file():
        _GEOIP_CACHE[candidate] = None
        return None

    try:
        db = _GeoIPDatabase(candidate)
    except Exception:  # pylint: disable=broad-except
        _GEOIP_CACHE[candidate] = None
        return None

    _GEOIP_CACHE[candidate] = db
    return db


def _resolve_countries_for_ips(
    ips: Sequence[str], geoip_path: str | None = None
) -> tuple[dict[str, str], str | None]:
    """Resolve IP addresses to country codes using geoip.dat and a public API."""

    unique: List[str] = []
    seen: set[str] = set()
    for ip in ips:
        if ip and ip not in seen:
            seen.add(ip)
            unique.append(ip)

    if not unique:
        return {}, None

    results: dict[str, str] = {}
    source: str | None = None

    geo_db = _load_geoip_database(geoip_path)
    if geo_db:
        for ip in list(unique):
            country = geo_db.lookup(ip)
            if country:
                results[ip] = country
        if results:
            source = "geoip"

    unresolved = [ip for ip in unique if ip not in results]
    if not unresolved:
        return results, source

    url = "http://ip-api.com/batch"
    chunk_size = 100
    api_results: dict[str, str] = {}

    for start in range(0, len(unresolved), chunk_size):
        chunk = unresolved[start : start + chunk_size]
        payload = [
            {"query": ip, "fields": "country,countryCode"}
            for ip in chunk
        ]
        data_bytes = json.dumps(payload).encode("utf-8")
        request = urllib_request.Request(
            url,
            data=data_bytes,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib_request.urlopen(request, timeout=5) as response:
                raw = response.read()
        except (urllib_error.URLError, TimeoutError, OSError):
            continue

        try:
            entries = json.loads(raw.decode("utf-8", errors="ignore"))
        except json.JSONDecodeError:
            continue

        if not isinstance(entries, list):
            continue

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if entry.get("status") != "success":
                continue
            query = entry.get("query")
            if not query:
                continue
            country = entry.get("countryCode") or entry.get("country")
            if isinstance(country, str) and country.strip():
                api_results[query] = country.strip().upper()

    if api_results:
        results.update(api_results)
        source = "geoip+api" if source else "api"

    return results, source


def _print_launch_hint() -> None:
    """Advise the user how to start the graphical interface."""

    print(
        "Этот модуль отвечает за обработку подписок. Для запуска интерфейса используйте app.py.",
        flush=True,
    )


if __name__ == "__main__":
    _print_launch_hint()
