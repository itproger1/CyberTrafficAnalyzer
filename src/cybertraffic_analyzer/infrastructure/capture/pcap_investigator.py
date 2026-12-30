"""Read-only Scapy adapter for the guided PCAP investigation report."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections import Counter
from pathlib import Path
from typing import Any

from scapy.error import Scapy_Exception
from scapy.layers.dhcp import DHCP
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.kerberos import Kerberos
from scapy.layers.l2 import CookedLinux, Ether, Loopback
from scapy.layers.ppp import PPP
from scapy.packet import Raw

from cybertraffic_analyzer.application.dto.investigation_dto import (
    AttackInvestigationQuery,
    AttackInvestigationReport,
)
from cybertraffic_analyzer.domain.network.entities.capture import LinkLayer, RawFrame
from cybertraffic_analyzer.infrastructure.capture.pcap_reader import PcapFileSource


def _raw_ip(data: bytes) -> Any:
    """Build an IP packet for a raw-IP link type."""
    if not data:
        return None
    version = data[0] >> 4
    if version == 4:
        return IP(data)
    if version == 6:
        return IPv6(data)
    return None


_BUILDERS: dict[LinkLayer, Any] = {
    LinkLayer.ETHERNET: Ether,
    LinkLayer.LINUX_SLL: CookedLinux,
    LinkLayer.LOOPBACK: Loopback,
    LinkLayer.RAW_IP: _raw_ip,
    LinkLayer.PPP: PPP,
}
_ASCII_STRING = re.compile(rb"[A-Za-z0-9][A-Za-z0-9_.$@/\\-]{2,63}")
_UTF16_STRING = re.compile(rb"(?:[A-Za-z0-9][\x00]){3,63}")
_USER_PATTERNS = (
    re.compile(r"(?i)[a-z0-9.-]+[\\/]+([a-z0-9._$-]{2,64})"),
    re.compile(r"(?i)(?:user(?:name)?|account|principal|client)[=:\s]+([a-z0-9._$-]{2,64})"),
    re.compile(r"(?i)([a-z0-9._$-]{2,64})@[a-z0-9.-]+"),
)
_HOST_PATTERNS = (
    re.compile(r"(?i)(?:host(?:name)?|computer(?:name)?)[=:\s]+([a-z0-9][a-z0-9_.-]{2,63})"),
    re.compile(r"(?i)cifs/([a-z0-9][a-z0-9_.-]{2,63})"),
)
_IGNORED_IDENTITY_VALUES = frozenset(
    {"host", "user", "client", "account", "principal", "ldapservicename", "servicename"}
)
_IDENTITY_PORTS = frozenset({53, 67, 68, 88, 137, 138, 389, 445, 464, 5355, 636, 3268, 3269})
_StreamKey = tuple[str, int, str, int]


class PcapInvestigator:
    """Scan a PCAP stream and expose only evidence needed by the GUI report."""

    def investigate(self, path: Path, query: AttackInvestigationQuery) -> AttackInvestigationReport:
        """Find the target flow, peer identity and readable AD clues."""
        target = ipaddress.ip_address(query.target_ip)
        network = ipaddress.ip_network(query.internal_network, strict=False)
        excluded = frozenset(query.excluded_ips or ())
        frames = PcapFileSource(path)
        packets_scanned = 0
        target_packets = 0
        first_packet_us: int | None = None
        infected_counts: Counter[str] = Counter()
        macs_by_ip: dict[str, set[str]] = {}
        identity_candidates: list[tuple[str, str, tuple[int, ...], bytes, Any]] = []
        target_streams: dict[_StreamKey, list[tuple[int, bytes]]] = {}
        hostnames: set[str] = set()
        users: set[str] = set()
        protocol_users: set[str] = set()
        user_scores: Counter[str] = Counter()
        related_domains: set[str] = set()
        try:
            frames.open()
            while True:
                batch = frames.read_batch(512, 1.0)
                for frame in batch.frames:
                    packets_scanned += 1
                    packet = self._build(frame)
                    if packet is None:
                        continue
                    ip_layer = self._ip_layer(packet)
                    if ip_layer is None:
                        continue
                    source = str(ip_layer.src)
                    destination = str(ip_layer.dst)
                    ports = self._ports(packet)
                    source_ip = ipaddress.ip_address(source)
                    destination_ip = ipaddress.ip_address(destination)

                    if (source_ip == target or destination_ip == target) and (
                        query.target_port is None or query.target_port in ports
                    ):
                        target_packets += 1
                        if first_packet_us is None or frame.captured_at_us < first_packet_us:
                            first_packet_us = frame.captured_at_us
                        peer = destination if source_ip == target else source
                        peer_address = ipaddress.ip_address(peer)
                        if peer_address in network and peer not in excluded:
                            infected_counts[peer] += 1
                        tcp = packet.getlayer(TCP)
                        payload = self._payload(packet)
                        if tcp is not None and payload:
                            stream_key = self._stream_key(source, destination, ports)
                            if stream_key is not None:
                                target_streams.setdefault(stream_key, []).append(
                                    (int(tcp.seq), payload)
                                )

                    source_mac = self._source_mac(packet)
                    if source_mac and source in macs_by_ip:
                        macs_by_ip[source].add(source_mac)
                    elif source_mac and (
                        source in infected_counts
                        or (source_ip in network and source not in excluded)
                    ):
                        macs_by_ip.setdefault(source, set()).add(source_mac)

                    if (
                        source_ip in network
                        and source not in excluded
                        and destination_ip in network
                        and destination_ip != network.broadcast_address
                    ):
                        identity_candidates.append(
                            (source, destination, ports, self._payload(packet), packet)
                        )
                if batch.eof:
                    break
        finally:
            frames.close()

        infected_ip = self._most_likely_infected(infected_counts)
        selected_macs = tuple(sorted(macs_by_ip.get(infected_ip or "", set())))
        controller_ip = self._select_domain_controller(
            identity_candidates, infected_ip, query.domain_controller_ip
        )
        identity_payloads: list[bytes] = []
        if infected_ip is not None:
            for source, destination, ports, payload, packet in identity_candidates:
                if self._is_identity_packet(
                    source,
                    destination,
                    ports,
                    infected_ip,
                    controller_ip,
                ):
                    identity_payloads.append(payload)
                    self._collect_protocol_identity(
                        packet,
                        hostnames,
                        users,
                        related_domains,
                        protocol_users,
                        user_scores,
                    )
                    self._collect_text_identity(payload, hostnames, users, user_scores)
        clean_users = tuple(user for user, _score in user_scores.most_common(1))
        if not clean_users:
            clean_users = tuple(sorted(protocol_users or users))
        notes: tuple[str, ...] = (
            "Имя компьютера и пользователь ищутся в DHCP/DNS/NBNS/LLMNR и "
            "читаемых строках AD-трафика.",
            "Зашифрованные Kerberos/SMB/LDAP поля без доступного диссектора "
            "могут остаться нераспознанными.",
        )
        if not infected_ip:
            notes = (*notes, "Внутренний узел для указанного IOC не найден.")
        parser_status = (
            "Поля протоколов и полезная нагрузка просмотрены"
            if identity_payloads
            else "Подходящие пакеты к контроллеру домена не найдены"
        )
        target_label = (
            f"{query.target_ip}:{query.target_port}"
            if query.target_port is not None
            else query.target_ip
        )
        evidence = (
            (f"Совпадение IOC: {target_label}, пакетов: {target_packets}.",)
            if target_packets
            else (f"IOC {target_label} в PCAP не найден.",)
        )
        return AttackInvestigationReport(
            target_ip=query.target_ip,
            target_port=query.target_port,
            target_flow_found=target_packets > 0,
            target_packet_count=target_packets,
            first_packet_us=first_packet_us,
            infected_ip=infected_ip,
            infected_macs=selected_macs,
            hostnames=tuple(sorted(hostnames)),
            user_accounts=clean_users,
            security_evidence=evidence,
            packets_scanned=packets_scanned,
            parser_status=parser_status,
            notes=notes,
            hostname=next(iter(sorted(hostnames)), None),
            username=next(iter(clean_users), None),
            related_domains=tuple(sorted(related_domains)),
            exe_sha256=self._extract_exe_sha256(target_streams),
        )

    @staticmethod
    def _build(frame: RawFrame) -> Any:
        builder = _BUILDERS.get(frame.link_layer)
        if builder is None:
            return None
        try:
            return builder(frame.payload)
        except (Scapy_Exception, ValueError, TypeError, IndexError, KeyError):
            return None

    @staticmethod
    def _ip_layer(packet: Any) -> Any:
        return packet.getlayer(IP) or packet.getlayer(IPv6)

    @staticmethod
    def _ports(packet: Any) -> tuple[int, ...]:
        tcp = packet.getlayer(TCP)
        if tcp is not None:
            return int(tcp.sport), int(tcp.dport)
        udp = packet.getlayer(UDP)
        if udp is not None:
            return int(udp.sport), int(udp.dport)
        return ()

    @staticmethod
    def _source_mac(packet: Any) -> str | None:
        source = getattr(packet, "src", None)
        return str(source).lower() if source and ":" in str(source) else None

    @staticmethod
    def _stream_key(source: str, destination: str, ports: tuple[int, ...]) -> _StreamKey | None:
        """Return one stable key for both directions of a TCP conversation."""
        if len(ports) != 2:
            return None
        first = (source, ports[0])
        second = (destination, ports[1])
        left, right = sorted((first, second))
        return left[0], left[1], right[0], right[1]

    @staticmethod
    def _payload(packet: Any) -> bytes:
        raw = packet.getlayer(Raw)
        if raw is not None:
            return bytes(raw.load)
        tcp = packet.getlayer(TCP)
        if tcp is not None:
            return bytes(tcp.payload)
        udp = packet.getlayer(UDP)
        return bytes(udp.payload) if udp is not None else b""

    @staticmethod
    def _most_likely_infected(counts: Counter[str]) -> str | None:
        return counts.most_common(1)[0][0] if counts else None

    @classmethod
    def _select_domain_controller(
        cls,
        candidates: list[tuple[str, str, tuple[int, ...], bytes, Any]],
        infected_ip: str | None,
        preferred_ip: str | None,
    ) -> str | None:
        """Prefer the configured .10 host, then infer a controller from AD traffic."""
        if infected_ip is None:
            return preferred_ip
        destinations = [
            destination
            for source, destination, ports, _payload, _packet in candidates
            if source == infected_ip and bool(set(ports) & _IDENTITY_PORTS)
        ]
        if preferred_ip is not None and preferred_ip in destinations:
            return preferred_ip
        return Counter(destinations).most_common(1)[0][0] if destinations else preferred_ip

    @staticmethod
    def _is_identity_packet(
        source: str,
        destination: str,
        ports: tuple[int, ...],
        infected_ip: str,
        domain_controller_ip: str | None,
    ) -> bool:
        if source != infected_ip:
            return False
        if domain_controller_ip is not None and destination != domain_controller_ip:
            return False
        return not ports or bool(set(ports) & _IDENTITY_PORTS)

    @staticmethod
    def _collect_protocol_identity(
        packet: Any,
        hostnames: set[str],
        users: set[str],
        related_domains: set[str],
        protocol_users: set[str] | None = None,
        user_scores: Counter[str] | None = None,
    ) -> None:
        dhcp = packet.getlayer(DHCP)
        if dhcp is not None:
            for option in getattr(dhcp, "options", ()):
                if not isinstance(option, tuple) or len(option) < 2:
                    continue
                name, value = option[0], option[1]
                if name in {"hostname", "client_FQDN"}:
                    text = PcapInvestigator._as_text(value)
                    if text:
                        PcapInvestigator._add_hostname(text, hostnames)
        dns = packet.getlayer(DNS)
        if dns is not None and getattr(dns, "qd", None) is not None:
            name = getattr(dns.qd, "qname", b"")
            text = PcapInvestigator._as_text(name).rstrip(".")
            if text:
                related_domains.add(text)
        kerberos = packet.getlayer(Kerberos)
        root = getattr(kerberos, "root", None) if kerberos is not None else None
        request_body = getattr(root, "reqBody", None)
        principal = getattr(request_body, "cname", None)
        for value in getattr(principal, "nameString", ()) or ():
            identity = PcapInvestigator._as_text(value)
            if identity.endswith("$"):
                PcapInvestigator._add_hostname(identity[:-1], hostnames)
            else:
                candidates: set[str] = set()
                PcapInvestigator._add_username(identity, candidates, hostnames)
                users.update(candidates)
                if protocol_users is not None:
                    protocol_users.update(candidates)
                if user_scores is not None:
                    for candidate in candidates:
                        user_scores[candidate] += 10

    @staticmethod
    def _collect_text_identity(
        payload: bytes,
        hostnames: set[str],
        users: set[str],
        user_scores: Counter[str] | None = None,
    ) -> None:
        if not payload:
            return
        strings = [
            match.group().decode("ascii", "ignore") for match in _ASCII_STRING.finditer(payload)
        ]
        strings.extend(
            match.group().decode("utf-16le", "ignore") for match in _UTF16_STRING.finditer(payload)
        )
        text = "\n".join(strings)
        for pattern_index, pattern in enumerate(_USER_PATTERNS):
            for match in pattern.finditer(text):
                before = set(users)
                PcapInvestigator._add_username(match.group(1), users, hostnames)
                if user_scores is not None:
                    weight = 3 if pattern_index == 1 else 1
                    for candidate in users - before:
                        user_scores[candidate] += weight
        for pattern in _HOST_PATTERNS:
            for match in pattern.finditer(text):
                PcapInvestigator._add_hostname(match.group(1), hostnames)

    @staticmethod
    def _add_hostname(value: str, hostnames: set[str]) -> None:
        """Keep only a client host label, not DNS/SRV/DC noise."""
        candidate = value.strip(".\x00 \t\r\n").split(".", 1)[0]
        if (
            not candidate
            or candidate.startswith("_")
            or candidate.endswith("$")
            or candidate.lower().endswith("-dc")
            or candidate.lower() in _IGNORED_IDENTITY_VALUES
        ):
            return
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{2,63}", candidate):
            hostnames.add(candidate.upper())

    @staticmethod
    def _add_username(value: str, users: set[str], hostnames: set[str]) -> None:
        """Keep a human account and reject machine accounts/host names."""
        candidate = value.strip(".\x00 \t\r\n").split("\\")[-1].split("/")[-1]
        if (
            not candidate
            or candidate.endswith("$")
            or candidate.isdigit()
            or len(candidate) < 3
            or "." in candidate
            or candidate.lower() in _IGNORED_IDENTITY_VALUES
            or candidate.upper() in hostnames
        ):
            return
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{1,63}", candidate):
            users.add(candidate.lower())

    @staticmethod
    def _as_text(value: object) -> str:
        value = getattr(value, "val", value)
        if isinstance(value, bytes):
            return value.decode("utf-8", "ignore").strip("\x00 \t\r\n")
        return str(value).strip("\x00 \t\r\n")

    @classmethod
    def _extract_exe_sha256(cls, streams: dict[_StreamKey, list[tuple[int, bytes]]]) -> str | None:
        """Find a PE body in target TCP streams and hash the reassembled bytes."""
        for segments in streams.values():
            data = cls._reassemble_tcp(segments)
            for candidate in cls._exe_candidates(data):
                return hashlib.sha256(candidate).hexdigest()
        return None

    @staticmethod
    def _reassemble_tcp(segments: list[tuple[int, bytes]]) -> bytes:
        """Reassemble captured TCP payloads by sequence number, ignoring retransmits."""
        assembled = bytearray()
        end: int | None = None
        for sequence, payload in sorted(segments, key=lambda item: item[0]):
            if end is None:
                assembled.extend(payload)
                end = sequence + len(payload)
            elif sequence > end:
                assembled.extend(b"\x00" * (sequence - end))
                assembled.extend(payload)
                end = sequence + len(payload)
            elif sequence + len(payload) > end:
                assembled.extend(payload[end - sequence :])
                end = sequence + len(payload)
        return bytes(assembled)

    @classmethod
    def _exe_candidates(cls, data: bytes) -> tuple[bytes, ...]:
        """Yield complete PE bodies, honoring an HTTP Content-Length when present."""
        candidates: list[bytes] = []
        offsets = [0]
        for marker in (b"\r\n\r\n", b"\n\n"):
            position = data.find(marker)
            if position >= 0:
                offsets.append(position + len(marker))
        for offset in offsets:
            if data[offset : offset + 2] != b"MZ":
                continue
            body = data[offset:]
            if len(body) < 0x40:
                continue
            pe_offset = int.from_bytes(body[0x3C:0x40], "little")
            if pe_offset < 4 or body[pe_offset : pe_offset + 4] != b"PE\x00\x00":
                continue
            length = cls._content_length(data[:offset])
            if length is not None and length <= len(body):
                body = body[:length]
            candidates.append(body)
        return tuple(candidates)

    @staticmethod
    def _content_length(headers: bytes) -> int | None:
        match = re.search(rb"(?im)^content-length\s*:\s*(\d+)\s*$", headers)
        return int(match.group(1)) if match else None
