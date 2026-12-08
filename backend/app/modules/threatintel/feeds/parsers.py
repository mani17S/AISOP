"""
AISOP Local Threat Intelligence Feed Parsers.

Implements deterministic, offline parsers for open threat intelligence feeds:
- FeodoTrackerParser: abuse.ch Feodo Tracker botnet C2 IP blocklist (CC0 1.0).
- TorExitNodeParser: Tor Project exit relay address list.
- MalwareBazaarParser: abuse.ch MalwareBazaar recent-samples CSV export (sample hashes).
- URLhausParser: abuse.ch URLhaus recent-URLs CSV dump (hosting IPs and listed hosts).

All feed text is untrusted: every field is length-bounded and validated with plain string checks or bounded
regexes before use, and nothing from a feed is ever executed or interpreted.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from app.modules.threatintel.exceptions import InvalidObservableError
from app.modules.threatintel.feeds.models import (
    FeedMetadata,
    FeedParseResult,
    LocalIndicatorRecord,
)
from app.modules.threatintel.models import ObservableType, ThreatVerdict
from app.modules.threatintel.validation import (
    validate_domain,
    validate_ipv4,
    validate_ipv6,
    validate_md5,
    validate_sha1,
    validate_sha256,
)


class BaseFeedParser(ABC):
    """Abstract base class for feed parsing implementations."""

    @property
    @abstractmethod
    def feed_name(self) -> str:
        """Canonical identifier of the feed."""
        ...

    @property
    @abstractmethod
    def default_source_url(self) -> str:
        """Official source URL for the feed data."""
        ...

    @property
    @abstractmethod
    def licence(self) -> str:
        """Attribution and redistribution terms."""
        ...

    @abstractmethod
    def parse(
        self,
        raw_content: str,
        retrieved_at: datetime | None = None,
        max_age_seconds: float = 86400.0,
    ) -> FeedParseResult:
        """Parse raw feed text into validated LocalIndicatorRecords."""
        ...


class FeodoTrackerParser(BaseFeedParser):
    """
    Parser for abuse.ch Feodo Tracker botnet C2 IP lists.

    Supports both:
    1. CSV format with headers:
       `# Firstseen_UTC,DstIP,DstPort,C2Status,LastOnline,Malware`
    2. Simple plain IP list format:
       Lines starting with '#' are ignored; other lines contain one IP address.

    Semantic classification:
    - Feodo Tracker tracks confirmed C2 nodes of banking trojans (QakBot, Emotet, Dridex).
    - Verdict: ThreatVerdict.MALICIOUS.
    - Threat category: 'botnet_c2'.
    - Licence: CC0 1.0 (Public Domain).
    """

    @property
    def feed_name(self) -> str:
        return "feodo_tracker"

    @property
    def default_source_url(self) -> str:
        return "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"

    @property
    def licence(self) -> str:
        return "CC0 1.0 (Public Domain)"

    def parse(
        self,
        raw_content: str,
        retrieved_at: datetime | None = None,
        max_age_seconds: float = 86400.0,
    ) -> FeedParseResult:
        retrieval_time = retrieved_at or datetime.now(timezone.utc)
        if retrieval_time.tzinfo is None:
            retrieval_time = retrieval_time.replace(tzinfo=timezone.utc)

        checksum = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()
        records: list[LocalIndicatorRecord] = []
        seen_ips: set[str] = set()
        malformed = 0
        duplicates = 0
        errors: list[str] = []

        lines = [line.strip() for line in raw_content.splitlines()]

        for line_idx, line in enumerate(lines, start=1):
            if not line or line.startswith("#"):
                continue

            if "," in line:
                reader = csv.reader(io.StringIO(line))
                try:
                    row = next(reader)
                except Exception as exc:
                    malformed += 1
                    errors.append(f"Line {line_idx}: CSV parse failed: {exc}")
                    continue

                if not row:
                    continue

                if any("dstip" in col.lower() or "firstseen" in col.lower() for col in row):
                    continue

                ip_raw = row[1].strip() if len(row) > 1 else row[0].strip()
                first_seen_str = row[0].strip() if len(row) > 0 else None
                port_str = row[2].strip() if len(row) > 2 else None
                status_str = row[3].strip() if len(row) > 3 else None
                last_seen_str = row[4].strip() if len(row) > 4 else None
                malware_name = row[5].strip() if len(row) > 5 else None
            else:
                ip_raw = line.split()[0]
                first_seen_str = None
                port_str = None
                status_str = None
                last_seen_str = None
                malware_name = None

            try:
                norm_ip = validate_ipv4(ip_raw)
            except InvalidObservableError as exc:
                malformed += 1
                errors.append(f"Line {line_idx}: Invalid IPv4 '{ip_raw}': {exc.message}")
                continue

            if norm_ip in seen_ips:
                duplicates += 1
                continue
            seen_ips.add(norm_ip)

            first_seen_dt: datetime | None = None
            if first_seen_str:
                for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
                    try:
                        first_seen_dt = datetime.strptime(first_seen_str, fmt).replace(tzinfo=timezone.utc)
                        break
                    except ValueError:
                        pass

            last_seen_dt: datetime | None = None
            if last_seen_str:
                for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
                    try:
                        last_seen_dt = datetime.strptime(last_seen_str, fmt).replace(tzinfo=timezone.utc)
                        break
                    except ValueError:
                        pass

            tags = ["c2", "botnet"]
            if malware_name:
                tags.append(malware_name.lower())

            metadata: dict[str, Any] = {"feed": self.feed_name}
            if port_str:
                try:
                    metadata["dst_port"] = int(port_str)
                except ValueError:
                    metadata["dst_port"] = port_str
            if status_str:
                metadata["c2_status"] = status_str

            rec = LocalIndicatorRecord(
                observable_type=ObservableType.IPV4,
                normalized_value=norm_ip,
                raw_value=ip_raw,
                source_feed=self.feed_name,
                verdict=ThreatVerdict.MALICIOUS,
                threat_category="botnet_c2",
                malware_family=malware_name,
                confidence=None,  # AS-46: Feodo states no confidence; never invent one
                first_seen=first_seen_dt,
                last_seen=last_seen_dt,
                feed_retrieved_at=retrieval_time,
                feed_checksum=checksum,
                source_reference=self.default_source_url,
                licence=self.licence,
                tags=tags,
                metadata=metadata,
            )
            records.append(rec)

        metadata_obj = FeedMetadata(
            feed_name=self.feed_name,
            retrieved_at=retrieval_time,
            record_count=len(records),
            checksum=checksum,
            source_url=self.default_source_url,
            licence=self.licence,
            max_age_seconds=max_age_seconds,
            last_error=errors[0] if errors and not records else None,
        )

        return FeedParseResult(
            feed_name=self.feed_name,
            records=records,
            malformed_count=malformed,
            duplicate_count=duplicates,
            errors=errors[:10],
            metadata=metadata_obj,
        )


class TorExitNodeParser(BaseFeedParser):
    """
    Parser for Tor Project exit-address lists.

    Supports:
    1. Official Tor Project exit-addresses block format:
       ExitNode <fingerprint>
       Published <YYYY-MM-DD HH:MM:SS>
       LastStatus <YYYY-MM-DD HH:MM:SS>
       ExitAddress <IP> <YYYY-MM-DD HH:MM:SS>
    2. Simple plain IP list format (one IPv4 or IPv6 per line).

    Semantic classification:
    - Tor exit nodes represent anonymization infrastructure context, NOT confirmed malware.
    - Verdict: ThreatVerdict.SUSPICIOUS.
    - Threat category: 'anonymization_proxy'.
    - Licence: Tor Project Open Data.
    """

    @property
    def feed_name(self) -> str:
        return "tor_exit_nodes"

    @property
    def default_source_url(self) -> str:
        return "https://check.torproject.org/exit-addresses"

    @property
    def licence(self) -> str:
        return "Tor Project Open Data"

    def parse(
        self,
        raw_content: str,
        retrieved_at: datetime | None = None,
        max_age_seconds: float = 86400.0,
    ) -> FeedParseResult:
        retrieval_time = retrieved_at or datetime.now(timezone.utc)
        if retrieval_time.tzinfo is None:
            retrieval_time = retrieval_time.replace(tzinfo=timezone.utc)

        checksum = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()
        records: list[LocalIndicatorRecord] = []
        seen_ips: set[str] = set()
        malformed = 0
        duplicates = 0
        errors: list[str] = []

        current_node: str | None = None
        current_published: datetime | None = None

        for line_idx, line in enumerate(raw_content.splitlines(), start=1):
            cleaned = line.strip()
            if not cleaned or cleaned.startswith("#"):
                continue

            parts = cleaned.split()

            if parts[0] == "ExitNode" and len(parts) >= 2:
                current_node = parts[1]
                continue
            elif parts[0] == "Published" and len(parts) >= 3:
                try:
                    dt_str = f"{parts[1]} {parts[2]}"
                    current_published = datetime.strptime(dt_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                except ValueError:
                    current_published = None
                continue
            elif parts[0] == "LastStatus":
                continue
            elif parts[0] == "ExitAddress" and len(parts) >= 2:
                ip_raw = parts[1]
                exit_seen_dt: datetime | None = None
                if len(parts) >= 4:
                    try:
                        exit_dt_str = f"{parts[2]} {parts[3]}"
                        exit_seen_dt = datetime.strptime(exit_dt_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                    except ValueError:
                        pass
            else:
                ip_raw = parts[0]
                exit_seen_dt = None

            obs_type: ObservableType
            norm_ip: str
            try:
                norm_ip = validate_ipv4(ip_raw)
                obs_type = ObservableType.IPV4
            except InvalidObservableError:
                try:
                    norm_ip = validate_ipv6(ip_raw)
                    obs_type = ObservableType.IPV6
                except InvalidObservableError as exc:
                    malformed += 1
                    errors.append(f"Line {line_idx}: Invalid IP '{ip_raw}': {exc.message}")
                    continue

            if norm_ip in seen_ips:
                duplicates += 1
                continue
            seen_ips.add(norm_ip)

            metadata: dict[str, Any] = {
                "feed": self.feed_name,
                "is_tor_exit": True,
            }
            if current_node:
                metadata["fingerprint"] = current_node

            rec = LocalIndicatorRecord(
                observable_type=obs_type,
                normalized_value=norm_ip,
                raw_value=ip_raw,
                source_feed=self.feed_name,
                verdict=ThreatVerdict.SUSPICIOUS,
                threat_category="anonymization_proxy",
                malware_family=None,
                confidence=None,
                first_seen=current_published,
                last_seen=exit_seen_dt or current_published,
                feed_retrieved_at=retrieval_time,
                feed_checksum=checksum,
                source_reference=self.default_source_url,
                licence=self.licence,
                tags=["tor", "exit_relay", "proxy"],
                metadata=metadata,
            )
            records.append(rec)

        metadata_obj = FeedMetadata(
            feed_name=self.feed_name,
            retrieved_at=retrieval_time,
            record_count=len(records),
            checksum=checksum,
            source_url=self.default_source_url,
            licence=self.licence,
            max_age_seconds=max_age_seconds,
            last_error=errors[0] if errors and not records else None,
        )

        return FeedParseResult(
            feed_name=self.feed_name,
            records=records,
            malformed_count=malformed,
            duplicate_count=duplicates,
            errors=errors[:10],
            metadata=metadata_obj,
        )


# -- abuse.ch MalwareBazaar and URLhaus (offline CSV exports) --
# Shared bounds and helpers. Feed text is untrusted: no regex runs on a raw field (only the existing bounded validators
# run, after their own length checks), every line is length-capped before CSV parsing, and error messages never echo
# feed values.

_MAX_LINE_CHARS = 8192        # a longer line is rejected before it reaches the CSV reader
_MAX_URL_CHARS = 2048
_MAX_FAMILY_CHARS = 64
_MAX_TAG_CHARS = 32
_MAX_FEED_TAGS = 5
_ABUSECH_LICENCE = "abuse.ch Terms of Use (CC0 data; fair use)"
_CSV_INJECTION_LEADS = ("=", "+", "-", "@", "\t", "\r")


def _data_lines(raw_content: str):
    """(line number, stripped line) for every non-empty, non-comment line."""
    for line_idx, line in enumerate(raw_content.splitlines(), start=1):
        cleaned = line.strip()
        if cleaned and not cleaned.startswith("#"):
            yield line_idx, cleaned


def _read_csv_line(line: str, *, skipinitialspace: bool = False) -> list[str]:
    """One CSV record from one bounded line. Raises ValueError for an overlong or unparsable line."""
    if len(line) > _MAX_LINE_CHARS:
        raise ValueError(f"line exceeds {_MAX_LINE_CHARS} characters")
    try:
        return next(csv.reader([line], skipinitialspace=skipinitialspace), [])
    except csv.Error as exc:
        raise ValueError("CSV parse failed") from exc


def _printable_ascii(value: str) -> bool:
    return value.isascii() and value.isprintable()  # C-speed: ASCII 0x20-0x7e only


def _bounded_label(value: str, max_len: int) -> str | None:
    """A short ASCII-printable label (e.g. a malware family), or None. Rejects spreadsheet-formula leads."""
    v = value.strip()
    if not v or len(v) > max_len or not _printable_ascii(v) or v.startswith(_CSV_INJECTION_LEADS):
        return None
    return v


def _token(value: str, max_len: int) -> str | None:
    """A short identifier made only of ASCII letters, digits, '.', '_' and '-' (not leading), or None."""
    v = value.strip()
    if not v or len(v) > max_len or v[0] in "-.":
        return None
    if v.isascii() and v.replace(".", "").replace("_", "").replace("-", "").isalnum():
        return v
    return None


def _parse_utc(value: str) -> datetime | None:
    v = value.strip()
    if not v or len(v) > 19:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(v, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def _feed_metadata(parser: BaseFeedParser, retrieval_time: datetime, records: list[LocalIndicatorRecord],
                   checksum: str, max_age_seconds: float, errors: list[str]) -> FeedMetadata:
    return FeedMetadata(
        feed_name=parser.feed_name,
        retrieved_at=retrieval_time,
        record_count=len(records),
        checksum=checksum,
        source_url=parser.default_source_url,
        licence=parser.licence,
        max_age_seconds=max_age_seconds,
        last_error=errors[0] if errors and not records else None,
    )


class MalwareBazaarParser(BaseFeedParser):
    """
    Parser for the abuse.ch MalwareBazaar recent-samples CSV export.

    Format: '#' comment header, then rows of quoted values separated by ', ':
    first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter, file_name, file_type_guess, mime_type, signature, ...

    Semantic classification:
    - Every row is a sample submitted to MalwareBazaar as malware. Verdict: ThreatVerdict.MALICIOUS.
    - Threat category: 'malware_sample'. One indicator per SHA-256, plus MD5 and SHA-1 of the same sample.
    - malware_family comes from `signature` (None for 'n/a' or anything not short printable ASCII).
    - file_name, reporter, ClamAV, imphash, ssdeep and TLSH are never stored: file names are attacker-chosen and
      routinely carry homoglyph or right-to-left-override tricks.
    - Threat intelligence is context only: a match never corroborates evidence or changes a verdict.
    """

    @property
    def feed_name(self) -> str:
        return "malwarebazaar"

    @property
    def default_source_url(self) -> str:
        return "https://bazaar.abuse.ch/export/"  # public docs page, never the keyed export URL

    @property
    def licence(self) -> str:
        return _ABUSECH_LICENCE

    def parse(
        self,
        raw_content: str,
        retrieved_at: datetime | None = None,
        max_age_seconds: float = 86400.0,
    ) -> FeedParseResult:
        retrieval_time = retrieved_at or datetime.now(timezone.utc)
        if retrieval_time.tzinfo is None:
            retrieval_time = retrieval_time.replace(tzinfo=timezone.utc)

        checksum = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()
        records: list[LocalIndicatorRecord] = []
        seen: set[tuple[ObservableType, str]] = set()
        malformed = 0
        duplicates = 0
        errors: list[str] = []
        stats = {"rows": 0, "invalid_secondary_hash": 0, "duplicate_secondary_hash": 0, "family_dropped": 0}

        for line_idx, line in _data_lines(raw_content):
            try:
                row = _read_csv_line(line, skipinitialspace=True)
            except ValueError as exc:
                malformed += 1
                errors.append(f"Line {line_idx}: {exc}")
                continue
            if row and row[0].strip().lower() == "first_seen_utc":
                continue  # an uncommented header
            stats["rows"] += 1
            if len(row) < 9:
                malformed += 1
                errors.append(f"Line {line_idx}: expected at least 9 columns, got {len(row)}")
                continue

            try:
                sha256 = validate_sha256(row[1])
            except InvalidObservableError:
                malformed += 1
                errors.append(f"Line {line_idx}: invalid SHA-256")
                continue
            if (ObservableType.SHA256, sha256) in seen:
                duplicates += 1
                continue

            family: str | None = None
            sig = row[8].strip()
            if sig and sig.lower() != "n/a":
                family = _bounded_label(sig, _MAX_FAMILY_CHARS)
                if family is None:
                    stats["family_dropped"] += 1
            file_type = _token(row[6], 16)
            first_seen = _parse_utc(row[0])

            hashes: list[tuple[ObservableType, str]] = [(ObservableType.SHA256, sha256)]
            for obs_type, validator, raw in ((ObservableType.MD5, validate_md5, row[2]), (ObservableType.SHA1, validate_sha1, row[3])):
                if not raw.strip() or raw.strip().lower() == "n/a":
                    continue
                try:
                    value = validator(raw)
                except InvalidObservableError:
                    stats["invalid_secondary_hash"] += 1
                    continue
                if (obs_type, value) in seen:
                    stats["duplicate_secondary_hash"] += 1
                    continue
                hashes.append((obs_type, value))

            tags = ["malwarebazaar", "malware_sample"]
            if family:
                tags.append(family.lower())
            for obs_type, value in hashes:
                seen.add((obs_type, value))
                metadata: dict[str, Any] = {"feed": self.feed_name, "sample_sha256": sha256,
                                            "terms_url": "https://bazaar.abuse.ch/faq/#tos"}
                if file_type:
                    metadata["file_type"] = file_type
                records.append(LocalIndicatorRecord(
                    observable_type=obs_type,
                    normalized_value=value,
                    raw_value=value,  # validated hex; the lower-casing is the only change
                    source_feed=self.feed_name,
                    verdict=ThreatVerdict.MALICIOUS,
                    threat_category="malware_sample",
                    malware_family=family,
                    confidence=None,  # the source states no confidence
                    first_seen=first_seen,
                    last_seen=None,  # the export gives no last-seen time; not invented
                    feed_retrieved_at=retrieval_time,
                    feed_checksum=checksum,
                    source_reference=self.default_source_url,
                    licence=self.licence,
                    tags=list(tags),
                    metadata=metadata,
                ))

        return FeedParseResult(
            feed_name=self.feed_name,
            records=records,
            malformed_count=malformed,
            duplicate_count=duplicates,
            errors=errors[:10],
            metadata=_feed_metadata(self, retrieval_time, records, checksum, max_age_seconds, errors),
            stats=stats,
        )


# Well-known multi-tenant hosting, code and file-sharing platforms. URLhaus lists individual malicious URLs (a path) on
# these hosts, but the host itself serves millions of legitimate users: flagging 'raw.githubusercontent.com' or
# 'drive.google.com' as a listed host would attach misleading context to ordinary traffic. Listings whose host equals
# one of these names or is a subdomain of one are excluded from host-level indicators (counted, never emitted).
# Conservative by design: excluding too much only loses coverage, including a shared host misleads the analyst.
URLHAUS_SHARED_PLATFORM_DOMAINS: frozenset[str] = frozenset({
    # code hosting
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "sourceforge.net", "codeberg.org",
    # file sharing and cloud storage
    "google.com", "googleusercontent.com", "googleapis.com", "dropbox.com", "dropboxusercontent.com",
    "onedrive.live.com", "1drv.ms", "sharepoint.com", "mediafire.com", "mega.nz", "box.com", "wetransfer.com",
    "gofile.io", "catbox.moe", "transfer.sh", "files.fm", "anonfiles.com", "4shared.com", "yadi.sk", "disk.yandex.ru",
    # chat and paste CDNs
    "discord.com", "discordapp.com", "discordapp.net", "telegram.org", "t.me", "pastebin.com", "paste.ee",
    "hastebin.com", "rentry.co",
    # shared cloud front doors and object storage
    "amazonaws.com", "cloudfront.net", "windows.net", "azureedge.net", "digitaloceanspaces.com",
    "backblazeb2.com", "r2.dev", "firebasestorage.app",
    # shared IPFS gateways (content addressed by path)
    "ipfs.io", "filebase.io", "dweb.link", "cloudflare-ipfs.com", "pinata.cloud",
})


def _is_shared_platform(host: str) -> bool:
    """True when host equals a listed platform domain or is a subdomain of one (suffix walk; linear in labels)."""
    labels = host.split(".")
    return any(".".join(labels[i:]) in URLHAUS_SHARED_PLATFORM_DOMAINS for i in range(len(labels)))


def _url_host(url: str) -> str:
    """The lower-case host of an http(s) URL. Raises ValueError (non-echoing reason) for anything else."""
    if len(url) > _MAX_URL_CHARS:
        raise ValueError(f"URL exceeds {_MAX_URL_CHARS} characters")
    if not (url.isascii() and url.isprintable()) or " " in url:
        raise ValueError("URL contains whitespace, control or non-ASCII characters")
    if not url[:8].lower().startswith(("http://", "https://")):
        raise ValueError("URL scheme is not http or https")
    try:
        parts = urlsplit(url)
    except ValueError as exc:  # e.g. an unbalanced IPv6 bracket
        raise ValueError("URL cannot be parsed") from exc
    if "%" in parts.netloc:
        raise ValueError("percent-encoded or zone-id host")
    try:
        parts.port  # noqa: B018 - validates the port; raises ValueError when out of range or not numeric
    except ValueError as exc:
        raise ValueError("invalid port") from exc
    host = parts.hostname
    if not host:
        raise ValueError("URL has no host")
    return host.rstrip(".")


class URLhausParser(BaseFeedParser):
    """
    Parser for the abuse.ch URLhaus recent-URLs CSV dump.

    Format: '#' comment header, then quoted rows:
    id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter

    Semantic classification (host level; AISOP has no URL observable type and the local lookup path cannot match
    URLs, so exact-URL indicators are not emitted):
    - Host is a validated public IP literal: verdict MALICIOUS, threat_category 'malware_distribution_ip'
      (the address itself served the malware URL).
    - Host is a domain: verdict SUSPICIOUS, threat_category 'urlhaus_listed_host'. A listed URL proves one path was
      malicious, not that every use of the host is, so the host is never called MALICIOUS. Hosts on
      URLHAUS_SHARED_PLATFORM_DOMAINS are excluded.
    - Every listing in the file counts, online or offline: the dump covers recent (about 30 days) additions only, and
      'offline' means the payload was taken down, not that the host was cleaned. first_seen, last_seen and the number
      of online listings are recorded so the analyst sees the age and state.
    - Only bounded tags (up to 5, each up to 32 ASCII identifier characters) and the threat type are kept; reporter,
      urlhaus_link and the URL text are not stored.
    - Threat intelligence is context only: a match never corroborates evidence or changes a verdict.
    """

    @property
    def feed_name(self) -> str:
        return "urlhaus"

    @property
    def default_source_url(self) -> str:
        return "https://urlhaus.abuse.ch/api/"  # public docs page, never the keyed export URL

    @property
    def licence(self) -> str:
        return _ABUSECH_LICENCE

    def parse(
        self,
        raw_content: str,
        retrieved_at: datetime | None = None,
        max_age_seconds: float = 86400.0,
    ) -> FeedParseResult:
        retrieval_time = retrieved_at or datetime.now(timezone.utc)
        if retrieval_time.tzinfo is None:
            retrieval_time = retrieval_time.replace(tzinfo=timezone.utc)

        checksum = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()
        hosts: dict[tuple[ObservableType, str], dict[str, Any]] = {}
        seen_urls: set[str] = set()
        malformed = 0
        errors: list[str] = []
        stats = {"rows": 0, "duplicate_urls": 0, "host_merges": 0, "excluded_shared_platform": 0,
                 "non_public_ip": 0, "exact_urls_not_emitted": 0}
        excluded_hosts: set[str] = set()

        for line_idx, line in _data_lines(raw_content):
            try:
                row = _read_csv_line(line)
            except ValueError as exc:
                malformed += 1
                errors.append(f"Line {line_idx}: {exc}")
                continue
            if row and row[0].strip().lower() == "id":
                continue  # an uncommented header
            stats["rows"] += 1
            if len(row) < 7:
                malformed += 1
                errors.append(f"Line {line_idx}: expected at least 7 columns, got {len(row)}")
                continue

            url = row[2].strip()
            try:
                host = _url_host(url)
            except ValueError as exc:
                malformed += 1
                errors.append(f"Line {line_idx}: {exc}")
                continue
            if url in seen_urls:
                stats["duplicate_urls"] += 1
                continue

            obs_type: ObservableType
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                ip = None
            if ip is not None:
                if not ip.is_global:
                    stats["non_public_ip"] += 1
                    malformed += 1
                    errors.append(f"Line {line_idx}: host is not a public IP address")
                    continue
                try:
                    if ip.version == 4:
                        value, obs_type = validate_ipv4(host), ObservableType.IPV4
                    else:
                        value, obs_type = validate_ipv6(host), ObservableType.IPV6
                except InvalidObservableError:
                    malformed += 1
                    errors.append(f"Line {line_idx}: invalid IP host")
                    continue
            else:
                if len(host) > 253 or not host.isascii():
                    malformed += 1
                    errors.append(f"Line {line_idx}: invalid domain host")
                    continue
                if _is_shared_platform(host):  # checked first: excluded hosts need no further validation
                    seen_urls.add(url)
                    stats["excluded_shared_platform"] += 1
                    excluded_hosts.add(host)
                    continue
                try:
                    value, obs_type = validate_domain(host), ObservableType.DOMAIN
                except InvalidObservableError:
                    malformed += 1
                    errors.append(f"Line {line_idx}: invalid domain host")
                    continue

            seen_urls.add(url)
            stats["exact_urls_not_emitted"] += 1
            online = row[3].strip().lower() == "online"
            added = _parse_utc(row[1])
            last_online = _parse_utc(row[4])
            key = (obs_type, value)
            acc = hosts.get(key)
            if acc is None:
                acc = {"first_seen": added, "last_seen": last_online, "url_count": 0, "online_url_count": 0,
                       "tags": [], "threat": _token(row[5], _MAX_TAG_CHARS)}
                hosts[key] = acc
            else:
                stats["host_merges"] += 1
                if added and (acc["first_seen"] is None or added < acc["first_seen"]):
                    acc["first_seen"] = added
                if last_online and (acc["last_seen"] is None or last_online > acc["last_seen"]):
                    acc["last_seen"] = last_online
            acc["url_count"] += 1
            acc["online_url_count"] += int(online)
            if len(acc["tags"]) < _MAX_FEED_TAGS and row[6]:
                for raw_tag in row[6].split(",")[:_MAX_FEED_TAGS * 2]:
                    tag = _token(raw_tag, _MAX_TAG_CHARS)
                    if tag and tag.lower() not in acc["tags"]:
                        acc["tags"].append(tag.lower())
                        if len(acc["tags"]) >= _MAX_FEED_TAGS:
                            break

        records: list[LocalIndicatorRecord] = []
        for (obs_type, value), acc in hosts.items():
            is_ip = obs_type is not ObservableType.DOMAIN
            metadata: dict[str, Any] = {"feed": self.feed_name, "url_count": acc["url_count"],
                                        "online_url_count": acc["online_url_count"], "terms_url": "https://urlhaus.abuse.ch/api/"}
            if acc["threat"]:
                metadata["threat"] = acc["threat"]
            records.append(LocalIndicatorRecord(
                observable_type=obs_type,
                normalized_value=value,
                raw_value=value,  # the URL text itself is never stored
                source_feed=self.feed_name,
                verdict=ThreatVerdict.MALICIOUS if is_ip else ThreatVerdict.SUSPICIOUS,
                threat_category="malware_distribution_ip" if is_ip else "urlhaus_listed_host",
                malware_family=None,
                confidence=None,
                first_seen=acc["first_seen"],
                last_seen=acc["last_seen"],
                feed_retrieved_at=retrieval_time,
                feed_checksum=checksum,
                source_reference=self.default_source_url,
                licence=self.licence,
                tags=["urlhaus", *acc["tags"]],
                metadata=metadata,
            ))
        stats["excluded_shared_platform_hosts"] = len(excluded_hosts)

        return FeedParseResult(
            feed_name=self.feed_name,
            records=records,
            malformed_count=malformed,
            duplicate_count=stats["duplicate_urls"] + stats["host_merges"],
            errors=errors[:10],
            metadata=_feed_metadata(self, retrieval_time, records, checksum, max_age_seconds, errors),
            stats=stats,
        )
