"""
Offline abuse.ch feed parsers: MalwareBazaar (sample hashes) and URLhaus (hosting IPs and listed hosts).

Feed text is untrusted: rows are bounded and validated, malformed rows are skipped and counted, and nothing from a feed
(file names, reporters, URL text) is stored beyond validated indicators. Threat intelligence is context only: it never
changes the sufficiency assessment or the ATT&CK mapping.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest

from app.modules.correlation.workflow import analyze
from app.modules.evidence_domains import scenarios as S
from app.modules.evidence_domains.ti import LocalFeedIndicatorProvider
from app.modules.threatintel.feeds.manager import LocalFeedManager
from app.modules.threatintel.feeds.parsers import (
    URLHAUS_SHARED_PLATFORM_DOMAINS,
    MalwareBazaarParser,
    URLhausParser,
    _url_host,
)
from app.modules.threatintel.models import ObservableType, ThreatVerdict
from app.modules.threatintel.validation import validate_domain

NOW = datetime.now(timezone.utc).replace(microsecond=0)
FRESH_AT = NOW - timedelta(hours=1)

SHA = "5b3e5e163e1e59d752bc2d3200d392f3b99dfe89fa491fb841476ba6c50193e3"
MD5 = "06c728a138b369669324cb1594430763"
SHA1 = "00e9423269575d14bfc165f9c30c9f01bad021f0"

MB_HEADER = (
    "################################################################\n"
    "# MalwareBazaar recent malware samples (CSV)                   #\n"
    "# Terms Of Use: https://bazaar.abuse.ch/faq/#tos               #\n"
    '# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type",'
    '"signature","clamav","vtpercent","imphash","ssdeep","tlsh"\n'
)
UH_HEADER = (
    "################################################################\n"
    "# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #\n"
    "# Terms Of Use: https://urlhaus.abuse.ch/api/                  #\n"
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
)


def mb_row(sha=SHA, md5=MD5, sha1=SHA1, file_name="invoice.exe", file_type="exe", signature="Mirai",
           first_seen="2026-12-07 11:54:47") -> str:
    vals = [first_seen, sha, md5, sha1, "someone", file_name, file_type, "application/x-dosexec", signature,
            "n/a", "n/a", "n/a", "24:abc:def", "T1ABC"]
    return ", ".join('"' + v.replace('"', '""') + '"' for v in vals) + "\r\n"


def uh_row(url, status="online", tags="exe,Mozi", threat="malware_download", added="2026-12-07 11:49:06",
           last_online="2026-12-07 11:49:06", rid="1") -> str:
    vals = [rid, added, url, status, last_online, threat, tags, f"https://urlhaus.abuse.ch/url/{rid}/", "reporter"]
    return ",".join('"' + v.replace('"', '""') + '"' for v in vals) + "\r\n"


def by_key(result):
    return {(r.observable_type, r.normalized_value): r for r in result.records}


# -- MalwareBazaar ---------------------------------------------------------------------------------------------------
def test_malwarebazaar_valid_row_emits_three_hashes_malicious():
    res = MalwareBazaarParser().parse(MB_HEADER + mb_row(sha=SHA.upper()), retrieved_at=FRESH_AT)
    recs = by_key(res)
    assert set(recs) == {(ObservableType.SHA256, SHA), (ObservableType.MD5, MD5), (ObservableType.SHA1, SHA1)}
    for r in recs.values():
        assert r.verdict == ThreatVerdict.MALICIOUS and r.threat_category == "malware_sample"
        assert r.malware_family == "Mirai" and r.source_feed == "malwarebazaar"
        assert r.first_seen == datetime(2026, 12, 7, 11, 54, 47, tzinfo=timezone.utc) and r.last_seen is None
        assert r.source_reference == "https://bazaar.abuse.ch/export/" and r.licence == "abuse.ch Terms of Use (CC0 data; fair use)"
        assert r.metadata["sample_sha256"] == SHA
        assert "invoice.exe" not in repr(r.model_dump())  # the file name is never stored
    assert res.malformed_count == 0 and res.duplicate_count == 0
    assert res.metadata.source_url == "https://bazaar.abuse.ch/export/"


@pytest.mark.parametrize("signature,expected", [
    ("n/a", None), ("N/A", None), ("", None), ("A" * 64, "A" * 64), ("A" * 65, None),
    ("Miraі", None),                # Cyrillic homoglyph
    ("Evil‮gpj.exe", None),          # right-to-left override
    ("=cmd|' /C calc'!A0", None),         # spreadsheet formula injection
    ("Agent\x00Tesla", None),
])
def test_malwarebazaar_signature_bounding(signature, expected):
    [rec, *_] = MalwareBazaarParser().parse(MB_HEADER + mb_row(signature=signature)).records
    assert rec.malware_family == expected


@pytest.mark.parametrize("sha", [
    SHA[:-1], SHA + "a", "g" + SHA[1:], " ", "", "０" + SHA[1:],  # short, long, non-hex, blank, full-width digit
    "=cmd|' /C calc'!A0",
])
def test_malwarebazaar_malformed_sha256_skips_the_row(sha):
    res = MalwareBazaarParser().parse(MB_HEADER + mb_row(sha=sha) + mb_row(sha="a" * 64))
    assert res.malformed_count == 1
    assert {r.normalized_value for r in res.records if r.observable_type is ObservableType.SHA256} == {"a" * 64}
    assert all(sha not in e for e in res.errors if sha.strip())  # errors never echo feed values


def test_malwarebazaar_bad_secondary_hash_is_dropped_not_the_sample():
    res = MalwareBazaarParser().parse(MB_HEADER + mb_row(md5="xyz", sha1="0" * 39))
    assert [r.observable_type for r in res.records] == [ObservableType.SHA256]
    assert res.stats["invalid_secondary_hash"] == 2 and res.malformed_count == 0


def test_malwarebazaar_dedupe_and_short_or_broken_rows():
    content = (MB_HEADER + mb_row() + mb_row() + '"2026-12-07", "only", "three"\r\n' + '"unterminated, "x\r\n'
               + "x" * 9000 + "\r\n")
    res = MalwareBazaarParser().parse(content)
    assert len(res.records) == 3 and res.duplicate_count == 1 and res.malformed_count == 3


def test_malwarebazaar_embedded_newline_in_quoted_field_cannot_inject_a_row():
    # A quoted file name containing a newline is split by line; neither fragment yields an indicator.
    content = MB_HEADER + mb_row(file_name=f'evil\n", "{"b" * 64}", "x')
    res = MalwareBazaarParser().parse(content)
    assert {r.normalized_value for r in res.records}.isdisjoint({"b" * 64})
    assert res.malformed_count >= 1


# -- URLhaus ---------------------------------------------------------------------------------------------------------
def test_urlhaus_ip_literal_host_is_malicious_distribution_ip():
    res = URLhausParser().parse(UH_HEADER + uh_row("http://91.240.118.172:8080/bins/mozi.m"), retrieved_at=FRESH_AT)
    [rec] = res.records
    assert rec.observable_type is ObservableType.IPV4 and rec.normalized_value == "91.240.118.172"
    assert rec.verdict == ThreatVerdict.MALICIOUS and rec.threat_category == "malware_distribution_ip"
    assert rec.source_reference == "https://urlhaus.abuse.ch/api/" and rec.licence == "abuse.ch Terms of Use (CC0 data; fair use)"
    assert "mozi.m" not in repr(rec.model_dump()) and "reporter" not in rec.metadata  # URL text and reporter not stored
    assert rec.tags == ["urlhaus", "exe", "mozi"] and rec.metadata["threat"] == "malware_download"


def test_urlhaus_ipv6_literal_host():
    [rec] = URLhausParser().parse(UH_HEADER + uh_row("http://[2001:4860:4860::8888]/x.sh")).records
    assert rec.observable_type is ObservableType.IPV6 and rec.normalized_value == "2001:4860:4860::8888"


def test_urlhaus_domain_host_is_suspicious_never_malicious():
    [rec] = URLhausParser().parse(UH_HEADER + uh_row("https://Evil-Payload.Example.COM./a/b.exe")).records
    assert rec.observable_type is ObservableType.DOMAIN and rec.normalized_value == "evil-payload.example.com"
    assert rec.verdict == ThreatVerdict.SUSPICIOUS and rec.threat_category == "urlhaus_listed_host"


def test_urlhaus_punycode_domain_is_accepted():
    [rec] = URLhausParser().parse(UH_HEADER + uh_row("http://xn--80ak6aa92e.com/p")).records
    assert rec.normalized_value == "xn--80ak6aa92e.com"


@pytest.mark.parametrize("url", [
    "https://raw.githubusercontent.com/user/repo/main/payload.ps1",
    "https://github.com/user/repo/releases/download/v1/a.zip",
    "https://drive.google.com/uc?id=abc",
    "https://www.dropbox.com/s/abc/a.exe?dl=1",
    "https://cdn.discordapp.com/attachments/1/2/a.exe",
    "https://pastebin.com/raw/abc",
    "https://bucket.s3.amazonaws.com/a.exe",
    "https://GITHUB.COM/x",
])
def test_urlhaus_shared_platform_hosts_are_excluded(url):
    res = URLhausParser().parse(UH_HEADER + uh_row(url))
    assert res.records == [] and res.stats["excluded_shared_platform"] == 1 and res.malformed_count == 0


def test_shared_platform_match_is_suffix_on_label_boundary_only():
    assert "github.com" in URLHAUS_SHARED_PLATFORM_DOMAINS
    res = URLhausParser().parse(UH_HEADER + uh_row("http://notgithub.com/a") + uh_row("http://github.com.evil.example/a", rid="2"))
    assert {r.normalized_value for r in res.records} == {"notgithub.com", "github.com.evil.example"}


@pytest.mark.parametrize("url", [
    "javascript:alert(1)", "file:///etc/passwd", "ftp://198.51.100.7/a", "data:text/html,x", "//no-scheme.example/a",
    "http://exa mple.com/a", "http://exаmple.com/a",              # space, Cyrillic homoglyph (non-ASCII)
    "http://[fe80::1%25eth0]/a", "http://evil%2ecom/a",                # zone id, percent-encoded host
    "http://example.com/" + "a" * 2048,                                 # overlong
    "=cmd|' /C calc'!A0", "http://", "http://[::1/a", "http://example.com:99999/a",
    "http://10.0.0.5/a.sh", "http://127.0.0.1/a", "http://192.168.1.1/a",   # non-public IPs
    "http://localhost/a", "http://under_score.example/a", "http://-bad.example/a",
])
def test_urlhaus_malformed_rows_are_skipped_and_counted(url):
    res = URLhausParser().parse(UH_HEADER + uh_row(url) + uh_row("http://ok.example.net/a", rid="2"))
    assert {r.normalized_value for r in res.records} == {"ok.example.net"}
    assert res.malformed_count == 1


def test_urlhaus_embedded_quotes_and_newlines():
    content = UH_HEADER + uh_row('http://q.example.com/a"b') + '"9","2026-12-07","http://split.example.com/\r\nx","online"\r\n'
    res = URLhausParser().parse(content)
    assert {r.normalized_value for r in res.records} == {"q.example.com"}  # '"' is a printable URL char; the host is clean
    assert res.malformed_count == 2  # both fragments of the broken row


def test_urlhaus_dedupe_and_host_aggregation():
    content = (UH_HEADER
               + uh_row("http://1.1.1.1/a", rid="1")
               + uh_row("http://1.1.1.1/a", rid="2")
               + uh_row("http://198.51.100.200/a", rid="6")
               + uh_row("http://203.0.113.50/b", rid="3")
               + uh_row("http://8.8.4.4/a", added="2026-12-01 00:00:00", last_online="2026-12-02 00:00:00", status="offline", rid="4")
               + uh_row("http://8.8.4.4/b", added="2026-12-05 00:00:00", last_online="2026-12-06 00:00:00", status="online",
                        tags="a,b,c,d,e,f,g", rid="5"))
    res = URLhausParser().parse(content)
    rec = by_key(res)[(ObservableType.IPV4, "8.8.4.4")]
    assert rec.first_seen == datetime(2026, 12, 1, tzinfo=timezone.utc) and rec.last_seen == datetime(2026, 12, 6, tzinfo=timezone.utc)
    assert rec.metadata["url_count"] == 2 and rec.metadata["online_url_count"] == 1
    assert len(rec.tags) <= 1 + 5
    assert res.stats["duplicate_urls"] == 1 and res.stats["host_merges"] == 1 and res.duplicate_count == 2
    # 198.51.100.0/24 and 203.0.113.0/24 are documentation ranges, not public: skipped
    assert set(by_key(res)) == {(ObservableType.IPV4, "8.8.4.4"), (ObservableType.IPV4, "1.1.1.1")} and res.stats["non_public_ip"] == 2


def test_urlhaus_tags_are_bounded_tokens():
    [rec] = URLhausParser().parse(UH_HEADER + uh_row("http://t.example.org/a", tags="ok,=cmd|x," + "z" * 33 + ",café,-x,good_1")).records
    assert rec.tags == ["urlhaus", "ok", "good_1"]


def test_urlhaus_missing_timestamps_are_not_invented():
    [rec] = URLhausParser().parse(UH_HEADER + uh_row("http://t.example.org/a", added="garbage", last_online="")).records
    assert rec.first_seen is None and rec.last_seen is None


# -- performance and hostile input -------------------------------------------------------------------------------------
def test_hostile_10k_inputs_are_fast():
    hostile = ["a." * 5000, "-" * 10000, "http://" + "a" * 9993, "http://" + "a." * 4996 + "com", "1" * 10000 + "." + "a" * 10]
    for value in hostile:
        start = time.perf_counter()
        try:
            validate_domain(value)
        except Exception:
            pass
        try:
            _url_host(value)
        except ValueError:
            pass
        assert time.perf_counter() - start < 0.005
    start = time.perf_counter()
    URLhausParser().parse("".join(uh_row("http://" + "a" * 60 + f".x{i}.example/" + "%" * 100, rid=str(i)) for i in range(10000)))
    assert time.perf_counter() - start < 5.0


# -- routing and the TI-is-context invariant -------------------------------------------------------------------------------
def test_routing_by_filename(tmp_path):
    (tmp_path / "malwarebazaar_recent.csv").write_text(MB_HEADER + mb_row(), encoding="utf-8")
    (tmp_path / "urlhaus_recent.csv").write_text(UH_HEADER + uh_row("http://91.240.118.172/a"), encoding="utf-8")
    (tmp_path / "urlhaus_history.csv").write_text(UH_HEADER + uh_row("http://8.8.8.8/a"), encoding="utf-8")  # contains 'tor'
    results = LocalFeedManager().load_feeds_from_directory(tmp_path)
    assert set(results) == {"malwarebazaar", "urlhaus"}  # 'urlhaus_history' is never handed to the Tor parser


def test_ti_from_abusech_feeds_never_changes_the_sufficiency_verdict():
    m = LocalFeedManager()
    m.update_feed(MalwareBazaarParser(), MB_HEADER + mb_row(sha=S.SHA_INVOICE), retrieved_at=FRESH_AT)
    m.update_feed(URLhausParser(), UH_HEADER + uh_row(f"http://{S.ATTACKER_IP}/invoice.exe") + uh_row("https://invoice-portal.test/pay", rid="2"),
                  retrieved_at=FRESH_AT)
    for scenario in (S.scenario_c_email_forensic, S.scenario_b_network_endpoint):
        recs = scenario()
        plain = analyze(recs)
        enriched = analyze(recs, indicators=LocalFeedIndicatorProvider(m))
        assert len(plain.incidents) == len(enriched.incidents) and plain.incidents
        for a, b in zip(plain.incidents, enriched.incidents):
            assert a.assessment.assessment_sha256 == b.assessment.assessment_sha256
            assert a.assessment.verdict == b.assessment.verdict
            assert [x.technique_id for x in a.mitre] == [x.technique_id for x in b.mitre]
    hits = [en for inc in analyze(S.scenario_c_email_forensic(), indicators=LocalFeedIndicatorProvider(m)).incidents for en in inc.enrichments]
    assert hits and all(en.trust_class == "ti_context" for en in hits)
    assert any(en.entity == ("file_hash", S.SHA_INVOICE) for en in hits)
