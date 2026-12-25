"""Tests for postern.mta.dns -- DNS record rendering + verification."""

from unittest.mock import MagicMock, patch

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import dns.resolver
import pytest

from postern.mta import dns as mta_dns

# Fixtures =============================================================================================================
DOMAIN = "postern.example.com"
ADMIN = "admin@elsewhere.example"
PUBKEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAabcdef"


def _fake_resolver(answers: dict[tuple[str, str], object]) -> MagicMock:
    """Build a Resolver mock whose .resolve(name, rdtype) returns canned answers.

    `answers` is keyed by (name, rdtype). Value is either:
      - a list of MagicMock-shaped records (each carrying .exchange, .strings, .address, .target)
      - an exception class to raise

    Returns a bare ``MagicMock`` (not ``spec=Resolver``) so the test can freely
    set ``resolver.resolve.side_effect`` to drive different scenarios.
    """
    resolver = MagicMock()

    def _resolve(name, rdtype, *_, **__):
        key = (str(name).rstrip("."), rdtype)
        result = answers.get(key)
        if result is None:
            raise dns.resolver.NXDOMAIN()
        if isinstance(result, type) and issubclass(result, BaseException):
            raise result()
        records = list(result)  # ty: type-narrowed away from `object`
        ans = MagicMock()
        ans.__iter__.return_value = iter(records)
        return ans

    resolver.resolve.side_effect = _resolve
    return resolver


def _txt_rec(value: str) -> MagicMock:
    rec = MagicMock()
    rec.strings = [value.encode("utf-8")]
    return rec


def _mx_rec(target: str) -> MagicMock:
    rec = MagicMock()
    rec.exchange = dns.name.from_text(target)
    return rec


def _a_rec(ip: str) -> MagicMock:
    rec = MagicMock()
    rec.address = ip
    return rec


def _ptr_rec(target: str) -> MagicMock:
    rec = MagicMock()
    rec.target = dns.name.from_text(target)
    return rec


# expected_records =====================================================================================================
class TestExpectedRecords:

    def test_includes_all_record_types(self):
        records = mta_dns.expected_records(DOMAIN, {"postern-2026-04": PUBKEY}, admin_email=ADMIN)

        for label in ("MX", "A", "PTR", "SPF", "DMARC", "MTA-STS", "TLS-RPT", "DKIM"):
            assert label in records, f"missing {label}"

    def test_mx_points_at_mail_subdomain(self):
        records = mta_dns.expected_records(DOMAIN, {}, admin_email=ADMIN)
        assert f"10 mail.{DOMAIN}." in records["MX"][0]

    def test_dmarc_uses_admin_email_with_strict_alignment(self):
        records = mta_dns.expected_records(DOMAIN, {}, admin_email=ADMIN)
        dmarc = records["DMARC"][0]
        assert "p=reject" in dmarc
        assert "adkim=s" in dmarc
        assert "aspf=s" in dmarc
        assert f"rua=mailto:{ADMIN}" in dmarc
        assert f"ruf=mailto:{ADMIN}" in dmarc

    def test_dmarc_falls_back_to_postmaster_when_admin_email_blank(self):
        records = mta_dns.expected_records(DOMAIN, {}, admin_email="")
        assert f"postmaster@{DOMAIN}" in records["DMARC"][0]

    def test_mail_host_publishes_the_spf_record_of_forwarded_mail(self):
        records = mta_dns.expected_records(DOMAIN, {}, admin_email=ADMIN)
        assert f'mail.{DOMAIN}.\tIN TXT\t"v=spf1 a -all"' in records["SPF"]

    def test_dkim_emits_one_line_per_selector(self):
        records = mta_dns.expected_records(
            DOMAIN,
            {
                "postern-2026-04": "OLDKEY",
                "postern-2026-10": "NEWKEY",
            },
            admin_email=ADMIN,
        )
        assert len(records["DKIM"]) == 2
        joined = "\n".join(records["DKIM"])
        assert "postern-2026-04._domainkey" in joined
        assert "postern-2026-10._domainkey" in joined
        assert "p=OLDKEY" in joined
        assert "p=NEWKEY" in joined

    def test_dkim_placeholder_when_no_keys_yet(self):
        records = mta_dns.expected_records(DOMAIN, {}, admin_email=ADMIN)
        assert any("postern mta show-dns" in line for line in records["DKIM"])

    def test_a_records_use_provided_ips(self):
        records = mta_dns.expected_records(
            DOMAIN, {}, admin_email=ADMIN, server_ip="203.0.113.10", nginx_ip="203.0.113.20"
        )
        joined = "\n".join(records["A"])
        assert "203.0.113.10" in joined
        assert "203.0.113.20" in joined

    def test_ptr_uses_reverse_of_server_ip(self):
        records = mta_dns.expected_records(DOMAIN, {}, admin_email=ADMIN, server_ip="203.0.113.10")
        ptr = records["PTR"][0]
        assert "in-addr.arpa" in ptr
        assert f"mail.{DOMAIN}." in ptr


# verify ===============================================================================================================
def _good_answers(*, ip="203.0.113.10", pubkey=PUBKEY):
    """A complete, passing answer set."""
    rev = "10.113.0.203.in-addr.arpa"
    sts_id = "20260427"
    return {
        (DOMAIN, "MX"): [_mx_rec(f"mail.{DOMAIN}.")],
        (f"mail.{DOMAIN}", "A"): [_a_rec(ip)],
        (f"mta-sts.{DOMAIN}", "A"): [_a_rec(ip)],
        (rev, "PTR"): [_ptr_rec(f"mail.{DOMAIN}.")],
        (DOMAIN, "TXT"): [_txt_rec("v=spf1 mx -all")],
        (f"mail.{DOMAIN}", "TXT"): [_txt_rec("v=spf1 a -all")],
        (f"_dmarc.{DOMAIN}", "TXT"): [_txt_rec(f"v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:{ADMIN}")],
        (f"_mta-sts.{DOMAIN}", "TXT"): [_txt_rec(f"v=STSv1; id={sts_id}")],
        (f"_smtp._tls.{DOMAIN}", "TXT"): [_txt_rec(f"v=TLSRPTv1; rua=mailto:{ADMIN}")],
        (f"postern-2026-04._domainkey.{DOMAIN}", "TXT"): [_txt_rec(f"v=DKIM1; k=rsa; p={pubkey}")],
    }


class TestVerify:

    def test_pass_when_all_records_correct(self):
        resolver = _fake_resolver(_good_answers())
        with patch.object(mta_dns, "urllib") as mock_urllib:
            mock_urllib.request.urlopen.return_value.__enter__.return_value.read.return_value = (
                f"version: STSv1\nmode: enforce\nmx: mail.{DOMAIN}\nmax_age: 604800".encode()
            )
            mock_urllib.error = type("E", (), {"URLError": Exception, "HTTPError": Exception})
            failures = mta_dns.verify(
                DOMAIN,
                {"postern-2026-04": PUBKEY},
                admin_email=ADMIN,
                server_ip="203.0.113.10",
                resolver=resolver,
            )
        assert failures == [], f"unexpected failures: {failures}"

    def test_missing_mx_reports_failure(self):
        ans = _good_answers()
        del ans[(DOMAIN, "MX")]
        resolver = _fake_resolver(ans)
        failures = mta_dns.verify(DOMAIN, {}, admin_email=ADMIN, resolver=resolver)
        assert any("MX" in f and DOMAIN in f for f in failures)

    def test_wrong_mx_target_reports_failure(self):
        ans = _good_answers()
        ans[(DOMAIN, "MX")] = [_mx_rec(f"mx.elsewhere.example.")]
        resolver = _fake_resolver(ans)
        failures = mta_dns.verify(DOMAIN, {}, admin_email=ADMIN, resolver=resolver)
        assert any("MX" in f for f in failures)

    def test_dmarc_softfail_policy_reports_failure(self):
        ans = _good_answers()
        ans[(f"_dmarc.{DOMAIN}", "TXT")] = [_txt_rec("v=DMARC1; p=none; adkim=s; aspf=s")]
        resolver = _fake_resolver(ans)
        failures = mta_dns.verify(DOMAIN, {}, admin_email=ADMIN, resolver=resolver)
        assert any("DMARC" in f and "p=" in f for f in failures)

    def test_dmarc_relaxed_alignment_reports_failure(self):
        ans = _good_answers()
        ans[(f"_dmarc.{DOMAIN}", "TXT")] = [_txt_rec("v=DMARC1; p=reject; adkim=r; aspf=r")]
        resolver = _fake_resolver(ans)
        failures = mta_dns.verify(DOMAIN, {}, admin_email=ADMIN, resolver=resolver)
        assert any("adkim" in f for f in failures)
        assert any("aspf" in f for f in failures)

    def test_spf_softfail_reports_failure(self):
        ans = _good_answers()
        ans[(DOMAIN, "TXT")] = [_txt_rec("v=spf1 mx ~all")]
        resolver = _fake_resolver(ans)
        failures = mta_dns.verify(DOMAIN, {}, admin_email=ADMIN, resolver=resolver)
        assert any("SPF" in f for f in failures)

    def test_mail_host_without_spf_reports_failure_with_the_value_to_publish(self):
        ans = _good_answers()
        del ans[(f"mail.{DOMAIN}", "TXT")]
        with patch.object(mta_dns, "urllib"):
            failures = mta_dns.verify(DOMAIN, {}, admin_email=ADMIN, resolver=_fake_resolver(ans))
        assert any(f"SPF mail.{DOMAIN}:" in f and '"v=spf1 a -all"' in f for f in failures), failures

    @pytest.mark.parametrize(
        ("record", "at_domain", "at_mail_host"),
        [
            ("v=spf1 a -all", True, True),
            ("v=spf1 +a -all", True, True),
            ("v=spf1 a:web.example.net -all", True, True),
            ("v=spf1 a/24 -all", True, True),
            ("v=spf1 ip4:203.0.113.10 -all", True, True),
            ("v=spf1 +ip6:2001:db8::1 -all", True, True),
            ("v=spf1 mx:relay.example.net -all", True, True),
            ("V=SPF1 A -ALL", True, True),
            ("v=spf1 include:_spf.example.net a -all", True, True),
            # A bare `mx` names the name's own MX record, and the mail host has none.
            ("v=spf1 mx -all", True, False),
            ("v=spf1 +mx -all", True, False),
            ("v=spf1 mx/24 -all", True, False),
            ("v=spf1 -all", False, False),
            ("v=spf1 all -all", False, False),
            ("v=spf1 ~a -all", False, False),
            ("v=spf1 -mx -all", False, False),
            ("v=spf1 ?ip4:203.0.113.10 -all", False, False),
            ("v=spf1 mxfoo afoo -all", False, False),
            ("v=spf1 a mx ~all", False, False),
            ("v=spf1 a mx include:spf-all.example.net ~all", False, False),
            ("v=spf1 a mx", False, False),
            # RFC 7208 4.5: the version ends at a space, so receivers discard this.
            ("v=spf1; a mx -all", False, False),
        ],
    )
    def test_spf_must_authorize_the_server_and_refuse_all_others(self, record, at_domain, at_mail_host):
        ans = _good_answers()
        ans[(DOMAIN, "TXT")] = [_txt_rec(record)]
        ans[(f"mail.{DOMAIN}", "TXT")] = [_txt_rec(record)]
        with patch.object(mta_dns, "urllib"):
            failures = mta_dns.verify(DOMAIN, {}, admin_email=ADMIN, resolver=_fake_resolver(ans))
        assert (not any(f.startswith(f"SPF {DOMAIN}:") for f in failures)) == at_domain, failures
        assert (not any(f.startswith(f"SPF mail.{DOMAIN}:") for f in failures)) == at_mail_host, failures

    @pytest.mark.parametrize(
        ("name", "check", "first", "second"),
        [
            (DOMAIN, "SPF", "v=spf1 mx -all", "v=spf1 include:_spf.example.net -all"),
            (f"mail.{DOMAIN}", "SPF", "v=spf1 a -all", "V=SPF1 -all"),
            (f"_dmarc.{DOMAIN}", "DMARC", "v=DMARC1; p=reject; adkim=s; aspf=s", "v=DMARC1;p=none"),
            (f"_mta-sts.{DOMAIN}", "MTA-STS", "v=STSv1; id=20260427", "v=STSv1; id=20250101"),
            (
                f"_smtp._tls.{DOMAIN}", "TLS-RPT", f"v=TLSRPTv1; rua=mailto:{ADMIN}",
                "v=TLSRPTv1;rua=mailto:x@example.net"
            ),
        ],
    )
    def test_a_second_policy_record_fails_and_both_are_listed(self, name, check, first, second):
        # Receivers ignore or reject a name that publishes two, even when one of them is right.
        ans = _good_answers()
        ans[(name, "TXT")] = [_txt_rec(first), _txt_rec(second)]
        with patch.object(mta_dns, "urllib"):
            failures = mta_dns.verify(DOMAIN, {}, admin_email=ADMIN, resolver=_fake_resolver(ans))
        [failure] = [f for f in failures if f.startswith(f"{check} {name}:")]
        assert repr(first) in failure and repr(second) in failure and "keep one" in failure, failure

    @pytest.mark.parametrize(
        ("name", "check", "other"),
        [
            (DOMAIN, "SPF", "v=spf10 -all"),
            (DOMAIN, "SPF", "site-verification=v=spf1"),
            (f"_dmarc.{DOMAIN}", "DMARC", "v=DMARC10; p=none"),
            (f"_mta-sts.{DOMAIN}", "MTA-STS", "v=STSv12; id=1"),
            (f"_smtp._tls.{DOMAIN}", "TLS-RPT", "v=TLSRPTv12; rua=mailto:x@example.net"),
        ],
    )
    def test_a_txt_record_of_another_kind_is_not_a_second_policy(self, name, check, other):
        ans = _good_answers()
        ans[(name, "TXT")] = [_txt_rec(other), *ans[(name, "TXT")]]
        with patch.object(mta_dns, "urllib"):
            failures = mta_dns.verify(DOMAIN, {}, admin_email=ADMIN, resolver=_fake_resolver(ans))
        assert not any(f.startswith(f"{check} {name}:") and "policy file" not in f for f in failures), failures

    def test_dkim_pubkey_mismatch_reports_failure(self):
        ans = _good_answers()
        resolver = _fake_resolver(ans)
        with patch.object(mta_dns, "urllib"):
            failures = mta_dns.verify(
                DOMAIN,
                {"postern-2026-04": "DIFFERENT-KEY"},
                admin_email=ADMIN,
                resolver=resolver,
            )
        assert any("DKIM" in f and "match" in f for f in failures)

    def test_missing_dkim_record_reports_failure(self):
        ans = _good_answers()
        del ans[(f"postern-2026-04._domainkey.{DOMAIN}", "TXT")]
        resolver = _fake_resolver(ans)
        with patch.object(mta_dns, "urllib"):
            failures = mta_dns.verify(
                DOMAIN,
                {"postern-2026-04": PUBKEY},
                admin_email=ADMIN,
                resolver=resolver,
            )
        assert any("DKIM" in f and "no TXT record" in f for f in failures)

    def test_require_dnssec_passes_when_ad_bit_set(self):
        ans = _good_answers()
        resolver = _fake_resolver(ans)
        soa_resp = MagicMock()
        soa_resp.flags = dns.flags.AD
        ans_soa = MagicMock()
        ans_soa.response = soa_resp

        original = resolver.resolve.side_effect

        def _resolve(name, rdtype, *a, **kw):
            if rdtype == "SOA":
                return ans_soa
            return original(name, rdtype)

        resolver.resolve.side_effect = _resolve

        with patch.object(mta_dns, "urllib") as mock_urllib:
            mock_urllib.request.urlopen.return_value.__enter__.return_value.read.return_value = (
                f"version: STSv1\nmode: enforce\nmx: mail.{DOMAIN}".encode()
            )
            mock_urllib.error = type("E", (), {"URLError": Exception, "HTTPError": Exception})
            failures = mta_dns.verify(
                DOMAIN,
                {"postern-2026-04": PUBKEY},
                admin_email=ADMIN,
                server_ip="203.0.113.10",
                require_dnssec=True,
                resolver=resolver,
            )

        assert not any("DNSSEC" in f for f in failures)

    def test_require_dnssec_fails_when_ad_bit_missing(self):
        ans = _good_answers()
        resolver = _fake_resolver(ans)
        soa_resp = MagicMock()
        soa_resp.flags = 0
        ans_soa = MagicMock()
        ans_soa.response = soa_resp

        original = resolver.resolve.side_effect

        def _resolve(name, rdtype, *a, **kw):
            if rdtype == "SOA":
                return ans_soa
            return original(name, rdtype)

        resolver.resolve.side_effect = _resolve

        with patch.object(mta_dns, "urllib") as mock_urllib:
            mock_urllib.request.urlopen.return_value.__enter__.return_value.read.return_value = (
                f"version: STSv1\nmode: enforce\nmx: mail.{DOMAIN}".encode()
            )
            mock_urllib.error = type("E", (), {"URLError": Exception, "HTTPError": Exception})
            failures = mta_dns.verify(
                DOMAIN,
                {"postern-2026-04": PUBKEY},
                admin_email=ADMIN,
                server_ip="203.0.113.10",
                require_dnssec=True,
                resolver=resolver,
            )

        assert any("DNSSEC" in f for f in failures)


# _check_dnssec_ad_bit -------------------------------------------------------------------------------------------------
class TestCheckDnssecAdBit:

    @staticmethod
    def _resp(ad):
        m = MagicMock()
        m.flags = dns.flags.AD if ad else 0
        return m

    def _resolver_nodata(self, ad):
        resolver = MagicMock()

        def _resolve(name, rdtype, *a, raise_on_no_answer=True, **kw):
            if raise_on_no_answer:
                raise dns.resolver.NoAnswer(response=self._resp(ad))
            ans = MagicMock()
            ans.response = self._resp(ad)
            return ans

        resolver.resolve.side_effect = _resolve
        return resolver

    def test_signed_nodata_subdomain_passes(self):
        # The bug: OLD code did resolver.resolve(domain,"SOA").response and the
        # NoAnswer raised -> "SOA lookup failed" failure -> mta crash-loops.
        assert mta_dns._check_dnssec_ad_bit(self._resolver_nodata(ad=True), "sub.example.com") == []

    def test_unsigned_nodata_subdomain_fails(self):
        failures = mta_dns._check_dnssec_ad_bit(self._resolver_nodata(ad=False), "sub.example.com")
        assert any("AD bit not set" in f for f in failures)

    def test_signed_nxdomain_passes(self):
        resolver = MagicMock()
        name = dns.name.from_text("sub.example.com.")

        def _resolve(qname, rdtype, *a, **kw):
            raise dns.resolver.NXDOMAIN(qnames=[name], responses={name: self._resp(True)})

        resolver.resolve.side_effect = _resolve
        assert mta_dns._check_dnssec_ad_bit(resolver, "sub.example.com") == []

    def test_apex_answer_signed_passes(self):
        resolver = MagicMock()
        ans = MagicMock()
        ans.response = self._resp(True)
        resolver.resolve.return_value = ans
        assert mta_dns._check_dnssec_ad_bit(resolver, "example.com") == []

    def test_transient_servfail_reports_lookup_failure(self):
        resolver = MagicMock()
        resolver.resolve.side_effect = dns.resolver.NoNameservers()
        failures = mta_dns._check_dnssec_ad_bit(resolver, "example.com")
        assert any("SOA lookup failed" in f for f in failures)


# DKIM-field parser ----------------------------------------------------------------------------------------------------
class TestParseDkimFields:

    def test_parses_typical_record(self):
        pairs = mta_dns._parse_dkim_fields("v=DKIM1; k=rsa; p=ABC123")
        assert ("v", "DKIM1") in pairs
        assert ("k", "rsa") in pairs
        assert ("p", "ABC123") in pairs

    def test_handles_extra_whitespace(self):
        pairs = mta_dns._parse_dkim_fields("  v=DKIM1 ;  p=ABC ; ")
        assert ("v", "DKIM1") in pairs
        assert ("p", "ABC") in pairs
