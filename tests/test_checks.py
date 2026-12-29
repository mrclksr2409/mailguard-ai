from pathlib import Path
import io
import zipfile

import pytest

from mailguard.checks import aligned, org_domain, run_checks
from mailguard.checks import attachments, authres, dmarc, dnsbl, headers, lookalike, urls
from mailguard.message import parse_message

from conftest import load_sample


def by_name(results):
    return {r.name: r for r in results}


def test_org_domain():
    assert org_domain("mail.news.example.org") == "example.org"
    assert org_domain("shop.example.co.uk") == "example.co.uk"
    assert aligned("news.example.org", "example.org")
    assert not aligned("news.example.org", "example.org", strict=True)


def test_parse_authres_with_comments():
    authserv, results = authres.parse_authres(
        "mx.test.local (comment (nested)); spf=pass (sender ok) smtp.mailfrom=a.example; "
        "dkim=fail header.d=b.example; dmarc=pass header.from=a.example"
    )
    assert authserv == "mx.test.local"
    assert [r["method"] for r in results] == ["spf", "dkim", "dmarc"]
    assert results[1]["header.d"] == "b.example"


def test_untrusted_authres_is_ignored(ctx):
    raw = load_sample("ham_newsletter.eml").replace(b"mx.test.local;", b"evil.example;")
    msg = parse_message(raw)
    res = authres.check(msg, ctx)
    assert "authres" not in ctx.state
    assert "Kein Authentication-Results" in res.reasons[0]


def test_ham_sample_scores_negative(ctx):
    msg = parse_message(load_sample("ham_newsletter.eml"))
    results = by_name(run_checks(msg, ctx))
    assert results["spf"].score < 0
    assert results["dkim"].score < 0
    assert results["dmarc"].score < 0
    assert sum(r.score for r in results.values()) < 3


def test_dmarc_reject(ctx):
    msg = parse_message(load_sample("dmarc_reject_spoof.eml"))
    results = by_name(run_checks(msg, ctx))
    assert results["dmarc"].score >= 8
    assert "p=reject" in results["dmarc"].reasons[0]


def test_dmarc_own_evaluation_alignment(ctx, dns):
    raw = load_sample("ham_newsletter.eml").replace(b"; dmarc=pass header.from=example.org", b"")
    msg = parse_message(raw)
    authres.check(msg, ctx)
    from mailguard.checks import spf_check, dkim_check
    spf_check.check(msg, ctx)
    dkim_check.check(msg, ctx)
    res = dmarc.check(msg, ctx)
    assert res.score < 0  # SPF relaxed-aligned (news.example.org ~ example.org)


def test_header_anomalies(ctx):
    msg = parse_message(load_sample("phishing_paypal.eml"))
    res = headers.check(msg, ctx)
    assert any("Freemailer" in r for r in res.reasons)
    assert "phishing" in res.tags


def test_display_name_spoof_of_protected_name(ctx):
    msg = parse_message(
        b"From: Max Mustermann <max.mustermann.ceo@gmail.com>\r\nTo: a@firma.de\r\n"
        b"Message-ID: <a@b.c>\r\nDate: Mon, 02 Nov 2026 09:00:00 +0100\r\nSubject: Dringend\r\n\r\nHi"
    )
    res = headers.check(msg, ctx)
    assert any("geschützten Namen" in r for r in res.reasons)


def test_missing_message_id_and_future_date(ctx):
    msg = parse_message(b"From: a@b.example\r\nTo: x@y.example\r\nDate: Mon, 01 Jan 2035 00:00:00 +0000\r\n\r\nx")
    res = headers.check(msg, ctx)
    text = " ".join(res.reasons)
    assert "Message-ID fehlt" in text
    assert "Zukunft" in text


def test_lookalike():
    assert lookalike.compare("paypa1-secure.com", ["paypal.com"]) is not None
    assert lookalike.compare("paypa1.com", ["paypal.com"])[1] in ("Zeichenersetzung", "Tippfehler-Domain (Abstand 1)")
    assert lookalike.compare("firrna.de", ["firma.de"]) is not None
    assert lookalike.compare("paypal.com", ["paypal.com"]) is None
    assert lookalike.compare("mail.paypal.com", ["paypal.com"]) is None
    assert lookalike.compare("paypal.com.secure-login.ru", ["paypal.com"])[1] == "Markenname als Subdomain"
    # Cyrillic "а" in paypal
    assert lookalike.compare("xn--pypal-4ve.com", ["paypal.com"]) is not None
    # unrelated domains must not match
    assert lookalike.compare("mailing.example.com", ["ing.de"]) is None
    assert lookalike.compare("example.org", ["paypal.com", "firma.de"]) is None


def test_lookalike_check_on_sample(ctx):
    msg = parse_message(load_sample("phishing_paypal.eml"))
    res = lookalike.check(msg, ctx)
    assert res.score >= 5 and "phishing" in res.tags


def test_urls(ctx):
    msg = parse_message(load_sample("phishing_paypal.eml"))
    res = urls.check(msg, ctx)
    text = " ".join(res.reasons)
    assert "IP-Adresse" in text
    msg = parse_message(load_sample("grayzone.eml"))
    assert any("Shortener" in r for r in urls.check(msg, ctx).reasons)


def test_link_text_mismatch(ctx):
    msg = parse_message(
        b"From: a@b.example\r\nContent-Type: text/html\r\n\r\n"
        b'<a href="https://evil.example/x">www.sparkasse.de</a>'
    )
    res = urls.check(msg, ctx)
    assert any("Linktext zeigt www.sparkasse.de" in r for r in res.reasons)


def test_attachments(ctx):
    msg = parse_message(load_sample("malware_zip.eml"))
    res = attachments.check(msg, ctx)
    assert any("Doppelte Dateiendung" in r for r in res.reasons)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("rechnung.js", "alert(1)")
    import base64
    payload = base64.b64encode(buf.getvalue())
    raw = (b"From: a@b.example\r\nContent-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\n"
           b"Content-Type: text/plain\r\n\r\nhi\r\n--X\r\nContent-Type: application/zip\r\n"
           b"Content-Disposition: attachment; filename=r.zip\r\nContent-Transfer-Encoding: base64\r\n\r\n"
           + payload + b"\r\n--X--\r\n")
    res = attachments.check(parse_message(raw), ctx)
    assert any("gefährliche Datei rechnung.js" in r for r in res.reasons)


def test_dnsbl(ctx, dns):
    dns.a_records["77.100.51.198.zen.spamhaus.org"] = ["127.0.0.2"]
    msg = parse_message(load_sample("phishing_paypal.eml"))
    res = dnsbl.check(msg, ctx)
    assert any("198.51.100.77" in r for r in res.reasons)


def test_dnsbl_refused_answer_is_not_listed(ctx, dns):
    dns.a_records["77.100.51.198.zen.spamhaus.org"] = ["127.255.255.254"]
    msg = parse_message(load_sample("phishing_paypal.eml"))
    assert dnsbl.check(msg, ctx).score == 0


def test_lists_allow_requires_authentication(ctx, db):
    from mailguard.checks import lists
    db.list_add("allow", "service@bank.example", "cli")
    msg = parse_message(load_sample("dmarc_reject_spoof.eml"))
    results = by_name(run_checks(msg, ctx))
    assert results["lists"].score == 0
    assert "ignoriert" in results["lists"].reasons[0]

    db.list_add("allow", "example.org", "cli")
    ctx.state.clear()
    msg = parse_message(load_sample("ham_newsletter.eml"))
    assert lists.check(msg, ctx).score == 0  # state empty -> not authenticated
    results = by_name(run_checks(msg, ctx))
    assert "allowlisted" in results["lists"].tags


def test_broken_check_does_not_crash(ctx, monkeypatch):
    def boom(msg, ctx):
        raise RuntimeError("kaputt")
    monkeypatch.setattr(headers, "check", boom)
    msg = parse_message(load_sample("ham_newsletter.eml"))
    results = by_name(run_checks(msg, ctx))
    assert results["headers"].skipped


def test_disabled_check(config_file, dns, db):
    from mailguard.checks import CheckContext
    from mailguard.config import load_config
    path = config_file()
    text = Path(path).read_text(encoding="utf-8").replace("[checks]\n", "[checks]\nheaders = false\n")
    Path(path).write_text(text, encoding="utf-8")
    cfg = load_config(path)
    msg = parse_message(load_sample("ham_newsletter.eml"))
    names = {r.name for r in run_checks(msg, CheckContext(cfg, dns, db))}
    assert "headers" not in names


def test_own_dkim_verification(config, db):
    """Sign a mail with a throwaway key and verify it via the fake DNS."""
    import base64

    import dkim
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from conftest import FakeDNS
    from mailguard.checks import CheckContext, dkim_check

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    raw = (b"From: Alice <alice@signed.example>\r\nTo: bob@firma.de\r\nSubject: Hallo\r\n"
           b"Date: Mon, 02 Nov 2026 09:00:00 +0100\r\nMessage-ID: <1@signed.example>\r\n\r\nHallo Bob\r\n")
    sig = dkim.sign(raw, b"sel", b"signed.example", priv, include_headers=[b"from", b"to", b"subject"])
    dns = FakeDNS(txt={"sel._domainkey.signed.example": ["v=DKIM1; k=rsa; p=" + base64.b64encode(pub).decode()]})
    ctx = CheckContext(config=config, dns=dns, db=db)

    res = dkim_check.check(parse_message(sig + raw), ctx)
    assert res.score < 0 and "aligned" in res.reasons[0]

    tampered = sig + raw.replace(b"Hallo Bob", b"Zahle 5000 EUR")
    res = dkim_check.check(parse_message(tampered), CheckContext(config=config, dns=dns, db=db))
    assert res.score > 0 and "ungültig" in res.reasons[0]


def test_own_spf_check(ctx, monkeypatch):
    import spf

    from mailguard.checks import spf_check
    seen = {}

    def fake_check2(i, s, h, timeout=None):
        seen.update(i=i, s=s, h=h)
        return ("fail", "not permitted")
    monkeypatch.setattr(spf, "check2", fake_check2)
    raw = load_sample("dmarc_reject_spoof.eml").replace(b"Authentication-Results:", b"X-Old-AR:")
    res = spf_check.check(parse_message(raw), ctx)
    assert seen == {"i": "198.51.100.200", "s": "spoof@attacker.example", "h": "relay.attacker.example"}
    assert res.score == 3.0


def _auth_ctx(ctx, **state):
    ctx.state.clear()
    ctx.state.update(state)
    return ctx


def test_allowlist_needs_authentication_of_the_from_domain(ctx):
    """SPF/DKIM pass for the attacker's own domain must not unlock an allowlisted From address."""
    from mailguard.checks.lists import authenticated
    msg = parse_message(b"From: Chef <chef@partner.example>\r\n\r\nx")
    evil_spf = {"result": "pass", "domain": "evil.example"}
    evil_dkim = [{"result": "pass", "domain": "evil.example"}]
    for dmarc_state in ({}, {"dmarc": {"result": "none"}}):         # {} = DMARC lookup failed
        assert not authenticated(msg, _auth_ctx(ctx, spf=evil_spf, dkim=evil_dkim, **dmarc_state))
        assert authenticated(msg, _auth_ctx(ctx, spf={"result": "pass", "domain": "mail.partner.example"},
                                            **dmarc_state))
        assert authenticated(msg, _auth_ctx(ctx, dkim=[{"result": "pass", "domain": "partner.example"}],
                                            **dmarc_state))


def test_arc_only_authenticates_with_trusted_sealer_that_saw_dmarc_pass(ctx):
    from mailguard.checks.lists import authenticated
    msg = parse_message(b"From: chef@partner.example\r\n\r\nx")
    fail = {"result": "fail", "policy": "reject"}
    good = {"result": "pass", "sealer": "google.com", "trusted": True, "dmarc_pass": True}
    assert authenticated(msg, _auth_ctx(ctx, dmarc=fail, arc=good))
    assert not authenticated(msg, _auth_ctx(ctx, dmarc=fail, arc={**good, "trusted": False}))
    assert not authenticated(msg, _auth_ctx(ctx, dmarc=fail, arc={**good, "dmarc_pass": False}))


def test_arc_state_reads_the_newest_sealer(ctx):
    from mailguard.checks import arc
    raw = (b"ARC-Seal: i=2; a=rsa-sha256; d=google.com; cv=pass; b=x\r\n"
           b"ARC-Authentication-Results: i=2; mx.google.com; arc=pass (i=1); dmarc=fail (p=NONE)\r\n"
           b"ARC-Seal: i=1; a=rsa-sha256; d=evil.example; cv=none; b=x\r\n"
           b"ARC-Authentication-Results: i=1; evil.example; dmarc=pass\r\n"
           b"From: chef@partner.example\r\n\r\nx")
    _auth_ctx(ctx, authres={"arc": {"result": "pass"}})
    arc.check(parse_message(raw), ctx)
    assert ctx.state["arc"]["trusted"] and not ctx.state["arc"]["dmarc_pass"]
