"""Lookalike domains: typos, homoglyphs and IDN punycode imitating protected/brand domains."""

from __future__ import annotations

from mailguard.checks import TAG_PHISHING, CheckContext, CheckResult, domain_of, org_domain

NAME = "lookalike"

DEFAULT_BRANDS = [
    "paypal.com", "paypal.de", "amazon.de", "amazon.com", "apple.com", "icloud.com",
    "microsoft.com", "office.com", "google.com", "dhl.de", "dhl.com", "dpd.de", "hermesworld.com",
    "sparkasse.de", "ing.de", "postbank.de", "deutsche-bank.de", "commerzbank.de", "dkb.de",
    "comdirect.de", "ebay.de", "netflix.com", "ionos.de", "telekom.de", "vodafone.de",
    "elster.de", "check24.de", "zalando.de", "otto.de",
]

# Visually confusable characters mapped to ASCII (subset of Unicode confusables)
_HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ʟ": "l", "ο": "o", "α": "a", "ν": "v",
    "τ": "t", "ı": "i", "ɩ": "i", "ḿ": "m", "ö": "o", "ä": "a", "ü": "u", "é": "e", "è": "e",
    "à": "a", "á": "a", "í": "i", "ó": "o", "ú": "u", "ç": "c", "ñ": "n",
}
_ASCII_SUBST = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("i", "l")]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def to_unicode(domain: str) -> str:
    labels = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def skeleton(text: str) -> str:
    text = "".join(_HOMOGLYPHS.get(ch, ch) for ch in text.lower())
    for src, dst in _ASCII_SUBST:
        text = text.replace(src, dst)
    return text


def _label(domain: str) -> str:
    """The second-level label of a registrable domain (e.g. 'paypal' for paypal.com)."""
    return org_domain(domain).split(".")[0]


def compare(domain: str, targets: list[str], brand_parts: bool = True) -> tuple[str, str] | None:
    """Return (target, kind) if domain looks like but is not one of targets."""
    if not domain:
        return None
    domain = domain.lower().strip(".")
    uni = to_unicode(domain)
    dom_org = org_domain(domain)
    for target in targets:
        t_org = org_domain(target)
        if dom_org == t_org:
            return None  # legitimate domain (or subdomain of it)
    for target in targets:
        t_org = org_domain(target)
        t_label = _label(t_org)
        d_label = _label(org_domain(uni))
        if uni != domain and skeleton(d_label) == skeleton(t_label):
            return target, "IDN/Homoglyph"
        if len(t_label) >= 5 and d_label != t_label:
            if skeleton(d_label) == skeleton(t_label):
                return target, "Zeichenersetzung"
            dist = levenshtein(d_label, t_label)
            if dist <= (1 if len(t_label) <= 6 else 2):
                return target, f"Tippfehler-Domain (Abstand {dist})"
            parts = d_label.split("-")
            if brand_parts and len(parts) > 1 and any(skeleton(p) == skeleton(t_label) for p in parts):
                return target, "Markenname in fremder Domain"
        # brand embedded in a foreign domain, e.g. paypal.com.secure-login.ru
        sub = domain[: -len(dom_org)].rstrip(".")
        if sub and len(t_label) >= 4:
            sub_labels = sub.split(".")
            if t_label in sub_labels or t_org in sub:
                return target, "Markenname als Subdomain"
    return None


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    cfg = ctx.config.checks
    own = list(cfg.protected_domains)
    brands = list(cfg.known_brand_domains or DEFAULT_BRANDS)

    candidates = [("Absender", msg.from_domain)]
    candidates += [("Reply-To", domain_of(r)) for r in msg.reply_to]
    for label, dom in candidates:
        hit = compare(dom, own, brand_parts=False)
        if hit:
            res.add(6.0, f"{label}-Domain {dom} ähnelt eigener Domain {hit[0]} ({hit[1]})", TAG_PHISHING)
            return res
        hit = compare(dom, brands)
        if hit:
            res.add(5.0, f"{label}-Domain {dom} ähnelt {hit[0]} ({hit[1]})", TAG_PHISHING)
            return res

    seen = set()
    for link in msg.links:
        host = link.host
        if not host or host in seen:
            continue
        seen.add(host)
        hit = compare(host, own + brands)
        if hit:
            res.add(3.0, f"Link-Ziel {host} ähnelt {hit[0]} ({hit[1]})", TAG_PHISHING)
            break
    return res
