"""Relay mode (MX): Postfix accepts mail for whole domains, mailguard filters it as a milter
and delivers it via SMTP or straight into IMAP mailboxes.

Modules:
    milter      pure-Python milter protocol (Postfix <-> mailguard)
    filter      evaluation of one SMTP transaction, per-domain decision, headers
    quarantine  storage, release (re-injection into Postfix), cleanup
    report      periodic quarantine report by e-mail
    lmtp        LMTP server: delivery into IMAP mailboxes (IMAP APPEND)
    postfix     renders and applies the Postfix configuration (root)
    service     ``mailguard relay run``: milter + LMTP + scheduler
    sign        HMAC for the X-Mailguard-Verdict header
"""
