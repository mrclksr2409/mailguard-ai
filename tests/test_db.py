from mailguard.db import MIGRATIONS, Database, backup_database


def test_migrate_idempotent(tmp_path):
    db = Database(str(tmp_path / "a.db"))
    assert db.migrate() == len(MIGRATIONS)
    assert db.migrate() == 0
    assert db.schema_version() == len(MIGRATIONS)
    db.close()


def test_state_and_messages(db):
    assert db.get_state("mb", "INBOX") is None
    db.set_state("mb", "INBOX", 5, 100)
    assert db.get_state("mb", "INBOX") == (5, 100)
    db.record_message(mailbox="mb", folder="INBOX", uidvalidity=5, uid=101, message_id="<x@y>",
                      from_addr="a@b.c", from_domain="b.c", subject="s", score=9.2, verdict="spam",
                      llm_used=False, llm_class=None, llm_conf=None, reasons=["r"],
                      action="flag+move:Spam", dry_run=False)
    assert db.is_processed("mb", "INBOX", 5, 101)
    assert db.last_verdict_for_message_id("mb", "<x@y>") == "spam"
    st = db.stats(7)
    assert st["verdicts"] == {"spam": 1}


def test_lists(db):
    assert db.list_add("allow", "Example.ORG", "cli")
    assert db.list_lookup("x@mail.example.org", "mail.example.org") == ("allow", "example.org")
    # adding to block removes from allow
    db.list_add("block", "example.org", "cli")
    assert db.list_lookup("x@example.org", "example.org") == ("block", "example.org")
    assert [e.value for e in db.list_entries("allow")] == []
    assert db.list_remove("block", "example.org")
    assert db.list_lookup("x@example.org", "example.org") is None


def test_backup(db, tmp_path):
    db.list_add("allow", "a@b.c", "cli")
    dest = tmp_path / "backup.db"
    backup_database(db.path, str(dest))
    other = Database(str(dest))
    assert other.list_entries("allow")[0].value == "a@b.c"
    other.close()
