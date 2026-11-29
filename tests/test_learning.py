from mailguard.checks import CheckContext, run_checks
from mailguard.learning import Learner, tokenize
from mailguard.message import parse_message

from conftest import load_sample

SPAM_TEXTS = [
    "Nur heute 90 Prozent Rabatt auf Potenzmittel, jetzt bestellen und sparen",
    "Gewinnspiel: Sie haben gewonnen, Rabatt Gutschein jetzt einlösen",
    "Krypto Investment verdoppeln Sie Ihr Geld, nur heute Rabatt",
    "Exklusives Angebot Rabatt Casino Bonus jetzt sichern",
]
HAM_TEXTS = [
    "Hallo Max, anbei das Protokoll der Besprechung von gestern",
    "Kannst du mir bitte das Protokoll bis Freitag schicken? Danke",
    "Die Besprechung am Montag verschiebt sich auf 14 Uhr",
    "Anbei die Rechnung für das Projekt, Zahlungsziel 14 Tage, Gruß",
]


def mail(text: str, sender: str = "a@b.example", subject: str = "Info") -> object:
    return parse_message(f"From: {sender}\r\nSubject: {subject}\r\n\r\n{text}\r\n".encode())


def trained(db, config):
    config.learning.bayes_min_messages = 3
    learner = Learner(db, config.learning)
    for t in SPAM_TEXTS:
        learner.train(learner.hash_tokens(tokenize(mail(t))), "spam")
    for t in HAM_TEXTS:
        learner.train(learner.hash_tokens(tokenize(mail(t))), "ham")
    return learner


def test_tokenize():
    toks = tokenize(parse_message(
        b"From: x@shop.example\r\nSubject: Super Rabatt\r\nContent-Type: text/html\r\n\r\n"
        b'<a href="https://track.example/x">Hier</a> klicken'))
    assert "s:rabatt" in toks and "fd:shop.example" in toks and "ld:track.example" in toks
    assert "klicken" in toks


def test_bayes_learns(db, config):
    learner = trained(db, config)
    assert learner.counts() == (4, 4)
    spam = learner.spam_probability(learner.hash_tokens(tokenize(mail("Rabatt nur heute jetzt bestellen"))))
    ham = learner.spam_probability(learner.hash_tokens(tokenize(mail("Protokoll der Besprechung anbei"))))
    assert spam > 0.8 and ham < 0.2, (spam, ham)


def test_bayes_needs_minimum_training(db, config):
    learner = Learner(db, config.learning)  # default minimum 20
    learner.train(learner.hash_tokens(tokenize(mail(SPAM_TEXTS[0]))), "spam")
    assert learner.spam_probability(learner.hash_tokens(tokenize(mail(SPAM_TEXTS[0])))) is None


def test_untrain_and_relabel(db, config):
    learner = trained(db, config)
    h = learner.hash_tokens(tokenize(mail(SPAM_TEXTS[0])))
    learner.untrain(h, "spam")
    assert learner.counts() == (3, 4)


def test_no_readable_words_in_database(db, config):
    trained(db, config)
    dump = "\n".join(db.conn.iterdump()).lower()
    for word in ("rabatt", "protokoll", "besprechung"):
        assert word not in dump


def test_salt_is_stable(db, config):
    a = Learner(db, config.learning).hash_tokens(["wort"])
    b = Learner(db, config.learning).hash_tokens(["wort"])
    assert a == b


def test_bayes_check_scores(db, config, dns):
    learner = trained(db, config)
    ctx = CheckContext(config=config, dns=dns, db=db, learner=learner)
    results = {r.name: r for r in run_checks(mail("Rabatt nur heute, jetzt bestellen und sparen"), ctx)}
    assert results["bayes"].score > 0
    assert "token_hashes" in ctx.state


def test_reputation(db, config, dns):
    learner = Learner(db, config.learning)
    learner._rep_update("x@firma.example", -2.0, is_ham=True)
    score, ham, spam = learner.reputation("x@firma.example")
    assert score == -2.0 and ham == 1
    # unknown sender of the same domain gets half of the domain reputation
    assert learner.reputation("y@firma.example")[0] == -1.0
    # freemail domains are never rated as a whole
    learner._rep_update("x@gmail.com", +2.0, is_ham=False)
    assert learner.reputation("other@gmail.com")[0] == 0
    for _ in range(10):
        learner._rep_update("z@spam.example", +2.0, is_ham=False)
    assert learner.reputation("z@spam.example")[0] == 6.0  # capped


def test_good_reputation_needs_authentication(db, config, dns):
    learner = Learner(db, config.learning)
    for _ in range(3):
        learner._rep_update("service@bank.example", -2.0, is_ham=True)
    ctx = CheckContext(config=config, dns=dns, db=db, learner=learner)
    msg = parse_message(load_sample("dmarc_reject_spoof.eml"))  # forged sender
    results = {r.name: r for r in run_checks(msg, ctx)}
    assert results["reputation"].score == 0
    assert "ignoriert" in results["reputation"].reasons[0]


def test_unattended_suspect_is_not_learned(db, config):
    learner = Learner(db, config.learning)
    learner.remember("mb", "<s@x>", "a@b.example", "suspect", "Verdacht", [1, 2, 3], None)
    learner.confirm(learner.item("mb", "<s@x>"), explicit=False)
    assert learner.item("mb", "<s@x>").state == "done"
    assert learner.counts() == (0, 0)
    learner.remember("mb", "<p@x>", "a@b.example", "spam", "Spam", [1, 2, 3], None)
    learner.confirm(learner.item("mb", "<p@x>"), explicit=False)
    assert learner.counts() == (1, 0)
