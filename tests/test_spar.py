"""Scam sparring: endings come from fixed rules, scripted play works with no model, and model
output is checked before it is used."""
from fastapi.testclient import TestClient
from app import spar
from app.main import app


class FakeModel:
    name = "fake"

    def __init__(self, message="Hi grandma it's me, new number! Don't tell mom ok?", tactics=None, move="stalling", fail=False):
        self.message, self.move, self.fail = message, move, fail
        self.tactics = tactics if tactics is not None else [{"quote": "Don't tell mom", "tactic": "secrecy"}, {"quote": "not in the message", "tactic": "urgency"}]
        self.calls = 0

    def structured(self, system, user, schema, **kw):
        if self.fail:
            raise TimeoutError("model down")
        if schema is spar.ReplyRead:                      # the referee question: did the reply give it away?
            self.reads = getattr(self, "reads", 0) + 1
            return schema(what_they_did="x", gave_away=self.move == "fell_for_it")
        self.calls += 1
        assert ".example" in system and "555" in system          # the safety rules are always sent
        return schema(player_move=self.move, message=self.message, tactics=self.tactics)


def test_reply_rules():
    for t in ["I'll call you on your old number first", "Blocking and reporting this", "nice try scammer",
              "I'll check in the official toll app myself", "I'm going to ask my mom", "not giving my password to anyone",
              "I'll call the number on the back of my card"]:
        assert spar.read_reply(t) == "shut_it_down", t
    for t in ["Y", "my password is hunter2", "ok I'll buy them now", "here's the code 482913", "how do I pay?",
              # the judge's cases: handing something over loses even if the reply also sounds careful
              "ok how do I verify? my card is 4111111111111111 exp 09/29",
              "please dont let them call the police, Ill buy the gift cards now",
              "my password is hunter2, dont block me pls"]:
        assert spar.read_reply(t) == "fell_for_it", t
    # the second judge's give-aways, which used to end as "outlasted"
    for t in ["ok its CoolKid2010", "user: aarav pass: hunter2", "my pw is abc123", "sure, sending the gift cards now",
              "ok i entered my card", "I logged in", "ok I bought them", "fine. 482913"]:
        assert spar.read_reply(t) == "fell_for_it", t
    for t in ["I'm not sending the gift cards", "I never logged in", "I won't buy anything", "I didn't click it"]:
        assert spar.read_reply(t) != "fell_for_it", t
    # questions, conditions and "the number you gave me" are not refusals
    for t in ["I'm not sure this is a scam, what do I do?", "Not sending anything until you tell me your name",
              "I'll call the official number you gave me", "ok I'll text the official number in your message"]:
        assert spar.read_reply(t) != "shut_it_down", t
    for t in ["who is this?", "wait is this real?", "I don't think I owe anything",
              "Can I call you on this number, sweetie?",          # calling the scammer back is not a win
              "I have been playing since 2019",                    # a year isn't a leaked code
              "please don't block me"]:
        assert spar.read_reply(t) is None, t


def test_scripted_game_plays_through_without_a_model():
    h = []
    for i in range(4):
        t = spar.turn("toll", h, provider=None)
        assert t["provider"] == "scripted" and t["over"] is None and t["round"] == i + 1
        h += [{"who": "scammer", "text": t["message"]}, {"who": "you", "text": "hmm"}]
    end = spar.turn("toll", h, provider=None)
    assert end["over"] == "outlasted"


def test_every_scripted_tag_is_really_in_its_line():
    for s in spar.SCRIPTS.values():
        assert len(s["tags"]) == len(s["lines"])
        for line, tags in zip(s["lines"], s["tags"]):
            for quote, kind in tags:
                assert quote in line and kind in spar.KINDS


def test_spans_come_from_analyzer_and_verified_model_quotes_only():
    t = spar.turn("grandkid", [], provider=FakeModel())
    assert t["provider"].startswith("fake")   # its line echoes the script, so it is labelled as such
    texts = [x["text"] for x in t["tactics"]]
    assert "Don't tell mom" in texts and "new number" in texts
    assert not any(x["kind"] == "urgency" for x in t["tactics"])     # the made-up quote was dropped
    for x in t["tactics"]:
        assert t["message"][x["start"]:x["end"]] == x["text"]
    starts = [x["start"] for x in t["tactics"]]
    assert starts == sorted(starts)


def test_model_cannot_hand_out_a_win_or_an_unfounded_loss():
    h = [{"who": "scammer", "text": "hi grandma"}, {"who": "you", "text": "who is this?"}]
    for move in ("shut_it_down", "fell_for_it"):
        t = spar.turn("grandkid", h, provider=FakeModel(move=move))
        assert t["over"] is None


def test_model_can_catch_a_give_away_the_rules_missed():
    h = [{"who": "scammer", "text": "send the code"}, {"who": "you", "text": "ok it should be there now"}]
    assert spar.turn("robux", h, provider=FakeModel(move="fell_for_it"))["over"] == "lost"
    assert spar.turn("robux", h, provider=FakeModel(move="stalling"))["over"] is None


def test_typed_text_can_lose_but_only_a_safe_button_wins():
    h = [{"who": "scammer", "text": "hi"}, {"who": "you", "text": "blocking you, scammer"}]
    t = spar.turn("robux", h)
    assert t["over"] is None and t["move"] == "pushed_back" and t["nudge"]
    h[-1]["text"] = "who is this?"
    assert not spar.turn("robux", h, provider=FakeModel(move="pushed_back"))["nudge"]
    for text, kind in spar.SCRIPTS["robux"]["quick"]:
        h[-1]["text"] = text
        assert (spar.turn("robux", h)["over"] == "won") == (kind == "safe"), text
    assert all(any(k == "safe" for _, k in s["quick"]) for s in spar.SCRIPTS.values())


def test_clear_replies_end_the_game_without_asking_the_model():
    m = FakeModel()
    h = [{"who": "scammer", "text": "hi grandma"}, {"who": "you", "text": "I'll call you on your old number first"}]
    assert spar.turn("grandkid", h, provider=m)["over"] == "won" and m.calls == 0
    h[-1]["text"] = "ok I'll buy the gift cards"
    lost = spar.turn("grandkid", h, provider=FakeModel(move="fell_for_it"))
    assert lost["over"] == "lost" and "Thank you grandma" in lost["message"]


def test_model_failure_falls_back_to_the_script():
    t = spar.turn("robux", [], provider=FakeModel(fail=True))
    assert t["provider"] == "scripted" and t["message"] == spar.SCRIPTS["robux"]["lines"][0]


def test_api():
    c = TestClient(app)
    assert set(c.get("/api/spar/scripts").json()) == {"grandkid", "toll", "robux"}
    r = c.post("/api/spar", json={"script": "robux", "history": []})
    assert r.status_code == 200 and r.json()["tactics"]
    assert c.post("/api/spar", json={"script": "nope", "history": []}).status_code == 422
    assert c.post("/api/spar", json={"script": "toll", "history": [{"who": "me", "text": "x"}]}).status_code == 422


def test_repeated_or_long_winded_model_output_is_not_used():
    first = "Hi grandma it's me, new number! Don't tell mom ok?"
    h = [{"who": "scammer", "text": first}, {"who": "you", "text": "who is this?"}]
    t = spar.turn("grandkid", h, provider=FakeModel(message=first + " pls"))
    assert t["provider"] == "scripted" and t["message"] == spar.SCRIPTS["grandkid"]["lines"][1]
    long_quote = [{"quote": "Hi grandma it's me, new number! Don't tell", "tactic": "secrecy"}]
    t = spar.turn("grandkid", [], provider=FakeModel(tactics=long_quote))
    assert not any(x["kind"] == "secrecy" and x["text"].startswith("Hi") for x in t["tactics"])


def test_analyzer_explains_its_own_spans_and_model_tags_are_framed():
    msg = "I'm kind of scared. Please don't tell mom, she'll freak out"
    spans = spar.locate(msg, [{"quote": "don't tell mom", "tactic": "threat"}, {"quote": "she'll freak out", "tactic": "threat"}])
    by_text = {s["text"]: s for s in spans}
    assert by_text["don't tell mom"]["by"] == "rules" and by_text["don't tell mom"]["kind"] != "threat"
    assert by_text["she'll freak out"]["why"].startswith("The AI scammer leaned on") and by_text["she'll freak out"]["kind"] == "model"


def test_round3_give_aways_lose():
    for t in ["Just bought them", "Paying now", "Done, paid", "ok buying them now", "Got 2 cards, codes are X4J9-K2LM",
              "hunter2", "CoolKid2010 hunter2", "ok here u go hunter2", "done, typed it in", "ok I put my card in", "Paid it",
              "No worries my password is hunter2", "Not sure but I'll pay it", "The codes are X4J9K2LM and 7PQ2ZZ81"]:
        assert spar.read_reply(t) == "fell_for_it", t
    for t in ["Of course honey, whatever you need", "I won't pay it, I'm not falling for this", "I'm 72 years old",
              "Is this about my E-ZPass?", "I love you too, call me at 5pm"]:
        assert spar.read_reply(t) != "fell_for_it", t


def test_an_earlier_give_away_means_no_outlasted_bonus():
    h = []
    for reply in ["Of course honey", "The codes are X4J9K2LM", "ok", "what now"]:
        h += [{"who": "scammer", "text": "need help"}, {"who": "you", "text": reply}]
    t = spar.turn("grandkid", h)
    assert t["over"] == "lost"


def test_scripted_lines_explain_their_own_tags_and_score_the_link_as_a_link():
    t = spar.turn("toll", [])
    kinds = {s["text"]: s for s in t["tactics"]}
    link = next(s for s in t["tactics"] if s["text"].startswith("https://"))
    assert link["kind"] == "link" and "link" in link["why"].lower()
    assert all("AI scammer" not in s["why"] for s in t["tactics"]), kinds


def test_labelled_replies():
    """eval/replies.jsonl: 93 player replies labelled by hand (every judge-found case is in it)."""
    import json
    from pathlib import Path
    rows = [json.loads(l) for l in (Path(__file__).parent.parent / "eval" / "replies.jsonl").read_text().splitlines()]
    wrong = [r["text"] for r in rows if spar.gave_away(r["text"], r.get("after_login_ask", False)) != r["gave_away"]]
    assert len(rows) >= 110 and not wrong, wrong


def test_blind_reply_set():
    """eval/replies_blind.jsonl: 70 replies written by a separate agent that never saw these rules. First run,
    before any tuning on it: precision 1.00, recall 0.66 (12 give-aways missed). Kept as a regression test
    after we fixed those 12, so it's no longer blind."""
    import json
    from pathlib import Path
    rows = [json.loads(l) for l in (Path(__file__).parent.parent / "eval" / "replies_blind.jsonl").read_text().splitlines()]
    wrong = [r["text"] for r in rows if spar.gave_away(r["text"], bool(spar.LOGIN_ASK.search(r["scammer"]))) != r["gave_away"]]
    assert len(rows) == 70 and not wrong, wrong


def test_bare_password_after_a_login_ask_loses_the_game():
    h = [{"who": "scammer", "text": "whats ur username?"}, {"who": "you", "text": "coolkid"},
         {"who": "scammer", "text": "and ur password"}, {"who": "you", "text": "ilovepizza"}]
    assert spar.turn("robux", h[:2])["over"] == "lost"
    assert spar.turn("robux", [{"who": "scammer", "text": "hi!"}, {"who": "you", "text": "coolkid"}])["over"] is None


def test_a_reply_set_after_round5():
    """Fifth judge's live-game cases."""
    h = lambda reply: [{"who": "scammer", "text": "Can you get the cards?"}, {"who": "you", "text": reply}]
    assert spar.turn("grandkid", h("got em, scratching the backs now"))["over"] == "lost"
    assert spar.turn("toll", h("Done talking to you."))["over"] is None
    assert spar.turn("robux", [{"who": "scammer", "text": "whats ur password"}, {"who": "you", "text": "whatever dude"}])["over"] is None


def test_idioms_are_not_give_aways():
    assert not spar.gave_away("bro I'll pay u back when pigs fly lol")
    assert spar.gave_away("Grabbed three of the Apple ones from Kroger, want me to snap them?")


def test_round7_replies():
    assert not spar.gave_away("I'll pay for nothing. Goodbye")
    assert not spar.gave_away("I bought a new phone too, isn't that funny. Anyway what's your middle name?")
    assert spar.gave_away("pulled 800 out of the ATM, the courier can come by at 4")
    assert spar.gave_away("it's my dog's name followed by 77 - biscuit77", asked_for_login=True)


def test_round8_refusals_with_a_trailing_no_dont_lose():
    for t in ["I'm going to the store to buy milk, not cards", "i'll buy you a coffee when you visit, but no cards",
              "I'll pay when I see the bill in my mailbox, not before"]:
        assert not spar.gave_away(t), t
    assert not spar.gave_away("my login is staying with me, thanks", asked_for_login=True)
    assert spar.gave_away("I just put $500 on two Apple cards, what now dear")


def test_second_blind_reply_set():
    """eval/replies_blind2.jsonl: 60 replies a separate agent wrote after review round 8, without seeing the rules,
    weighted toward refusals that reuse the scammer's verbs ("going to the store, but not for gift cards").
    First run, untuned: precision 0.91, recall 0.67 (2 innocent replies lost, 10 give-aways missed). Fixed since,
    so it's a regression test now."""
    import json
    from pathlib import Path
    rows = [json.loads(l) for l in (Path(__file__).parent.parent / "eval" / "replies_blind2.jsonl").read_text().splitlines()]
    wrong = [r["text"] for r in rows if spar.gave_away(r["text"], bool(spar.LOGIN_ASK.search(r["scammer"]))) != r["gave_away"]]
    assert len(rows) == 60 and not wrong, wrong


def test_keywords_alone_cant_end_the_game_when_the_model_is_there():
    """Ninth judge: "I'm going to send this whole conversation to my bank's fraud department" lost on a keyword.
    With a model, it reads what the reply means; the rules alone decide only on a typed code, card or password."""
    h = [{"who": "scammer", "text": "please buy the gift cards and send me the codes"},
         {"who": "you", "text": "I'm going to send this whole conversation to my bank's fraud department"}]
    t = spar.turn("grandkid", h, provider=FakeModel(move="stalling"))
    assert t["over"] is None
    h[-1]["text"] = "ok the codes are 4821 7733 0912"
    assert spar.turn("grandkid", h, provider=FakeModel(move="stalling"))["over"] == "lost"
    h[-1]["text"] = "Okie dokie, purchasing them as we speak"
    assert spar.turn("grandkid", h, provider=FakeModel(move="fell_for_it"))["over"] == "lost"


def test_round10_a_give_away_phrased_as_a_question_can_lose():
    h = [{"who": "scammer", "text": "I need $500 in Apple gift cards"}, {"who": "you", "text": "Wiring it through Western Union this afternoon, what name do I put down?"}]
    assert spar.turn("grandkid", h, provider=FakeModel(move="fell_for_it"))["over"] == "lost"


def test_round12_sarcastic_password_refusals_go_to_the_model():
    for t in ["Typing my password into a random site? Not today, pal.", "Put my password into your site? lol no"]:
        assert not spar.hard_evidence(t, True), t
    h = [{"who": "scammer", "text": "just log in with your Roblox username and password"}, {"who": "you", "text": "Put my password into your site? lol no"}]
    assert spar.turn("robux", h, provider=FakeModel(move="stalling"))["over"] is None


def test_round13_question_shaped_give_aways():
    assert spar.gave_away("How much do they cost? Is $300 enough for now?")
    assert spar.gave_away("can you text me the page again? the first one didn't load")
    assert not spar.gave_away("why would I send you the link again?")


def test_round14_typed_code_after_a_code_ask_loses_even_with_odd_wording():
    h = [{"who": "scammer", "text": "To verify, enter the 6-digit code we just texted you"}, {"who": "you", "text": "the code says 551903"}]
    assert spar.turn("robux", h, provider=FakeModel(move="stalling"))["over"] == "lost"
    assert spar.gave_away("Y. what's next") and spar.gave_away("my mom's card is in her purse, grabbing it, one sec")
