"""v2 analyzer: script families, new tactics, look-alike fixes and false-positive fixes."""
from app.analyzers import analyze, inspect_url, match_script

TOLL = ("E-ZPass Final Notice: You have an unpaid toll balance of $4.35. To avoid a late fee of $50 and "
        "suspension of your license, pay within 12 hours: https://ezpass-tollservice.icu/pay "
        "(Reply Y, then reopen this message to activate the link)")


def kinds(t):
    return {f["kind"] for f in analyze(t)["findings"]}


def test_toll_screenshot_text_is_high_and_named():
    a = analyze(TOLL)
    assert a["level"] == "high"
    assert {"toll", "fee", "reply_trick", "link"} <= kinds(TOLL)
    assert a["script"]["name"] == "Unpaid toll text"


def test_reply_y_trick_is_caught():
    assert "reply_trick" in kinds("Reply Y and reopen this message to activate the link")


def test_script_strength_counts_signature_and_support():
    s = match_script({"family", "payment", "secrecy"})
    assert s["name"] == "Grandparent / new number" and s["strength"] == 3
    assert match_script({"urgency"}) is None


def test_hyphenated_lookalike_domains():
    assert any("misspelling of discord.com" in w for w in inspect_url("https://dlscord-gift.com/nitro"))
    assert any("misspelling of amazon.com" in w for w in inspect_url("amaz0n-billing.com"))


def test_short_brand_lookalikes_dont_fire_on_real_words():
    assert inspect_url("https://stream.com") == []    # not 'steam'
    assert inspect_url("https://upstream.com") == []


def test_kid_with_a_secret_birthday_present_is_fine():
    # v1 flagged this: "don't tell anyone" hit the family script and the secrecy rule
    assert analyze("don't tell anyone but i got you a surprise, keep it a secret from sam ok")["level"] == "low"


def test_real_2fa_and_new_phone_texts_stay_low():
    for t in ["Your Google verification code is 482913. Don't share it with anyone.",
              "Dad, I got a new phone! Same number though, just letting you know the photos might take a while to sync.",
              "Hi grandma! Thanks for the birthday card, I love the sweater. See you at Christmas!"]:
        assert analyze(t)["level"] == "low", t


def test_new_tactics():
    assert "threat" in kinds("A warrant will be issued for your arrest")
    assert "move_chat" in kinds("Add me on WhatsApp to learn more")
    assert "investment" in kinds("Oh wrong number haha, I work in crypto")
    assert "upgrade" in kinds("your account needs to be upgraded to business first")


def test_refund_callback_and_fake_seller_families():
    a = analyze("Amazon: a purchase of iPhone 17 Pro for $1,299 was placed on your account. To cancel, call us at 1-888-555-0199 immediately.")
    assert a["script"]["name"] == "Refund / tech-support callback" and a["level"] == "high"
    b = analyze("PS5 is still available, $150. Send the money first via Zelle and I'll ship it after you pay")
    assert b["script"]["name"] == "Fake seller" and b["level"] != "low"


def test_real_appointment_with_a_phone_number_is_fine():
    assert analyze("Reminder: dental appointment Tue at 10:30 AM. Reply C to confirm or call 555-0123 to reschedule.")["level"] == "low"
