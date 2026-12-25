"""Batched UID FETCH: several messages per round trip, and the old one-message path whenever the
server's answer to a batch cannot be trusted. Offline, against fake servers that misbehave."""
import imaplib

import pytest

from homestead_gate import mailbox
from test_mailbox import NOW, PASSWORD, FakeIMAP, _offline, config, fresh, inbox, msg  # noqa: F401  (_offline: autouse)

PW = "abcdefghijklmnop"


def mail(n, first=1):
    return {u: msg(u, subject=f"subject {u}", body=f"body of {u}") for u in range(first, first + n)}


def is_set(s):
    return "," in s


def synced(tmp_path, server, **cfg):
    data = fresh(tmp_path)
    r = mailbox.sync(data, config(**cfg), PASSWORD, connect=server, now=NOW)
    return data, r


def right_bodies(entries):
    """Every entry carries the body of its own UID: nothing was attributed to the wrong message."""
    for m in entries:
        uid = m["id"].rsplit("-", 1)[1]
        assert m["subject"] == f"subject {uid}" and f"body of {uid}" in m["body"], m["id"]
    return True


def test_messages_come_in_batches_and_the_inbox_is_what_one_at_a_time_gives(tmp_path, monkeypatch):
    server = FakeIMAP(mail(60), password=PW)
    data, r = synced(tmp_path / "batched", server)
    assert [len(s.split(",")) for s in server.fetch_sets] == [25, 25]          # 50 messages, 2 round trips
    assert len(r.new) == 50 and r.not_fetched == 10 and right_bodies(r.new)
    monkeypatch.setattr(mailbox, "FETCH_BATCH", 1)                             # the path before batching
    single = FakeIMAP(mail(60), password=PW)
    data1, r1 = synced(tmp_path / "single", single)
    assert len(single.fetch_sets) == 50 and not any(map(is_set, single.fetch_sets))
    assert inbox(data1) == inbox(data) and r1.new == r.new
    assert (mailbox.load_state(data1) | {"last_sync": ""}) == (mailbox.load_state(data) | {"last_sync": ""})


def test_one_message_is_fetched_exactly_as_before(tmp_path):
    server = FakeIMAP(mail(1), password=PW)
    _, r = synced(tmp_path, server)
    assert server.fetch_sets == ["1"] and server.fetches == [f"(BODY.PEEK[]<0.{mailbox.FETCH_BYTES}>)"]
    assert len(r.new) == 1


class NoSets(FakeIMAP):
    """A server without the batched form: NO (or BAD, which imaplib raises) to any sequence set."""
    bad = False

    def uid(self, command, *args):
        if command == "FETCH" and is_set(args[0]):
            self.fetch_sets.append(args[0])
            if self.bad:
                raise imaplib.IMAP4.error("UID command error: BAD [b'Could not parse command']")
            return "NO", [b"sequence sets are not supported"]
        return super().uid(command, *args)


@pytest.mark.parametrize("bad", [False, True])
def test_a_server_without_the_batched_form_gets_the_old_path(tmp_path, bad):
    server = NoSets(mail(40), password=PW)
    server.bad = bad
    data, r = synced(tmp_path, server)
    assert len(r.new) == 40 and right_bodies(r.new)
    assert sum(map(is_set, server.fetch_sets)) == 1                # asked once, refused, never asked again
    assert [s for s in server.fetch_sets if not is_set(s)] == [str(u) for u in range(1, 41)]
    assert [m["id"] for m in inbox(data)] == [f"imap-777-{u}" for u in range(1, 41)]


class Shuffled(FakeIMAP):
    """Answers a batch newest first, with the UID after the literal (RFC 3501 allows any order of items)
    and an unsolicited FLAGS list whose keywords read `UID 1`."""
    def answer(self, uids):
        out = []
        for n, uid in enumerate(reversed(uids), 1):
            raw = self.messages.get(uid)
            if raw is not None:
                out += [(f"{n} (FLAGS (\\Seen UID 1) BODY[]<0> {{{len(raw)}}}".encode(), raw),
                        f" UID {uid})".encode()]
        return out


def test_an_out_of_order_batch_is_matched_by_uid_not_by_position(tmp_path):
    server = Shuffled(mail(30), password=PW)
    data, r = synced(tmp_path, server)
    assert len(r.new) == 30 and right_bodies(r.new)
    assert [m["id"] for m in inbox(data)] == [f"imap-777-{u}" for u in range(1, 31)]    # still oldest first
    assert [len(s.split(",")) for s in server.fetch_sets] == [25, 5]                    # no fallback needed


class Partial(FakeIMAP):
    """Leaves every third message out of a batch's answer; uid 5 is really gone."""
    def answer(self, uids):
        if len(uids) > 1:
            uids = [u for u in uids if u % 3]
        return super().answer([u for u in uids if u != 5])


def test_a_partial_batch_is_completed_one_message_at_a_time(tmp_path):
    server = Partial(mail(20), password=PW)
    data, r = synced(tmp_path, server)
    assert [m["id"] for m in r.new] == [f"imap-777-{u}" for u in range(1, 21) if u != 5]
    assert right_bodies(r.new)
    assert server.fetch_sets == ["1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20",
                                 "3", "5", "6", "9", "12", "15", "18"]
    assert mailbox.load_state(data)["last_uid"] == 20


class Unattributable(FakeIMAP):
    """Batch answers that cannot be tied to the UIDs asked for."""
    mode = "no-uid"

    def answer(self, uids):
        if len(uids) == 1:
            return super().answer(uids)
        out = []
        for n, uid in enumerate(uids, 1):
            raw = self.messages[uid]
            said = {"no-uid": "", "wrong-uid": f"UID {uid + 1000} ", "same-uid": f"UID {uids[0]} ",
                    "two-uids": f"UID {uid} UID {uids[0]} "}[self.mode]
            # the literals are handed out one off: trusting position would give every message the wrong body
            out += [(f"{n} ({said}BODY[]<0> {{0}}".encode(), self.messages[uids[n % len(uids)]]), b")"]
            assert raw
        return out


@pytest.mark.parametrize("mode", ["no-uid", "wrong-uid", "same-uid", "two-uids"])
def test_a_batch_that_cannot_be_attributed_is_thrown_away_whole(tmp_path, mode):
    server = Unattributable(mail(30), password=PW)
    server.mode = mode
    data, r = synced(tmp_path, server)
    assert len(r.new) == 30 and right_bodies(r.new)                 # nothing from the bad batch was used
    assert sum(map(is_set, server.fetch_sets)) == 1 and len(server.fetch_sets) == 31


class Drops(FakeIMAP):
    """The connection dies during the second batch."""
    def uid(self, command, *args):
        if command == "FETCH" and len(self.fetch_sets) == 1:
            self.fetch_sets.append(args[0])
            raise imaplib.IMAP4.abort("socket error: EOF")
        return super().uid(command, *args)


def test_a_connection_dropped_mid_batch_writes_nothing_and_the_next_sync_gets_it_all(tmp_path):
    data = fresh(tmp_path)
    before = (data / "inbox.json").read_bytes()
    server = Drops(mail(40), password=PW)
    with pytest.raises(mailbox.MailboxError) as e:
        mailbox.sync(data, config(), PASSWORD, connect=server, now=NOW)
    assert e.value.kind == "network" and "lost the connection" in str(e.value)
    assert len(server.fetch_sets) == 2                              # no retry on a dead connection
    assert (data / "inbox.json").read_bytes() == before and mailbox.load_state(data) == {}
    assert server.log[-1] == ("logout",)
    healthy = FakeIMAP(mail(40), password=PW)
    r = mailbox.sync(data, config(), PASSWORD, connect=healthy, now=NOW)
    assert len(r.new) == 40 and r.duplicates == 0 and right_bodies(r.new)
    assert [m["id"] for m in inbox(data)][-40:] == [f"imap-777-{u}" for u in range(1, 41)]


def test_a_resync_batches_only_the_new_mail(tmp_path):
    server = FakeIMAP(mail(10), password=PW)
    data, _ = synced(tmp_path, server)
    server.fetch_sets.clear()
    server.messages.update(mail(3, first=11))
    r = mailbox.sync(data, config(), PASSWORD, connect=server, now=NOW)
    assert server.fetch_sets == ["11,12,13"] and [m["id"] for m in r.new] == [f"imap-777-{u}" for u in (11, 12, 13)]
    (data / mailbox.STATE_FILE).unlink()                            # lost state: all 13 are seen, none fetched
    server.fetch_sets.clear()
    r = mailbox.sync(data, config(), PASSWORD, connect=server, now=NOW)
    assert r.new == [] and r.duplicates == 13 and server.fetch_sets == []


def test_a_batch_never_asks_for_more_than_the_cap_and_stays_read_only(tmp_path):
    server = FakeIMAP(mail(120), password=PW)
    _, r = synced(tmp_path, server, max_messages=120)
    assert len(r.new) == 120 and max(len(s.split(",")) for s in server.fetch_sets) == mailbox.FETCH_BATCH
    assert all(f == f"(BODY.PEEK[]<0.{mailbox.FETCH_BYTES}> UID)" for f in server.fetches)


@pytest.mark.parametrize("text,uid", [
    (b"1 (UID 7 BODY[]<0> {12}", 7),
    (b" UID 7)", 7),
    (b"3 (FLAGS (\\Seen) UID 7 BODY[]<0> {12}", 7),
    (b"3 (FLAGS (\\Seen UID 9) UID 7 BODY[]<0> {12}", 7),          # a keyword named UID is not the UID
    (b"3 (FLAGS (\\Seen UID 9) BODY[]<0> {12}", None),
    (b"3 (UID 7 UID 8 BODY[]<0> {12}", None),                       # two: not trusted
    (b"3 (X-GM-MSGUID 7 BODY[]<0> {12}", None),
    (b"3 (UID 7x BODY[]<0> {12}", None),
    (b")", None),
    (None, None),
])
def test_the_uid_is_read_only_from_the_top_level_of_the_response(text, uid):
    assert mailbox._response_uid(text) == uid
