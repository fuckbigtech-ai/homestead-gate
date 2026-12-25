"""seal() remembers which checkpoints' signatures already verified in this process, so that action
N does not redo the cryptography for the N-1 checkpoints before it. What it must not do is skip a check
the old seal made: every case here is run with the memo warm and compared with a seal that starts cold.
Offline; the ledger key is conftest's in-memory store."""
import json
from pathlib import Path

import pytest
from homestead_memory.core import ledger

from homestead_gate import receipts
from homestead_gate.policy import Policy
from test_always_on import _guards  # noqa: F401  (autouse)
from test_gate import ME
from test_receipts import LEDGER_FILE, anchored, keys, rebuild

QUIET = {"log": lambda s: None}


@pytest.fixture(autouse=True)
def _cold_memo():
    receipts._sig_ok.clear()
    yield
    receipts._sig_ok.clear()


@pytest.fixture
def counted(monkeypatch):
    """How often the real signature check ran."""
    real, calls = receipts.check_signatures, []

    def counting(cp):
        calls.append(cp.get("records"))
        return real(cp)
    monkeypatch.setattr(receipts, "check_signatures", counting)
    return calls


def session(tmp_path, actions, per_action=4):
    """A gate session as the ledger sees it: `per_action` keyed records, then the per-action seal."""
    led, k = tmp_path / "l", keys()
    policy = Policy(user_email=ME, anchor_dir=str(tmp_path / "anchors"))
    for i in range(actions):
        act(led, k, i, per_action)
        r = receipts.seal(led, policy=policy, reason="executed", keys=k, run_anchor_command=False, **QUIET)
        assert r.status == "written", r.problems
    return led, policy, k


def act(led, k, i, per_action=4):
    for a in ("gate.request", "gate.review", "gate.decision", "gate.executed")[:per_action]:
        receipts.append(k.mac_key, a, target="gate:email", summary=f"email {i}", meta={"request_id": f"r{i}"},
                        vault=led, agent="homestead-gate", session="s1", phase="pre_execution")


def seal_warm_and_cold(led, policy, k):
    """The same seal twice on the same files: with whatever the memo holds, then with none. They must agree."""
    before = {p: p.read_bytes() for p in [led / receipts.CHECKPOINTS_FILE, *anchored(Path(policy.anchor_dir))]}
    warm = receipts.seal(led, policy=policy, keys=k, run_anchor_command=False, **QUIET)
    assert warm.status != "written", "use this on a ledger whose head is already sealed, or is refused"
    receipts._sig_ok.clear()
    cold = receipts.seal(led, policy=policy, keys=k, run_anchor_command=False, **QUIET)
    assert (warm.status, warm.problems) == (cold.status, cold.problems)
    assert before == {p: p.read_bytes() for p in before}
    return warm


def edit_json(path: Path, line: int | None = None, **fields):
    """Change fields of a checkpoint on disk: an anchor file, or line `line` of checkpoints.jsonl."""
    if line is None:
        path.write_text(json.dumps(json.loads(path.read_text()) | fields, sort_keys=True, indent=1) + "\n")
    else:
        rows = path.read_text().splitlines()
        rows[line] = json.dumps(json.loads(rows[line]) | fields, sort_keys=True)
        path.write_text("".join(r + "\n" for r in rows))


# ---- the saving ---------------------------------------------------------------------------

def test_a_seal_verifies_only_the_checkpoints_this_process_has_not_seen(tmp_path, counted):
    led, policy, k = session(tmp_path, 12)
    # each new checkpoint is verified once, when the next seal first reads it back (not once per file,
    # and not again on every later seal): 11 checks for 12 seals, where the old seal made 198
    assert sorted(counted) == [4 * n for n in range(1, 12)]
    counted.clear()
    act(led, k, 99)
    assert receipts.seal(led, policy=policy, keys=k, run_anchor_command=False, **QUIET).status == "written"
    assert counted == [48]
    receipts._sig_ok.clear()                                     # a new process starts cold: everything again
    counted.clear()
    assert receipts.seal(led, policy=policy, keys=k, run_anchor_command=False, **QUIET).status == "unchanged"
    assert sorted(set(counted)) == [4 * n for n in range(1, 14)]


def test_a_large_ledger_seals_and_a_tampered_record_in_it_is_still_refused(tmp_path, counted):
    led, policy, k = session(tmp_path, 120, per_action=4)        # 480 records, 120 checkpoints, 120 anchors
    assert len(ledger.read_all(led)) == 480 and len(anchored(tmp_path / "anchors")) == 120
    assert len(counted) == 119
    assert receipts.verify_anchors(led, tmp_path / "anchors").ok           # the audit path, which has no memo
    assert receipts.verify_macs(ledger.read_all(led), k.mac_key).ok
    f = led / LEDGER_FILE
    lines = f.read_text().splitlines()
    assert '"summary":"email 60"' in lines[241]
    lines[241] = lines[241].replace('"summary":"email 60"', '"summary":"email 61"')
    f.write_text("".join(x + "\n" for x in lines))
    r = seal_warm_and_cold(led, policy, k)
    assert r.status == "refused" and "break" in r.problems[0] and "fails its MAC" in r.problems[1]


# ---- what the memo must not hide ------------------------------------------------------------

def test_a_tampered_ledger_entry_is_refused_with_the_memo_warm(tmp_path):
    led, policy, k = session(tmp_path, 6)
    f = led / LEDGER_FILE
    good = f.read_text()
    f.write_text(good.replace('"summary":"email 2"', '"summary":"email 9"', 1))      # edited in place
    r = seal_warm_and_cold(led, policy, k)
    assert r.status == "refused" and "break" in r.problems[0]
    f.write_text(good)
    assert seal_warm_and_cold(led, policy, k).status == "unchanged"
    f.write_text("".join(x + "\n" for x in good.splitlines()[:-1]))                  # newest record dropped
    r = seal_warm_and_cold(led, policy, k)
    assert r.status == "refused" and any("records removed" in p for p in r.problems)


@pytest.mark.parametrize("edit,drop", [(5, None), (None, 5)])
def test_a_rebuilt_chain_is_refused_with_the_memo_warm(tmp_path, edit, drop):
    led, policy, k = session(tmp_path, 6)
    cps = (led / receipts.CHECKPOINTS_FILE).read_bytes()
    rebuild(led, edit=edit, drop=drop)                           # hashes recomputed; local checkpoints deleted
    (led / receipts.CHECKPOINTS_FILE).write_bytes(cps)           # ...and put back: all of them are memoised
    r = seal_warm_and_cold(led, policy, k)
    assert r.status == "refused"
    assert any("fails its MAC" in p for p in r.problems) and any("the chain was rebuilt" in p for p in r.problems)


@pytest.mark.parametrize("fields", [
    {"ts": "2020-01-01T00:00:00Z"}, {"reviewer_model": "another"}, {"policy_version": "0" * 16},
    {"reason": "watch"}, {"signature": "00" * 64}, {"gate_signature": "00" * 64}, {"signer_pubkey": "11" * 32},
    {"ledger_version": 99}, {"extra": True}, {"signed": 1},
])
def test_a_checkpoint_changed_after_it_verified_is_verified_again(tmp_path, fields, counted):
    led, policy, k = session(tmp_path, 6)
    assert seal_warm_and_cold(led, policy, k).status == "unchanged"
    receipts.seal(led, policy=policy, keys=k, run_anchor_command=False, **QUIET)     # warm again: all six
    counted.clear()
    target = anchored(tmp_path / "anchors")[1]                   # the checkpoint at 8 records
    original = target.read_text()
    edit_json(target, **fields)
    r = seal_warm_and_cold(led, policy, k)
    assert r.status == "refused" and r.problems == [f"does not match an earlier checkpoint ({target}): "
                                                    "signature does not verify"]
    assert counted[0] == 8                                       # the changed one went through the real check
    target.write_text(original)
    assert seal_warm_and_cold(led, policy, k).status == "unchanged"
    edit_json(led / receipts.CHECKPOINTS_FILE, line=1, **fields)                     # the local copy, too
    r = seal_warm_and_cold(led, policy, k)
    assert r.status == "refused" and r.problems == ["does not match an earlier checkpoint (local): "
                                                    "signature does not verify"]


def test_a_number_written_another_way_is_other_content_to_the_memo(tmp_path):
    led, policy, k = session(tmp_path, 3)
    assert seal_warm_and_cold(led, policy, k).status == "unchanged"
    receipts.seal(led, policy=policy, keys=k, run_anchor_command=False, **QUIET)     # warm
    edit_json(led / receipts.CHECKPOINTS_FILE, line=1, records=8.0)      # signed over "…:8", not "…:8.0"
    r = seal_warm_and_cold(led, policy, k)
    assert r.status == "refused" and r.problems == ["does not match an earlier checkpoint (local): "
                                                    "signature does not verify"]


def test_a_checkpoint_moved_to_another_head_is_refused_before_any_signature(tmp_path):
    led, policy, k = session(tmp_path, 6)
    target = anchored(tmp_path / "anchors")[1]
    edit_json(target, head_hash="ab" * 32)
    r = seal_warm_and_cold(led, policy, k)
    assert r.status == "refused" and "the chain was rebuilt" in r.problems[0]
    edit_json(target, head_hash=json.loads((led / receipts.CHECKPOINTS_FILE).read_text().splitlines()[1])["head_hash"],
              records=4000)
    r = seal_warm_and_cold(led, policy, k)
    assert r.status == "refused" and "records removed" in r.problems[0]


def test_a_forged_checkpoint_is_never_remembered(tmp_path, counted):
    led, policy, k = session(tmp_path, 3)
    forged = json.loads(anchored(tmp_path / "anchors")[0].read_text()) | {"reviewer_model": "forged"}
    held = set(receipts._sig_ok)
    for _ in range(3):
        assert receipts._check_signatures_memo(forged) == "signature does not verify"
    assert receipts._sig_ok == held and counted[-3:] == [4, 4, 4]          # checked in full every time
    unsigned = {"records": 4, "head_hash": forged["head_hash"]}            # neither signed nor "signed": false
    assert receipts._check_signatures_memo(unsigned) == receipts.check_signatures(unsigned) != None  # noqa: E711
    assert receipts._sig_ok == held


def test_what_is_not_plain_json_skips_the_memo_and_gets_the_full_check(tmp_path, counted):
    led, policy, k = session(tmp_path, 2)
    good = json.loads(anchored(tmp_path / "anchors")[0].read_text())
    held = set(receipts._sig_ok)
    for odd in ({"nan": float("nan")}, {"obj": object()}, {1: "int key", "a": "str key"}):
        counted.clear()
        cp = good | odd
        assert receipts._check_signatures_memo(cp) == receipts.check_signatures(cp)
        assert len(counted) == 2 and receipts._sig_ok == held


def test_the_memo_is_bounded_and_starting_over_is_safe(tmp_path, monkeypatch, counted):
    monkeypatch.setattr(receipts, "_SIG_OK_MAX", 3)
    led, policy, k = session(tmp_path, 10)
    assert len(receipts._sig_ok) <= 3
    assert seal_warm_and_cold(led, policy, k).status == "unchanged"
    edit_json(anchored(tmp_path / "anchors")[0], reason="watch")
    assert seal_warm_and_cold(led, policy, k).status == "refused"


def test_the_memo_key_tells_apart_everything_json_can_hold():
    def digest(cp):
        return json.dumps(cp, sort_keys=True, allow_nan=False)
    variants = [{"records": 1}, {"records": 1.0}, {"records": "1"}, {"records": True}, {"records": None},
                {"records": [1]}, {"records": {"1": 1}}, {"records": 1, "x": None}, {"records ": 1},
                {"records": 1, "s": "a\u2028b"}, {"records": 1, "s": "a\\u2028b"}, {"records": 1, "s": "é"},
                {"records": 1, "s": "e\u0301"}, {"records": 10 ** 20}, {"records": 1e20}, {"records": -0.0},
                {"records": 0.0}, {"records": 0}]
    assert len({digest(v) for v in variants}) == len(variants)
    assert all(json.loads(digest(v)) == v for v in variants)               # and nothing is lost in it
    assert digest({"a": 1, "b": 2}) == digest({"b": 2, "a": 1})            # key order is not content


def test_for_this_ledger_splits_exactly_as_the_quadratic_version_did(tmp_path):
    def old(root, recs, anchors):
        here = str(root.resolve())
        gid = recs[0].get("hash") if recs else None
        mine = [(p, c) for p, c in anchors if c.get("ledger") == here or (gid and c.get("ledger_id") == gid)]
        return mine, [(p, c) for p, c in anchors if (p, c) not in mine]
    here = str(tmp_path.resolve())
    cps = [{"ledger": here}, {"ledger_id": "g"}, {"ledger": "/elsewhere", "ledger_id": "other"}, {},
           {"ledger": here, "ledger_id": "other"}, {"ledger": "/elsewhere", "ledger_id": "g"}, {"ledger_id": None}]
    anchors = [(Path(f"/a/{i}.json"), dict(c, records=i)) for i, c in enumerate(cps * 3)]
    for recs in ([{"hash": "g"}], [{"hash": "none of them"}], [{}], []):
        assert receipts._for_this_ledger(tmp_path, recs, anchors) == old(tmp_path, recs, anchors)
    mine, other = receipts._for_this_ledger(tmp_path, [{"hash": "g"}], anchors)
    assert [p.name for p, _ in mine + other] != [p.name for p, _ in anchors] and len(mine) + len(other) == 21
