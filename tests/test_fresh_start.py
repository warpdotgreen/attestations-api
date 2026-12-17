"""Fresh-start behaviour: an empty data.db must work and continue the period numbering.

Run inside the image (see AGENTS.md), from a scratch working directory that holds config.json.
"""
import os

os.environ["FIRST_CHALLENGE_WEEK"] = "133"

import main  # noqa: E402  (creates data.db in the working directory)
from fastapi.testclient import TestClient  # noqa: E402

CHALLENGE = "11" * 32


def fake_period_challenge():
    return CHALLENGE, "See block #1"


main.get_period_challenge = fake_period_challenge
client = TestClient(main.app)
N = len(main.config["xch_cold_keys"])


def test_config_lists_are_parallel():
    assert N == len(main.config["evm_cold_addresses"]) == 7


def test_empty_db_opens_first_period():
    r = client.get("/challenge")
    assert r.status_code == 200
    assert r.json()["week"] == 133
    assert r.json()["challenge"] == CHALLENGE


def test_overview_tolerates_missing_earlier_periods():
    r = client.get("/overview")
    assert r.status_code == 200
    infos = r.json()["week_infos"]
    assert len(infos) == 7
    assert infos[0]["week_name"] == "Weeks #133-136"
    assert infos[0]["challenge_info"]["week"] == 133
    assert all(i["challenge_info"] is None and i["attestations"] == [] for i in infos[1:])
    assert len(r.json()["xch_pubkeys"]) == N


def test_notifications_cover_each_validator():
    r = client.get("/notifications")
    assert r.status_code == 200
    assert sorted(r.json(), key=int) == [str(i) for i in range(N)]


def test_index_past_the_set_is_rejected():
    r = client.post("/attestation", json={"chain_type": "chia", "attestation": f"{N}-" + "00" * 96})
    assert r.status_code == 400
