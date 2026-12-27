from scripts.simulate_detections import run_detections


def test_all_six_rules_trigger():
    alerts = run_detections()
    mitre_ids = {a["mitre"] for a in alerts}
    assert mitre_ids == {"T1110.001", "T1059.001", "T1136.001", "T1098", "T1571", "T1021.001"}


def test_benign_events_filtered_out():
    alerts = run_detections()
    # Benign typo login on WIN-WS05 and benign Get-Date on WIN-WS02 must NOT trigger
    hosts = [a["host"] for a in alerts]
    assert "WIN-WS05" not in hosts
    assert "WIN-WS02.corp.local" not in hosts
