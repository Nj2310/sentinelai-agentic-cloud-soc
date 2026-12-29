# def test_basic_assertion():
#     """Verify that Pytest can execute a simple test."""

#     expected_alerts = 0
#     actual_alerts = 0

#     assert actual_alerts == expected_alerts

import csv
import sys
from datetime import datetime, timedelta
from pathlib import Path

# Locate the project folders
PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures"
SRC_DIR = PROJECT_ROOT / "src"

# Allow Python to import the detection engine
sys.path.insert(0, str(SRC_DIR))

from detector import detect_brute_force
from cloudtrail_parser import parse_cloudtrail_logs

def write_login_csv(tmp_path, source_ip, offsets, statuses=None):
    """Generate deterministic synthetic authentication evidence."""

    path = tmp_path / "authentication_test.csv"
    base = datetime(2026, 1, 1, 12, 0, 0)

    if statuses is None:
        statuses = ["failure"] * len(offsets)

    assert len(offsets) == len(statuses)

    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["timestamp", "source_ip", "status"],
        )

        writer.writeheader()

        for offset, status in zip(offsets, statuses):
            writer.writerow({
                "timestamp": (
                    base + timedelta(seconds=offset)
                ).strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": source_ip,
                "status": status,
            })

    return path


def test_benign_login_no_alert(tmp_path):
    """Benign authentication activity must not trigger an alert."""

    test_file = write_login_csv(
        tmp_path,
        "192.0.2.10",
        [0, 30, 60, 90, 120, 150],
        ["success", "success", "failure",
         "success", "success", "success"],
    )

    assert detect_brute_force(
        test_file, save_alerts=False
    ) == set()


def test_malicious_brute_force_detected(tmp_path):
    """Five failed logins within the window trigger detection."""

    test_file = write_login_csv(
        tmp_path,
        "198.51.100.50",
        [0, 60, 120, 180, 240],
    )

    assert detect_brute_force(
        test_file, save_alerts=False
    ) == {"198.51.100.50"}


def test_four_failed_logins_no_alert(tmp_path):
    """Four failed logins must remain below the threshold."""

    test_file = write_login_csv(
        tmp_path,
        "198.51.100.60",
        [0, 60, 120, 180],
    )

    assert detect_brute_force(
        test_file, save_alerts=False
    ) == set()


def test_failed_logins_outside_time_window(tmp_path):
    """Five failures spread over 20 minutes must not trigger."""

    test_file = write_login_csv(
        tmp_path,
        "198.51.100.70",
        [0, 300, 600, 900, 1200],
    )

    assert detect_brute_force(
        test_file, save_alerts=False
    ) == set()


def test_exact_five_minute_boundary(tmp_path):
    """Five failures spanning exactly five minutes trigger detection."""

    test_file = write_login_csv(
        tmp_path,
        "198.51.100.80",
        [0, 60, 120, 180, 300],
    )

    assert detect_brute_force(
        test_file, save_alerts=False
    ) == {"198.51.100.80"}


def test_alert_saving_disabled(monkeypatch):
    """Verify that disabling alert saving prevents file-writing calls."""

    test_file = FIXTURES_DIR / "malicious_login_test.csv"

    save_calls = []

    def fake_save_alert(*args):
        save_calls.append(args)

    monkeypatch.setattr(
        "detector.save_alert",
        fake_save_alert
    )

    detected_ips = detect_brute_force(
        test_file,
        save_alerts=False
    )

    assert detected_ips == {"198.51.100.50"}
    assert save_calls == []

def test_alert_saving_enabled(monkeypatch):
    """Verify that detected attacks trigger the alert writer."""

    test_file = FIXTURES_DIR / "malicious_login_test.csv"

    save_calls = []

    def fake_save_alert(*args):
        save_calls.append(args)

    monkeypatch.setattr(
        "detector.save_alert",
        fake_save_alert
    )

    detected_ips = detect_brute_force(
        test_file,
        save_alerts=True
    )

    assert detected_ips == {"198.51.100.50"}

    assert len(save_calls) == 1

    assert save_calls[0][0] == "198.51.100.50"
    assert save_calls[0][1] == 5

def test_malformed_timestamp_does_not_stop_detection():
    """Verify that invalid timestamps are skipped while valid events are processed."""

    test_file = FIXTURES_DIR / "malformed_login_test.csv"

    detected_ips = detect_brute_force(
        test_file,
        save_alerts=False
    )

    assert detected_ips == {"198.51.100.90"}


def test_missing_source_ip_is_skipped():
    """Verify that events without a source IP do not trigger alerts."""

    test_file = FIXTURES_DIR / "missing_source_ip_test.csv"

    detected_ips = detect_brute_force(
        test_file,
        save_alerts=False
    )

    assert detected_ips == {"198.51.100.100"}


def test_cloudtrail_brute_force_detection():
    """Verify brute-force detection using normalized AWS CloudTrail events."""

    # Load and normalize synthetic CloudTrail logs
    events = parse_cloudtrail_logs()

    # Run the existing detection engine
    detected_ips = detect_brute_force(
        events=events,
        save_alerts=False
    )

    # Verify that the suspicious AWS login source is detected
    assert detected_ips == {"198.51.100.50"}