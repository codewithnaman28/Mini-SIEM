from mini_siem.analyzer import analyze_logs


def test_bruteforce_alert_detected():
    lines = [
        "May 10 10:00:01 localhost sshd[1]: Failed password for invalid user admin from 8.8.8.8 port 1 ssh2",
        "May 10 10:00:31 localhost sshd[2]: Failed password for invalid user admin from 8.8.8.8 port 2 ssh2",
        "May 10 10:01:01 localhost sshd[3]: Failed password for invalid user admin from 8.8.8.8 port 3 ssh2",
        "May 10 10:01:31 localhost sshd[4]: Failed password for invalid user admin from 8.8.8.8 port 4 ssh2",
        "May 10 10:02:01 localhost sshd[5]: Failed password for invalid user admin from 8.8.8.8 port 5 ssh2",
    ]

    report = analyze_logs(lines, enrich_geo=False)

    assert report["total_events"] == 5
    assert any(alert["type"] == "brute_force" for alert in report["alerts"])


def test_suspicious_ip_alert_detected():
    lines = [
        f"May 10 10:07:{str(i).zfill(2)} localhost nginx[22{i}]: GET /wp-login.php from 5.5.5.5"
        for i in range(16)
    ]

    report = analyze_logs(lines, enrich_geo=False)

    assert report["unique_ips"] == 1
    assert any(alert["type"] == "suspicious_ip" for alert in report["alerts"])


def test_invalid_timestamps_do_not_crash_analyzer():
    lines = [
        "Mxx 10 10:00:01 localhost sshd[1]: Failed password for invalid user admin from 9.9.9.9 port 1 ssh2",
        "Mxx 10 10:00:31 localhost sshd[2]: Failed password for invalid user admin from 9.9.9.9 port 2 ssh2",
        "Mxx 10 10:01:01 localhost sshd[3]: Failed password for invalid user admin from 9.9.9.9 port 3 ssh2",
        "Mxx 10 10:01:31 localhost sshd[4]: Failed password for invalid user admin from 9.9.9.9 port 4 ssh2",
        "Mxx 10 10:02:01 localhost sshd[5]: Failed password for invalid user admin from 9.9.9.9 port 5 ssh2",
    ]

    report = analyze_logs(lines, enrich_geo=False)

    assert report["total_events"] == 5
    assert report["alerts"] == []
