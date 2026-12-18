"""Verify rule ordering synthetically; never alter host firewall."""
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify(tmp_path, *, forward="-A FORWARD -j DOCKER-USER", user="-A DOCKER-USER -j GUARD", drop="-A GUARD -s 172.30.101.0/24 -j DROP"):
    (tmp_path / "FORWARD").write_text(forward + "\n")
    (tmp_path / "DOCKER-USER").write_text(user + "\n")
    (tmp_path / "GUARD").write_text(
        "-A GUARD -s 172.30.101.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n"
        + drop + "\n-A GUARD -j RETURN\n"
    )
    return subprocess.run(
        ["bash", "-c", 'source "$1"; fake_iptables() { cat "$RULES/$2"; }; verify_family fake_iptables GUARD 172.30.101.0/24',
         "test", str(ROOT / "scripts" / "egress_guard.sh")],
        env={**os.environ, "RULES": str(tmp_path)}, capture_output=True, check=False,
    ).returncode


def test_verifier_accepts_complete_rule_set(tmp_path):
    assert verify(tmp_path) == 0


def test_verifier_rejects_missing_drop_and_bypass(tmp_path):
    assert verify(tmp_path, drop="-A GUARD -s 172.30.101.0/24 -j RETURN") != 0
    assert verify(tmp_path, user="-A DOCKER-USER -j RETURN\n-A DOCKER-USER -j GUARD") != 0
    assert verify(tmp_path, forward="-A FORWARD -j ACCEPT\n-A FORWARD -j DOCKER-USER") != 0
