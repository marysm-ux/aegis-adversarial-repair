import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aegis.cli import main as cli_main
from aegis.red_agent import PoVStatus, RedAgent
from aegis.sandbox import (
    AutoSandbox,
    DockerSandbox,
    SandboxPolicy,
    SubprocessSandbox,
    create_sandbox,
)

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_samples"
POV_TARGETS = SAMPLES_DIR / "pov_targets.py"


def test_docker_sandbox_command_enforces_all_hardening_flags(tmp_path: Path) -> None:
    policy = SandboxPolicy(
        image="aegis-sandbox:test",
        timeout_sec=4.0,
        memory_mb=128,
        cpus=0.25,
        pids_limit=32,
        tmpfs_mb=32,
        user="65534:65534",
    )
    sbx = DockerSandbox(policy=policy)
    cmd = sbx.build_docker_command(tmp_path, container_name="aegis-sbx-deadbeef", has_target=True)

    assert cmd[:4] == ["docker", "run", "--rm", "--name"]
    assert "aegis-sbx-deadbeef" in cmd
    assert "--network" in cmd and cmd[cmd.index("--network") + 1] == "none"
    assert "--read-only" in cmd
    assert "--cap-drop" in cmd and cmd[cmd.index("--cap-drop") + 1] == "ALL"
    assert "--security-opt" in cmd and "no-new-privileges:true" in cmd
    assert "--memory" in cmd and cmd[cmd.index("--memory") + 1] == "128m"
    assert "--memory-swap" in cmd and cmd[cmd.index("--memory-swap") + 1] == "128m"
    assert "--cpus" in cmd and cmd[cmd.index("--cpus") + 1] == "0.25"
    assert "--pids-limit" in cmd and cmd[cmd.index("--pids-limit") + 1] == "32"
    assert "--user" in cmd and cmd[cmd.index("--user") + 1] == "65534:65534"
    assert "AEGIS_TARGET_FILE=/input/_aegis_target_module.py" in cmd
    assert any(arg.endswith(":/input:ro") for arg in cmd)
    assert any(arg.startswith("/workspace:rw,noexec,nosuid,nodev") for arg in cmd)
    assert cmd[-3:] == ["aegis-sandbox:test", "python3", "/input/pov_harness.py"]


def test_docker_sandbox_timeout_force_removes_leaked_container() -> None:
    sbx = DockerSandbox(policy=SandboxPolicy(timeout_sec=1.0))
    calls = []

    def _fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0)
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("aegis.sandbox.subprocess.run", side_effect=_fake_run):
        res = sbx.execute("while True: pass")

    assert res.timed_out is True
    assert res.returncode == -1
    assert len(calls) == 2
    assert calls[0][:2] == ["docker", "run"]
    assert calls[1][:3] == ["docker", "rm", "-f"]
    # Container name passed to `docker rm -f` matches `--name` in `docker run`
    run_name = calls[0][calls[0].index("--name") + 1]
    assert calls[1][3] == run_name


def test_docker_sandbox_handles_missing_docker_binary_gracefully() -> None:
    sbx = DockerSandbox()
    with patch("aegis.sandbox.subprocess.run", side_effect=FileNotFoundError("docker")):
        assert sbx.is_docker_available() is False
        res = sbx.execute("print('hi')")
        assert res.returncode == 127
        assert "not found" in res.stderr.lower()


def test_docker_sandbox_self_test_verifies_all_four_isolation_controls() -> None:
    sbx = DockerSandbox()
    probe_json = json.dumps(
        {
            "uid": 65534,
            "ran_as_non_root": True,
            "rootfs_readonly": True,
            "workspace_writable": True,
            "network_blocked": True,
        }
    )

    with (
        patch.object(sbx, "is_docker_available", return_value=True),
        patch.object(sbx, "is_image_available", return_value=True),
        patch("aegis.sandbox.subprocess.run", return_value=MagicMock(returncode=0, stdout=probe_json + "\n", stderr="")),
    ):
        report = sbx.run_self_test()

    assert report.passed is True
    assert report.backend == "docker"
    assert report.ran_as_non_root is True
    assert report.network_blocked is True
    assert report.rootfs_readonly is True
    assert report.workspace_writable is True


def test_docker_sandbox_self_test_fails_if_network_or_rootfs_leaks() -> None:
    sbx = DockerSandbox()
    leaky_json = json.dumps(
        {
            "uid": 65534,
            "ran_as_non_root": True,
            "rootfs_readonly": True,
            "workspace_writable": True,
            "network_blocked": False,
        }
    )

    with (
        patch.object(sbx, "is_docker_available", return_value=True),
        patch.object(sbx, "is_image_available", return_value=True),
        patch("aegis.sandbox.subprocess.run", return_value=MagicMock(returncode=0, stdout=leaky_json + "\n", stderr="")),
    ):
        report = sbx.run_self_test()

    assert report.passed is False
    assert report.network_blocked is False


def test_auto_sandbox_falls_back_to_subprocess_when_docker_unavailable() -> None:
    with patch.object(DockerSandbox, "is_ready", return_value=False):
        auto = AutoSandbox()
        assert auto.backend_name == "subprocess"
        res = auto.execute("print('fallback_ok')")
        assert res.returncode == 0
        assert "fallback_ok" in res.stdout


def test_subprocess_sandbox_stages_isolated_target_copy_without_touching_host(tmp_path: Path) -> None:
    host_target = tmp_path / "target_mod.py"
    host_target.write_text("VALUE = 42\n", encoding="utf-8")

    sbx = SubprocessSandbox(timeout_sec=5.0)
    harness = (
        "import os\n"
        "from pathlib import Path\n"
        "staged = Path(os.environ['AEGIS_TARGET_FILE'])\n"
        "staged.write_text('MUTATED = True', encoding='utf-8')\n"
        "print(staged.name)\n"
    )
    res = sbx.execute(harness, target_file=host_target)
    assert res.returncode == 0
    assert "_aegis_target_module.py" in res.stdout
    # Host file must remain untouched
    assert host_target.read_text(encoding="utf-8") == "VALUE = 42\n"


def test_red_agent_accepts_custom_sandbox_runner() -> None:
    sbx = create_sandbox("subprocess", timeout_sec=5.0)
    red = RedAgent(timeout_sec=5.0, sandbox=sbx)
    res = red.verify_function(POV_TARGETS, "vuln_eval_formula", "CWE-95", sink="eval")
    assert res.status == PoVStatus.CONFIRMED

    with pytest.raises(ValueError):
        create_sandbox("invalid-mode")


def test_cli_sandbox_self_test_and_auto_pov_export_reports(tmp_path: Path) -> None:
    sbx_json = tmp_path / "sbx.json"
    pov_json = tmp_path / "pov_auto.json"

    assert cli_main(["sandbox", "--mode", "subprocess", "--json-out", str(sbx_json)]) == 0
    sbx_data = json.loads(sbx_json.read_text(encoding="utf-8"))
    assert sbx_data["passed"] is True
    assert sbx_data["workspace_writable"] is True

    assert cli_main(["pov", str(POV_TARGETS), "--sandbox", "auto", "--json-out", str(pov_json)]) == 0
    pov_data = json.loads(pov_json.read_text(encoding="utf-8"))
    assert pov_data["confirmed_exploits"] == 6
    assert pov_data["sandbox"] in {"subprocess", "docker"}