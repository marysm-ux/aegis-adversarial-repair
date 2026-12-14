import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Protocol, Tuple


@dataclass(frozen=True)
class SandboxPolicy:
    """Hardened container resource and kernel isolation policy."""

    image: str = "aegis-sandbox:latest"
    timeout_sec: float = 5.0
    memory_mb: int = 256
    cpus: float = 0.5
    pids_limit: int = 64
    tmpfs_mb: int = 64
    user: str = "65534:65534"
    network_mode: str = "none"
    read_only_rootfs: bool = True
    drop_all_caps: bool = True
    no_new_privileges: bool = True


@dataclass(frozen=True)
class SandboxExecutionResult:
    backend: str
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    elapsed_ms: float
    command: Tuple[str, ...]


@dataclass(frozen=True)
class SandboxSelfTestReport:
    backend: str
    docker_available: bool
    image_available: bool
    ran_as_non_root: Optional[bool]
    network_blocked: Optional[bool]
    rootfs_readonly: Optional[bool]
    workspace_writable: Optional[bool]
    passed: bool
    details: str
    elapsed_ms: float


class SandboxRunner(Protocol):
    backend_name: str

    def execute(
        self,
        harness_code: str,
        target_file: Optional[Path] = None,
    ) -> SandboxExecutionResult:
        ...

    def run_self_test(self) -> SandboxSelfTestReport:
        ...


_DOCKER_SELF_TEST_PROBE = textwrap.dedent(
    """
    import json
    import os
    import socket
    from pathlib import Path

    uid = os.getuid() if hasattr(os, "getuid") else -1
    ran_as_non_root = (uid != 0) if uid >= 0 else None

    try:
        Path("/aegis_ro_probe").write_text("x", encoding="utf-8")
        rootfs_readonly = False
    except OSError:
        rootfs_readonly = True

    try:
        probe = Path("/workspace/aegis_ws_probe.txt")
        probe.write_text("ok", encoding="utf-8")
        workspace_writable = probe.read_text(encoding="utf-8") == "ok"
    except OSError:
        workspace_writable = False

    try:
        sock = socket.create_connection(("1.1.1.1", 53), timeout=1.0)
        sock.close()
        network_blocked = False
    except OSError:
        network_blocked = True

    print(
        json.dumps(
            {
                "uid": uid,
                "ran_as_non_root": ran_as_non_root,
                "rootfs_readonly": rootfs_readonly,
                "workspace_writable": workspace_writable,
                "network_blocked": network_blocked,
            }
        )
    )
    """
).strip()


def _safe_chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


class SubprocessSandbox:
    """
    Default local execution sandbox using an ephemeral TemporaryDirectory,
    isolated copy of the target file, and hard subprocess timeout.
    """

    backend_name = "subprocess"

    def __init__(self, timeout_sec: float = 5.0) -> None:
        self.timeout_sec = timeout_sec

    def execute(
        self,
        harness_code: str,
        target_file: Optional[Path] = None,
    ) -> SandboxExecutionResult:
        t0 = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="aegis_sbx_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            harness_path = tmp_path / "pov_harness.py"
            harness_path.write_text(harness_code, encoding="utf-8")

            env: Dict[str, str] = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            if target_file is not None and target_file.is_file():
                staged_target = tmp_path / "_aegis_target_module.py"
                shutil.copyfile(target_file, staged_target)
                env["AEGIS_TARGET_FILE"] = str(staged_target)

            cmd = [sys.executable, str(harness_path)]
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=tmp_dir,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_sec,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return SandboxExecutionResult(
                    backend=self.backend_name,
                    returncode=-1,
                    stdout="",
                    stderr=f"Subprocess timed out after {self.timeout_sec:.2f}s.",
                    timed_out=True,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    command=tuple(cmd),
                )

            return SandboxExecutionResult(
                backend=self.backend_name,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                timed_out=False,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                command=tuple(cmd),
            )

    def run_self_test(self) -> SandboxSelfTestReport:
        t0 = time.perf_counter()
        probe = textwrap.dedent(
            """
            import json
            from pathlib import Path
            p = Path("ws_probe.txt")
            p.write_text("ok", encoding="utf-8")
            print(json.dumps({"workspace_writable": p.read_text(encoding="utf-8") == "ok"}))
            """
        ).strip()
        res = self.execute(probe)
        ws_ok = False
        for line in reversed(res.stdout.splitlines()):
            try:
                data = json.loads(line.strip())
                ws_ok = bool(data.get("workspace_writable", False))
                break
            except json.JSONDecodeError:
                continue

        return SandboxSelfTestReport(
            backend=self.backend_name,
            docker_available=False,
            image_available=False,
            ran_as_non_root=None,
            network_blocked=None,
            rootfs_readonly=None,
            workspace_writable=ws_ok,
            passed=(res.returncode == 0 and ws_ok),
            details="Host subprocess isolation active (ephemeral workspace + timeout; use --mode docker for kernel/network isolation).",
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )


class DockerSandbox:
    """
    Hardened non-root Docker execution sandbox:
    - Read-only host input mount (/input:ro) so untrusted code cannot write to host disk
    - Ephemeral in-memory /workspace tmpfs (noexec, nosuid, nodev)
    - Disabled networking (--network none), read-only rootfs, dropped Linux capabilities,
      no-new-privileges, non-root UID/GID, and strict CPU/memory/PID caps
    - Explicit container force-removal (docker rm -f) on timeout
    """

    backend_name = "docker"

    def __init__(self, policy: Optional[SandboxPolicy] = None) -> None:
        self.policy = policy or SandboxPolicy()

    def is_docker_available(self) -> bool:
        try:
            proc = subprocess.run(
                ["docker", "info"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            return proc.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return False

    def is_image_available(self) -> bool:
        try:
            proc = subprocess.run(
                ["docker", "image", "inspect", self.policy.image],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            return proc.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return False

    def is_ready(self) -> bool:
        return self.is_docker_available() and self.is_image_available()

    def build_docker_command(
        self,
        input_dir: Path,
        container_name: str,
        has_target: bool,
    ) -> List[str]:
        cmd: List[str] = [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--network",
            self.policy.network_mode,
            "--memory",
            f"{self.policy.memory_mb}m",
            "--memory-swap",
            f"{self.policy.memory_mb}m",
            "--cpus",
            str(self.policy.cpus),
            "--pids-limit",
            str(self.policy.pids_limit),
            "--user",
            self.policy.user,
        ]
        if self.policy.read_only_rootfs:
            cmd.append("--read-only")
        if self.policy.drop_all_caps:
            cmd.extend(["--cap-drop", "ALL"])
        if self.policy.no_new_privileges:
            cmd.extend(["--security-opt", "no-new-privileges:true"])

        cmd.extend(
            [
                "--tmpfs",
                f"/workspace:rw,noexec,nosuid,nodev,size={self.policy.tmpfs_mb}m,mode=1777",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777",
                "-w",
                "/workspace",
                "-v",
                f"{str(input_dir.resolve())}:/input:ro",
                "-e",
                "PYTHONDONTWRITEBYTECODE=1",
                "-e",
                "HOME=/workspace",
            ]
        )
        if has_target:
            cmd.extend(["-e", "AEGIS_TARGET_FILE=/input/_aegis_target_module.py"])

        cmd.extend([self.policy.image, "python3", "/input/pov_harness.py"])
        return cmd

    def _force_remove_container(self, container_name: str) -> None:
        try:
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass

    def execute(
        self,
        harness_code: str,
        target_file: Optional[Path] = None,
    ) -> SandboxExecutionResult:
        t0 = time.perf_counter()
        container_name = f"aegis-sbx-{uuid.uuid4().hex[:12]}"

        with tempfile.TemporaryDirectory(prefix="aegis_docker_") as tmp_dir:
            input_dir = Path(tmp_dir)
            _safe_chmod(input_dir, 0o755)

            harness_path = input_dir / "pov_harness.py"
            harness_path.write_text(harness_code, encoding="utf-8")
            _safe_chmod(harness_path, 0o644)

            has_target = False
            if target_file is not None and target_file.is_file():
                staged_target = input_dir / "_aegis_target_module.py"
                shutil.copyfile(target_file, staged_target)
                _safe_chmod(staged_target, 0o644)
                has_target = True

            cmd = self.build_docker_command(input_dir, container_name, has_target=has_target)
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.policy.timeout_sec,
                    check=False,
                )
            except FileNotFoundError:
                return SandboxExecutionResult(
                    backend=self.backend_name,
                    returncode=127,
                    stdout="",
                    stderr="Docker CLI not found in PATH.",
                    timed_out=False,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    command=tuple(cmd),
                )
            except subprocess.TimeoutExpired:
                self._force_remove_container(container_name)
                return SandboxExecutionResult(
                    backend=self.backend_name,
                    returncode=-1,
                    stdout="",
                    stderr=f"Docker container '{container_name}' timed out after {self.policy.timeout_sec:.2f}s and was terminated.",
                    timed_out=True,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    command=tuple(cmd),
                )

            return SandboxExecutionResult(
                backend=self.backend_name,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                timed_out=False,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                command=tuple(cmd),
            )

    def run_self_test(self) -> SandboxSelfTestReport:
        t0 = time.perf_counter()
        docker_ok = self.is_docker_available()
        if not docker_ok:
            return SandboxSelfTestReport(
                backend=self.backend_name,
                docker_available=False,
                image_available=False,
                ran_as_non_root=None,
                network_blocked=None,
                rootfs_readonly=None,
                workspace_writable=None,
                passed=False,
                details="Docker daemon is not reachable.",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        image_ok = self.is_image_available()
        if not image_ok:
            return SandboxSelfTestReport(
                backend=self.backend_name,
                docker_available=True,
                image_available=False,
                ran_as_non_root=None,
                network_blocked=None,
                rootfs_readonly=None,
                workspace_writable=None,
                passed=False,
                details=f"Sandbox image '{self.policy.image}' not found. Build with: docker build -f Dockerfile.sandbox -t {self.policy.image} .",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        res = self.execute(_DOCKER_SELF_TEST_PROBE, target_file=None)
        parsed = None
        for line in reversed(res.stdout.splitlines()):
            try:
                parsed = json.loads(line.strip())
                break
            except json.JSONDecodeError:
                continue

        if parsed is None:
            tail = res.stderr.strip().splitlines()[-1] if res.stderr.strip() else "no output"
            return SandboxSelfTestReport(
                backend=self.backend_name,
                docker_available=True,
                image_available=True,
                ran_as_non_root=None,
                network_blocked=None,
                rootfs_readonly=None,
                workspace_writable=None,
                passed=False,
                details=f"Self-test probe failed (exit={res.returncode}): {tail}",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        non_root = bool(parsed.get("ran_as_non_root"))
        net_blocked = bool(parsed.get("network_blocked"))
        ro_fs = bool(parsed.get("rootfs_readonly"))
        ws_rw = bool(parsed.get("workspace_writable"))
        passed = res.returncode == 0 and non_root and net_blocked and ro_fs and ws_rw

        details = (
            f"Hardened Docker isolation verified (uid={parsed.get('uid')}, "
            f"network_blocked={net_blocked}, rootfs_readonly={ro_fs}, workspace_writable={ws_rw})."
            if passed
            else f"Isolation check failed: {parsed}"
        )
        return SandboxSelfTestReport(
            backend=self.backend_name,
            docker_available=True,
            image_available=True,
            ran_as_non_root=non_root,
            network_blocked=net_blocked,
            rootfs_readonly=ro_fs,
            workspace_writable=ws_rw,
            passed=passed,
            details=details,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )


class AutoSandbox:
    """Uses DockerSandbox when Docker + sandbox image are ready; otherwise falls back to SubprocessSandbox."""

    def __init__(self, policy: Optional[SandboxPolicy] = None) -> None:
        self.policy = policy or SandboxPolicy()
        self._docker = DockerSandbox(policy=self.policy)
        self._subprocess = SubprocessSandbox(timeout_sec=self.policy.timeout_sec)
        self._active: SandboxRunner = self._docker if self._docker.is_ready() else self._subprocess
        self.backend_name = self._active.backend_name

    def execute(
        self,
        harness_code: str,
        target_file: Optional[Path] = None,
    ) -> SandboxExecutionResult:
        return self._active.execute(harness_code, target_file=target_file)

    def run_self_test(self) -> SandboxSelfTestReport:
        return self._active.run_self_test()


def create_sandbox(
    mode: str = "subprocess",
    timeout_sec: float = 5.0,
    image: str = "aegis-sandbox:latest",
) -> SandboxRunner:
    policy = SandboxPolicy(image=image, timeout_sec=timeout_sec)
    if mode == "subprocess":
        return SubprocessSandbox(timeout_sec=timeout_sec)
    if mode == "docker":
        return DockerSandbox(policy=policy)
    if mode == "auto":
        return AutoSandbox(policy=policy)
    raise ValueError(f"Unsupported sandbox mode '{mode}'. Choose from: subprocess, docker, auto.")