import json
import subprocess

import pytest

from scenesafe.adapters import DockerTargetAdapter, TargetRejected


def _docker_up():
    try:
        p = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def test_docker_adapter_cas_and_rollback_mocked():
    calls = []

    def fake_runner(cmd, **kw):
        calls.append(cmd)
        if cmd[:3] == ["docker", "inspect", "--format"] and "Labels" in cmd[3]:
            out = json.dumps({"scenesafe.deployment_id": "dep_0042", "scenesafe.build_sha": "sha_old"})
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        if cmd[:3] == ["docker", "inspect", "--format"] and "Image" in cmd[3]:
            return subprocess.CompletedProcess(cmd, 0, stdout="busybox:latest\n", stderr="")
        if cmd[:3] == ["docker", "inspect", "--format"] and "Cmd" in cmd[3]:
            return subprocess.CompletedProcess(cmd, 0, stdout='["sleep","60"]\n', stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="cid123\n", stderr="")

    ad = DockerTargetAdapter(container="c1", runner=fake_runner)
    with pytest.raises(TargetRejected) as exc:
        ad.rollback({"current_deployment_id": "dep_WRONG", "target_previous_deployment_id": "dep_0041"})
    assert exc.value.status == 409

    res = ad.rollback({"current_deployment_id": "dep_0042", "target_previous_deployment_id": "dep_0041"})
    assert res == {"ok": True, "current_deployment_id": "dep_0041"}
    assert ad.mutation_count() == 1
    assert ["docker", "rm", "-f", "c1"] in calls
    assert any(c[:4] == ["docker", "run", "-d", "--name"] and "busybox:latest" in c for c in calls)


@pytest.mark.skipif(not _docker_up(), reason="live docker daemon not running")
def test_docker_adapter_live_container_rollback():
    name = "scenesafe-live-docker-test"
    subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(
        ["docker", "run", "-d", "--name", name, "--label", "scenesafe.deployment_id=dep_0042",
         "--label", "scenesafe.build_sha=sha_bad", "busybox:latest", "sleep", "120"],
        check=True, stdout=subprocess.DEVNULL,
    )
    try:
        ad = DockerTargetAdapter(container=name)
        assert ad.get_state()["current_deployment_id"] == "dep_0042"
        with pytest.raises(TargetRejected) as exc:
            ad.rollback({"current_deployment_id": "dep_9999", "target_previous_deployment_id": "dep_0041"})
        assert exc.value.status == 409
        res = ad.rollback({"current_deployment_id": "dep_0042", "target_previous_deployment_id": "dep_0041"})
        assert res == {"ok": True, "current_deployment_id": "dep_0041"}
        assert ad.get_state()["current_deployment_id"] == "dep_0041"
        assert ad.mutation_count() == 1
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
