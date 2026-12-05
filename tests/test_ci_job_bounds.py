"""Every workflow job is time-bounded and tool downloads survive transient failures."""

from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def _jobs():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job_id, job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].items():
            yield pytest.param(job, id=f"{path.name}:{job_id}")


@pytest.mark.parametrize("job", _jobs())
def test_job_has_a_timeout(job):
    # Without this GitHub lets a hung job run for six hours.
    assert 0 < job.get("timeout-minutes", 0) <= 60


def test_actionlint_download_retries():
    text = (WORKFLOWS / "workflow-security.yml").read_text(encoding="utf-8")
    curl = text[text.index("curl "):text.index("sha256sum")]
    assert "--retry 3" in curl and "--max-time" in curl
