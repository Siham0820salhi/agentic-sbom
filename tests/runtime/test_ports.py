"""Port tests (task E0-02).

Two things are checked: the transport objects refuse incoherent values, and every fake
really satisfies the interface it claims to implement. The second point is what makes
`fake_toolbox()` trustworthy: if a port gains a method, the fakes fail here, not three
modules later.
"""
import dataclasses
import re

import pytest

from agenticsbom.runtime import ports
from agenticsbom.runtime.contracts import LlmMode, RunStatus
from agenticsbom.runtime.ports import (
    Artifact, Clock, EnrichmentClient, ExportKind, Exporter, LlmAnswer, LlmClient,
    ScanRepository, SourceClient, ToolResult, ToolRunner, Toolbox,
)
from agenticsbom.schemas import EPSSData, SourceStatus
from fakes import (
    START, FakeClock, FakeEnrichmentClient, FakeExporter, FakeLlmClient,
    FakeScanRepository, FakeSourceClient, FakeToolRunner, OffLlmClient, fake_toolbox,
)

SHA = "e" * 64


# ============================================================ the seven ports
class TestPortInventory:
    EXPECTED = {"Clock", "SourceClient", "EnrichmentClient", "LlmClient",
                "Exporter", "ScanRepository", "ToolRunner"}

    def test_exactly_seven_ports(self):
        """The design limits the number of ports on purpose, to avoid over-building."""
        found = {
            name for name in ports.__all__
            if isinstance(getattr(ports, name), type)
            and getattr(getattr(ports, name), "_is_protocol", False)
        }
        assert found == self.EXPECTED

    @pytest.mark.parametrize("fake, port", [
        (FakeClock(), Clock),
        (FakeSourceClient(), SourceClient),
        (FakeEnrichmentClient(), EnrichmentClient),
        (OffLlmClient(), LlmClient),
        (FakeLlmClient(), LlmClient),
        (FakeExporter(), Exporter),
        (FakeScanRepository(), ScanRepository),
        (FakeToolRunner(), ToolRunner),
    ])
    def test_each_fake_satisfies_its_port(self, fake, port):
        assert isinstance(fake, port)

    def test_an_incomplete_object_does_not_satisfy_a_port(self):
        class Half:
            def query(self, purls):
                return None

        assert not isinstance(Half(), SourceClient)


# =================================================================== Artifact
class TestArtifact:
    def test_valid(self):
        art = Artifact(kind=ExportKind.REPORT_PDF, path="out/report.pdf", sha256=SHA,
                       size_bytes=1024)
        assert art.kind is ExportKind.REPORT_PDF

    def test_four_export_kinds(self):
        assert {k.value for k in ExportKind} == {
            "SCAN_JSON", "CYCLONEDX_SBOM", "REPORT_PDF", "VEX"}

    @pytest.mark.parametrize("bad", ["", "zz", SHA.upper(), SHA[:63]])
    def test_bad_hash_rejected(self, bad):
        with pytest.raises(ValueError, match="sha256 must be 64"):
            Artifact(kind=ExportKind.SCAN_JSON, path="out/scan.json", sha256=bad, size_bytes=1)

    def test_negative_size_rejected(self):
        with pytest.raises(ValueError, match="size_bytes cannot be negative"):
            Artifact(kind=ExportKind.SCAN_JSON, path="out/scan.json", sha256=SHA, size_bytes=-1)

    def test_empty_path_rejected(self):
        with pytest.raises(ValueError, match="needs a path"):
            Artifact(kind=ExportKind.SCAN_JSON, path="", sha256=SHA, size_bytes=1)

    def test_artifact_is_immutable(self):
        art = Artifact(kind=ExportKind.VEX, path="out/vex.json", sha256=SHA, size_bytes=2)
        with pytest.raises(dataclasses.FrozenInstanceError):
            art.sha256 = "0" * 64


# ================================================================= ToolResult
class TestToolResult:
    def test_success(self):
        res = ToolResult(executable="syft", args=("dir:.",), exit_code=0, stdout="{}")
        assert res.ok is True

    def test_failure_is_not_ok(self):
        assert ToolResult(executable="grype", args=(), exit_code=2).ok is False

    def test_timeout_cannot_be_a_success(self):
        with pytest.raises(ValueError, match="timed out did not succeed"):
            ToolResult(executable="syft", args=(), exit_code=0, timed_out=True)

    def test_timeout_with_failure_code_is_valid(self):
        res = ToolResult(executable="syft", args=(), exit_code=-1, timed_out=True)
        assert res.ok is False


# ================================================================== LlmAnswer
class TestLlmAnswer:
    def test_usable_answer(self):
        ans = LlmAnswer(data={"choice_id": "lock_uv"}, model="local/qwen2.5", tokens_out=12)
        assert ans.usable is True

    def test_empty_answer_must_say_why(self):
        with pytest.raises(ValueError, match="must say why"):
            LlmAnswer(data=None)

    def test_answer_must_name_its_model(self):
        """Mirrors the TraceEvent rule: an LLM result is never anonymous."""
        with pytest.raises(ValueError, match="must name the model"):
            LlmAnswer(data={"choice_id": "lock_uv"})

    def test_fallback_is_a_valid_answer(self):
        ans = LlmAnswer(data=None, fallback_reason="budget exhausted")
        assert ans.usable is False

    def test_negative_tokens_rejected(self):
        with pytest.raises(ValueError, match="token counts cannot be negative"):
            LlmAnswer(data=None, fallback_reason="x", tokens_in=-1)


# ==================================================================== Toolbox
class TestToolbox:
    SECRET_WORDS = re.compile(r"key|token|secret|password|credential", re.IGNORECASE)

    def test_fake_toolbox_is_complete(self):
        box = fake_toolbox()
        assert isinstance(box.clock, Clock) and isinstance(box.runner, ToolRunner)

    def test_toolbox_carries_no_secret(self):
        """Keys live in config.Settings and are given to the concrete clients only."""
        names = [f.name for f in dataclasses.fields(Toolbox)]
        assert [n for n in names if self.SECRET_WORDS.search(n)] == []

    def test_toolbox_is_immutable(self):
        box = fake_toolbox()
        with pytest.raises(dataclasses.FrozenInstanceError):
            box.llm = FakeLlmClient()

    def test_unknown_tool_rejected(self):
        with pytest.raises(TypeError):
            fake_toolbox(database="sqlite")

    def test_disabled_source_returns_none(self):
        """Callers must handle the absence of a source instead of assuming it is there."""
        assert fake_toolbox().source_for("OSV") is None

    def test_enabled_source_is_returned(self):
        osv = FakeSourceClient("OSV")
        box = fake_toolbox(sources={"OSV": osv})
        assert box.source_for("OSV") is osv
        assert box.enabled_sources() == ["OSV"]

    def test_enrichment_lookup(self):
        epss = FakeEnrichmentClient("EPSS")
        box = fake_toolbox(enrichments={"EPSS": epss})
        assert box.enrichment_for("EPSS") is epss
        assert box.enrichment_for("KEV") is None


# ====================================================== the fakes themselves
class TestFakes:
    def test_clock_is_deterministic(self):
        a, b = FakeClock(), FakeClock()
        assert [a.now() for _ in range(3)] == [b.now() for _ in range(3)]
        assert a.now() > START

    def test_off_llm_never_answers_and_says_why(self):
        box = fake_toolbox()
        answer = box.llm.complete_json("a1_sbom_strategy", {})
        assert answer.usable is False and answer.fallback_reason == "llm_mode=off"
        assert box.llm.mode is LlmMode.OFF

    def test_canned_llm_answers_then_falls_back(self):
        llm = FakeLlmClient([LlmAnswer(data={"ok": True}, model="fake/model")])
        assert llm.complete_json("p", {}).usable is True
        assert llm.complete_json("p", {}).usable is False

    def test_exporter_is_deterministic(self):
        """The same payload must always give the same hash (step 9, invariant=1)."""
        one, two = FakeExporter(), FakeExporter()
        payload = {"scan": "s-1", "components": 12}
        assert (one.export("s-1", ExportKind.SCAN_JSON, payload).sha256
                == two.export("s-1", ExportKind.SCAN_JSON, payload).sha256)

    def test_exporter_hash_follows_the_content(self):
        exp = FakeExporter()
        first = exp.export("s-1", ExportKind.SCAN_JSON, {"n": 1}).sha256
        second = exp.export("s-1", ExportKind.SCAN_JSON, {"n": 2}).sha256
        assert first != second

    def test_source_client_records_its_calls(self):
        osv = FakeSourceClient("OSV")
        result = osv.query(["pkg:pypi/pyyaml@5.3"])
        assert osv.queries == [["pkg:pypi/pyyaml@5.3"]]
        assert result.status is SourceStatus.OK

    def test_missing_cache_reference_is_an_error_not_an_empty_answer(self):
        with pytest.raises(KeyError):
            FakeSourceClient("OSV").read_raw("osv/unknown.json")

    def test_cached_payload_is_served(self):
        osv = FakeSourceClient("OSV", raw={"osv/a.json": {"id": "GHSA-aaaa-bbbb-cccc"}})
        assert osv.read_raw("osv/a.json")["id"] == "GHSA-aaaa-bbbb-cccc"

    def test_enrichment_returns_only_what_was_asked(self):
        epss = FakeEnrichmentClient("EPSS", data={
            "CVE-2020-14343": EPSSData(score=0.5, retrieved_at=START),
            "CVE-2021-0001": EPSSData(score=0.1, retrieved_at=START),
        })
        _, data = epss.fetch(["CVE-2020-14343"])
        assert list(data) == ["CVE-2020-14343"]

    def test_repository_keeps_the_status_order(self):
        repo = FakeScanRepository()
        repo.set_status("s-1", RunStatus.QUEUED)
        repo.set_status("s-1", RunStatus.RUNNING)
        assert [s for _, s in repo.statuses] == [RunStatus.QUEUED, RunStatus.RUNNING]
        assert repo.last_status is RunStatus.RUNNING

    def test_repository_stores_stages_separately(self):
        repo = FakeScanRepository()
        repo.save_stage("s-1", "a1", {"components": 3})
        assert repo.stages[("s-1", "a1")] == {"components": 3}
        assert repo.last_status is None

    def test_runner_refuses_an_executable_it_was_not_given(self):
        res = FakeToolRunner().run("curl", ["http://example.com"])
        assert res.ok is False and "not allowed" in res.stderr

    def test_runner_serves_its_canned_result(self):
        canned = ToolResult(executable="syft", args=(), exit_code=0, stdout="{}")
        runner = FakeToolRunner({"syft": canned})
        assert runner.run("syft", ["dir:."]).ok is True
        assert runner.runs == [("syft", ("dir:.",))]
