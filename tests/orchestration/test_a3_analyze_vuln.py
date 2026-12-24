
from pathlib import Path
from types import SimpleNamespace

from agenticsbom.cli import RealNodes
from agenticsbom.config import Settings
from agenticsbom.schemas import (
    AnalysisLevel,
    DependencyType,
    ReachabilityStatus,
)
from agenticsbom.services import reachability
from helpers import comp, make_sbom, make_vuln


def make_nodes():
    return RealNodes(
        Path(__file__).resolve().parents[2],
        Settings.from_env({}),
        osv=object(),
        nvd=None,
        nvd_max=0,
    )


def test_syft_only_component_has_unknown_reachability():
    nodes = make_nodes()
    vulnerability = make_vuln()

    # Le composant n'existe pas dans le SBOM principal.
    nodes.sbom = make_sbom(components=[], edges=[])

    result = nodes.a3_analyze_vuln({
        "key": "test-key",
        "vulnerability": vulnerability,
        "in_primary_sbom": False,
    })

    finding = result["findings"]["test-key"]

    assert finding.status == ReachabilityStatus.UNKNOWN
    assert finding.dependency_type == DependencyType.UNKNOWN
    assert finding.level == AnalysisLevel.PACKAGE_LEVEL
    assert finding.dependency_paths == []
    assert finding.evidence == []
    assert finding.candidates == []
    assert "Composant détecté uniquement par Syft, absent du SBOM principal." in finding.limitations
    assert "Aucune relation de dépendance vérifiable pour ce composant." in finding.limitations


def test_primary_sbom_component_uses_normal_reachability(monkeypatch):
    nodes = make_nodes()
    vulnerability = make_vuln()

    nodes.sbom = make_sbom(
        components=[comp(vulnerability.purl, version="5.3")],
        edges=[("root", vulnerability.purl)],
    )
    nodes.scan = SimpleNamespace(files_scanned=7)

    expected_finding = object()
    calls = []

    def fake_analyse(vuln, sbom, scan, analysed_scope):
        calls.append((vuln, sbom, scan, analysed_scope))
        return expected_finding

    monkeypatch.setattr(reachability, "analyse", fake_analyse)

    result = nodes.a3_analyze_vuln({
        "key": "test-key",
        "vulnerability": vulnerability,
        "in_primary_sbom": True,
    })

    assert result["findings"]["test-key"] is expected_finding
    assert len(calls) == 1
    assert calls[0][0] is vulnerability
    assert calls[0][1] is nodes.sbom
    assert calls[0][2] is nodes.scan
    assert calls[0][3] == ["7 Python file(s) under the project root"]


def test_legacy_payload_without_primary_flag_keeps_normal_behavior(monkeypatch):
    nodes = make_nodes()
    vulnerability = make_vuln()

    nodes.sbom = make_sbom(
        components=[comp(vulnerability.purl, version="5.3")],
        edges=[("root", vulnerability.purl)],
    )
    nodes.scan = SimpleNamespace(files_scanned=3)

    expected_finding = object()
    calls = []

    def fake_analyse(vuln, sbom, scan, analysed_scope):
        calls.append(vuln)
        return expected_finding

    monkeypatch.setattr(reachability, "analyse", fake_analyse)

    result = nodes.a3_analyze_vuln({
        "key": "legacy-key",
        "vulnerability": vulnerability,
    })

    assert result["findings"]["legacy-key"] is expected_finding
    assert calls == [vulnerability]


def test_syft_only_component_without_primary_sbom_has_unknown_reachability():
    nodes = make_nodes()
    vulnerability = make_vuln()

    # Aucun SBOM principal n'est disponible.
    nodes.sbom = None

    result = nodes.a3_analyze_vuln({
        "key": "syft-only-key",
        "vulnerability": vulnerability,
        "in_primary_sbom": False,
    })

    finding = result["findings"]["syft-only-key"]

    assert finding.status == ReachabilityStatus.UNKNOWN
    assert finding.dependency_type == DependencyType.UNKNOWN
    assert finding.level == AnalysisLevel.PACKAGE_LEVEL
    assert finding.dependency_paths == []
    assert finding.evidence == []
    assert finding.candidates == []
    assert "Aucune relation de dépendance vérifiable pour ce composant." in finding.limitations
