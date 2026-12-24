
from pathlib import Path

import pytest

from agenticsbom.cli import RealNodes
from agenticsbom.config import Settings
from agenticsbom.tools import syft


def make_nodes():
    return RealNodes(
        Path("."),
        Settings.from_env({}),
        osv=object(),
        nvd=None,
    )


def test_syft_success_transmits_components_to_a2(monkeypatch):
    nodes = make_nodes()

    components = [
        syft.SyftComponent(
            name="requests",
            version="2.31.0",
            purl="pkg:pypi/requests@2.31.0",
        ),
        syft.SyftComponent(
            name="urllib3",
            version="2.2.0",
            purl="pkg:pypi/urllib3@2.2.0",
        ),
    ]

    result = syft.SyftResult(
        available=True,
        components=components,
        tool_version="1.57.2",
        spec_version="1.7",
        duration_s=1.5,
    )

    monkeypatch.setattr(syft, "scan", lambda root: result)

    output = nodes.a1_syft({})

    assert output["syft_result"]["status"] == "OK"
    assert output["syft_result"]["available"] is True
    assert output["syft_result"]["n_components"] == 2

    assert len(output["analysis_packages"]) == 2
    assert output["analysis_packages"][0]["origin"] == "SYFT"
    assert output["analysis_packages"][0]["name"] == "requests"
    assert output["analysis_packages"][0]["version"] == "2.31.0"


def test_syft_unavailable_does_not_crash(monkeypatch):
    nodes = make_nodes()

    result = syft.SyftResult(
        available=False,
        error="syft is not installed",
    )

    monkeypatch.setattr(syft, "scan", lambda root: result)

    output = nodes.a1_syft({})

    assert output["syft_result"]["status"] == "UNAVAILABLE"
    assert output["syft_result"]["available"] is False
    assert output["syft_result"]["error"] == "syft is not installed"
    assert output["analysis_packages"] == []


def test_syft_failure_does_not_crash(monkeypatch):
    nodes = make_nodes()

    result = syft.SyftResult(
        available=True,
        error="Syft command failed",
        duration_s=2.0,
    )

    monkeypatch.setattr(syft, "scan", lambda root: result)

    output = nodes.a1_syft({})

    assert output["syft_result"]["status"] == "FAILED"
    assert output["syft_result"]["available"] is True
    assert output["syft_result"]["error"] == "Syft command failed"
    assert output["analysis_packages"] == []


def test_syft_empty_inventory_is_a_success(monkeypatch):
    nodes = make_nodes()

    result = syft.SyftResult(
        available=True,
        components=[],
        tool_version="1.57.2",
        spec_version="1.7",
    )

    monkeypatch.setattr(syft, "scan", lambda root: result)

    output = nodes.a1_syft({})

    assert output["syft_result"]["status"] == "OK"
    assert output["syft_result"]["available"] is True
    assert output["syft_result"]["n_components"] == 0
    assert output["analysis_packages"] == []


def test_syft_exception_is_caught(monkeypatch):
    nodes = make_nodes()

    def raise_error(root):
        raise RuntimeError("Unexpected Syft error")

    monkeypatch.setattr(syft, "scan", raise_error)

    output = nodes.a1_syft({})

    assert output["syft_result"]["status"] == "FAILED"
    assert "RuntimeError" in output["syft_result"]["error"]
    assert "Unexpected Syft error" in output["syft_result"]["error"]
    assert output["analysis_packages"] == []
