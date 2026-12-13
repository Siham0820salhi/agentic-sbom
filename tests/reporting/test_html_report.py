
"""Tests du rapport HTML AgenticSBOM."""
from datetime import datetime

import pytest

from agenticsbom.reporting import html_report

STAMP = datetime(2026, 1, 1)


def report(**over):
    """Rapport minimal complet, conforme à la structure du CLI."""
    base = {
        "scan_id": "essai",
        "target": "C:/projects/demo",
        "status": "COMPLETED",
        "tool_version": "0.1.0",
        "coverage": {
            "sources_queried": ["OSV"],
            "sources_not_implemented": [],
            "reachability_level": "PACKAGE_LEVEL",
            "llm_used": False,
            "notes": [],
        },
        "sbom": {
            "quality": {
                "status": "COMPLETE",
                "n_components": 2,
                "n_direct": 1,
                "n_transitive": 1,
                "n_exact_versions": 2,
                "justification": "Fichier de verrouillage complet.",
                "limitations": [],
            },
            "components": [
                {
                    "name": "requests",
                    "version": "2.31.0",
                    "dependency_type": "DIRECT",
                    "depth": 1,
                },
                {
                    "name": "urllib3",
                    "version": "2.0.7",
                    "dependency_type": "TRANSITIVE",
                    "depth": 2,
                },
            ],
            "edges": [],
        },
        "vulnerabilities": [
            {
                "vuln_id": "CVE-2024-0001",
                "purl": "pkg:pypi/urllib3@2.0.7",
                "package": "urllib3",
                "installed_version": "2.0.7",
                "cvss": [{"score": 7.5, "vector": "AV:N/AC:L",
                          "version": "3.1"}],
                "fixed_versions": [{"version": "2.0.8"}],
            }
        ],
        "findings": {
            "CVE-2024-0001|pkg:pypi/urllib3@2.0.7": {
                "vuln_id": "CVE-2024-0001",
                "purl": "pkg:pypi/urllib3@2.0.7",
                "status": "POTENTIALLY_USED",
                "evidence": [
                    {
                        "kind": "IMPORT_SITE",
                        "file": "app.py",
                        "line": 3,
                        "detail": "import urllib3",
                    }
                ],
            }
        },
        "remediation": {
            "CVE-2024-0001|pkg:pypi/urllib3@2.0.7": {
                "vuln_id": "CVE-2024-0001",
                "purl": "pkg:pypi/urllib3@2.0.7",
                "risk_priority": "HIGH",
                "priority_rule": "R2",
                "recommended_version": "2.0.8",
                "proposed_commands": ["uv add urllib3==2.0.8"],
            }
        },
        "metrics": {
            "components": 2,
            "direct": 1,
            "transitive": 1,
            "alerts_by_presence": 1,
            "alerts_after_reachability": 1,
            "reachability": {
                "REACHABLE": 0,
                "POTENTIALLY_USED": 1,
                "NOT_DEMONSTRATED": 0,
                "UNKNOWN": 0,
            },
            "severity": {"HIGH": 1},
            "priority": {"HIGH": 1},
            "quick_wins": [],
        },
        "errors": [],
        "counters": {"osv_queries": 1},
    }
    base.update(over)
    return base


def render(data=None):
    return html_report.render(
        data or report(),
        generated_at=STAMP,
    )


def grype_data(**over):
    """Exemple de résultats détaillés Grype."""
    base = {
        "queried": True,
        "available": True,
        "tool_version": "0.122.1",
        "n_matches": 1,
        "comparison": {
            "n_both": 1,
            "n_only_grype": 0,
            "n_only_ours": 0,
            "grype_severities": {
                "Critical": 0,
                "High": 1,
                "Medium": 0,
                "Low": 0,
            },
        },
    }
    base.update(over)
    return base


def test_le_document_html_est_autonome():
    document = render()
    assert document.startswith("<!doctype html>")
    assert "<html lang='fr'>" in document
    assert "<style>" in document
    assert "C:/projects/demo" in document


def test_les_huit_sections_sont_presentees():
    document = render()
    for title in [
        "1. Résumé exécutif",
        "2. Inventaire des dépendances",
        "3. Vulnérabilités détectées",
        "4. Comparaison et résultats détaillés de Grype",
        "5. Analyse d'atteignabilité",
        "6. Priorisation et plan de remédiation",
        "7. Limites de cette analyse",
        "8. Reproductibilité",
    ]:
        assert title in document


def test_grype_non_interroge_est_signale():
    data = report(grype={"queried": False})
    document = render(data)
    assert "Grype n’a pas été utilisé" in document


def test_grype_indisponible_est_signale():
    data = report(grype={
        "queried": True,
        "available": False,
        "error": "outil introuvable",
    })
    document = render(data)
    assert "outil introuvable" in document


def test_les_resultats_grype_sont_affiches():
    data = report(
        grype=grype_data(),
        grype_results=[
            {
                "vuln_id": "CVE-2024-9999",
                "package": "urllib3",
                "version": "2.0.7",
                "severity": "High",
                "fixed_versions": ["2.0.8"],
                "aliases": ["GHSA-test"],
                "data_source": "https://example.org/advisory",
            }
        ],
    )
    document = render(data)

    assert "CVE-2024-9999" in document
    assert "urllib3" in document
    assert "2.0.7" in document
    assert "High" in document
    assert "2.0.8" in document
    assert "https://example.org/advisory" in document
    assert "grype-results.json" in document


def test_les_resultats_grype_restent_distincts_des_resultats_osv():
    data = report(
        grype=grype_data(),
        grype_results=[
            {
                "vuln_id": "CVE-2024-9999",
                "package": "autre-paquet",
                "version": "1.0",
                "severity": "Critical",
                "fixed_versions": [],
                "aliases": [],
                "data_source": "Grype",
            }
        ],
    )
    document = render(data)

    assert "CVE-2024-0001" in document
    assert "CVE-2024-9999" in document
    assert "Comparaison et résultats détaillés de Grype" in document


def test_une_injection_html_dans_un_resultat_grype_est_echappee():
    data = report(
        grype=grype_data(),
        grype_results=[
            {
                "vuln_id": '<script>alert("test")</script>',
                "package": '<img src=x onerror=alert(1)>',
                "version": "1.0",
                "severity": "High",
                "fixed_versions": [],
                "aliases": [],
                "data_source": "Grype",
            }
        ],
    )
    document = render(data)

    assert "<script>alert" not in document
    assert "<img src=x" not in document
    assert "&lt;script&gt;" in document
    assert "&lt;img" in document


def test_une_liste_grype_vide_est_acceptee():
    data = report(
        grype=grype_data(n_matches=0),
        grype_results=[],
    )
    document = render(data)
    assert "Aucun résultat détaillé Grype disponible" in document


def test_la_troncature_grype_est_annoncee():
    matches = [
        {
            "vuln_id": f"CVE-2024-{i:04d}",
            "package": f"package-{i}",
            "version": "1.0",
            "severity": "High",
            "fixed_versions": [],
            "aliases": [],
            "data_source": "Grype",
        }
        for i in range(75)
    ]
    data = report(grype=grype_data(n_matches=75), grype_results=matches)
    document = render(data)

    assert "Tableau tronqué" in document
    assert "sur 75" in document


def test_les_resultats_grype_sont_tries_par_severite():
    matches = [
        {
            "vuln_id": "CVE-2024-0001",
            "package": "low-package",
            "version": "1.0",
            "severity": "Low",
            "fixed_versions": [],
            "aliases": [],
            "data_source": "Grype",
        },
        {
            "vuln_id": "CVE-2024-0002",
            "package": "critical-package",
            "version": "1.0",
            "severity": "Critical",
            "fixed_versions": [],
            "aliases": [],
            "data_source": "Grype",
        },
    ]
    data = report(grype=grype_data(n_matches=2), grype_results=matches)
    document = render(data)

    assert document.index("critical-package") < document.index("low-package")


def test_l_ancien_rapport_sans_grype_reste_compatible():
    document = render(report())
    assert "Grype n’a pas été utilisé" in document
    assert "5. Analyse d'atteignabilité" in document


def test_le_texte_externe_est_echappe_dans_les_autres_sections():
    data = report()
    data["sbom"]["components"][0]["name"] = '<script>alert("x")</script>'
    document = render(data)

    assert "<script>alert" not in document
    assert "&lt;script&gt;" in document
