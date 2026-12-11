"""Le parallélisme par source distribue-t-il réellement les sources ?

L'audit a relevé que `plan_source_queries` crée une tâche par source activée, alors que
le nœud qui les reçoit ne lit pas son `payload`. Ces tests mesurent le comportement au
lieu de le déduire de la lecture du code : ils affirment ce qui **doit** se produire.

Le nœud n'est pas appelé directement : le graphe complet est exécuté, de sorte que le
routeur, le `Send` et le nœud sont mesurés ensemble. C'est le seul montage qui dit
quelque chose du comportement réel.
"""
from pathlib import Path

import pytest

from agenticsbom.cli import RealNodes
from agenticsbom.config import Settings
from agenticsbom.orchestration.graph import build_scan_graph
from agenticsbom.orchestration.state import new_state
from agenticsbom.runtime.contracts import RunConfig
from agenticsbom.schemas import AnalysisTarget
from agenticsbom.tools.http import HttpResult

CORPUS = Path(__file__).resolve().parents[2] / "evaluation" / "corpus" / "cleanproj"


class OsvCounter:
    """Un client OSV qui ne répond rien et compte combien de fois on l'interroge."""

    def __init__(self):
        self.batches: list[list[dict]] = []
        self.sources_seen: list[str] = []

    def query_batch(self, packages):
        self.sources_seen.append("OSV")
        self.batches.append(list(packages))
        return [], HttpResult(outcome="OK", attempts=1)

    def fetch(self, advisory_id):
        return HttpResult(outcome="OK", attempts=0, data={})

    def parse(self, *args, **kwargs):
        return []


def run_with(sources: list[str]) -> OsvCounter:
    osv = OsvCounter()
    target = AnalysisTarget(target_type="REPOSITORY", location=str(CORPUS))
    nodes = RealNodes(CORPUS, Settings.from_env({}), osv, nvd=None, nvd_max=0)
    graph = build_scan_graph(nodes.mapping())
    config = RunConfig(enabled_sources=sources, interactive=False)
    graph.invoke(new_state("sonde", target, config), {"recursion_limit": 80})
    return osv


@pytest.mark.skipif(not CORPUS.is_dir(), reason="corpus absent de ce dépôt")
def test_une_seule_source_donne_une_seule_interrogation():
    assert len(run_with(["OSV"]).batches) == 1


@pytest.mark.skipif(not CORPUS.is_dir(), reason="corpus absent de ce dépôt")
def test_activer_nvd_n_interroge_pas_osv_une_seconde_fois():
    """NVD s'interroge à l'étape d'enrichissement, pas à l'étape de collecte.

    Si cette assertion échoue, le nœud de collecte traite chaque source activée comme
    si elle était OSV : le travail est payé en appels réseau sans rien rapporter.
    """
    assert len(run_with(["OSV", "NVD"]).batches) == 1


@pytest.mark.skipif(not CORPUS.is_dir(), reason="corpus absent de ce dépôt")
def test_le_noeud_de_collecte_recoit_bien_la_source_a_interroger():
    """Le routeur annonce une source par tâche ; le nœud doit la lire.

    Sans cela, ajouter une source au graphe ne fait qu'ajouter une interrogation
    d'OSV — ce qui rendrait Grype impossible à brancher à cet endroit.
    """
    osv = run_with(["OSV", "NVD"])
    assert osv.sources_seen == ["OSV"], (
        "le nœud doit interroger OSV pour la tâche OSV, et ignorer la tâche NVD")
