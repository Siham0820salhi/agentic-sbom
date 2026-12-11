"""Préparation des graphiques du tableau de bord.

Test de non-régression : le tableau de bord plantait sur un scan hors ligne, dont la
répartition des priorités est vide. Streamlit refuse une couleur imposée sur un
graphique sans série. La préparation des données est donc une fonction pure, testable
sans lancer l'interface.
"""
import pytest

from agenticsbom.dashboard.main import PRIORITY_FR, STATUS_FR, chart_series


class TestChartSeries:
    def test_an_empty_mapping_gives_no_series(self):
        """Le cas qui faisait planter : un scan hors ligne n'a aucune priorité."""
        assert chart_series({}, PRIORITY_FR) == {}

    def test_series_at_zero_are_dropped(self):
        """Une barre de longueur nulle n'apporte rien et déclenche la même erreur."""
        assert chart_series({"REACHABLE": 0, "UNKNOWN": 0}, STATUS_FR) == {}

    def test_labels_are_translated(self):
        assert chart_series({"CRITICAL": 3}, PRIORITY_FR) == {"Critique": 3}

    def test_only_non_empty_series_are_kept(self):
        series = chart_series({"CRITICAL": 1, "MEDIUM": 0, "LOW": 45}, PRIORITY_FR)
        assert series == {"Critique": 1, "Faible": 45}

    def test_an_unknown_key_keeps_its_name(self):
        """Mieux vaut un libellé brut qu'une série silencieusement perdue."""
        assert chart_series({"NOUVEAU": 2}, PRIORITY_FR) == {"NOUVEAU": 2}

    @pytest.mark.parametrize("status", list(STATUS_FR))
    def test_every_reachability_status_has_a_french_label(self, status):
        assert chart_series({status: 1}, STATUS_FR) != {status: 1}

    @pytest.mark.parametrize("priority", list(PRIORITY_FR))
    def test_every_priority_has_a_french_label(self, priority):
        assert chart_series({priority: 1}, PRIORITY_FR) != {priority: 1}


class TestRealOfflineScan:
    """Le scénario exact qui a provoqué l'erreur, rejoué sur des données réalistes."""

    OFFLINE = {
        "reachability": {"REACHABLE": 0, "NOT_DEMONSTRATED": 0, "UNKNOWN": 0,
                         "POTENTIALLY_USED": 0},
        "priority": {},
    }

    def test_neither_chart_has_a_series(self):
        assert chart_series(self.OFFLINE["reachability"], STATUS_FR) == {}
        assert chart_series(self.OFFLINE["priority"], PRIORITY_FR) == {}

    def test_a_normal_scan_still_produces_both(self):
        normal = {"reachability": {"NOT_DEMONSTRATED": 67, "POTENTIALLY_USED": 10,
                                   "REACHABLE": 0, "UNKNOWN": 0},
                  "priority": {"CRITICAL": 1, "HIGH": 3, "LOW": 45}}
        assert len(chart_series(normal["reachability"], STATUS_FR)) == 2
        assert len(chart_series(normal["priority"], PRIORITY_FR)) == 3
