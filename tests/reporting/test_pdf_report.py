"""Le rapport PDF (étape 9).

Trois familles de propriétés sont vérifiées ici :

- la **forme professionnelle** : couverture, signets, pagination « Page x sur y » ;
- l'**honnêteté** : bandeau de couverture partielle sur chaque page, mention de
  troncature, absence des formulations que le projet s'interdit ;
- la **robustesse** : un rapport vide doit se rendre, et deux rendus identiques doivent
  produire deux fichiers identiques.
"""
from datetime import datetime
from pathlib import Path

import pytest
from pypdf import PdfReader

from agenticsbom.reporting import pdf_report

STAMP = datetime(2026, 1, 1)


def report(**over):
    """Un rapport minimal mais complet, de la forme produite par `cli.build_report`."""
    base = {
        "scan_id": "essai",
        "target": "C:/projects/demo",
        "status": "COMPLETED",
        "tool_version": "0.1.0",
        "coverage": {"sources_queried": ["OSV"], "sources_not_implemented": [],
                     "reachability_level": "PACKAGE_LEVEL", "llm_used": False,
                     "notes": []},
        "sbom": {
            "quality": {"status": "COMPLETE", "n_components": 2, "n_direct": 1,
                        "n_transitive": 1, "n_exact_versions": 2,
                        "justification": "Fichier de verrouillage complet.",
                        "limitations": []},
            "components": [
                {"name": "requests", "version": "2.31.0",
                 "dependency_type": "DIRECT", "depth": 1},
                {"name": "urllib3", "version": "2.0.7",
                 "dependency_type": "TRANSITIVE", "depth": 2},
            ],
            "edges": [],
        },
        "vulnerabilities": [{
            "vuln_id": "CVE-2024-0001", "purl": "pkg:pypi/urllib3@2.0.7",
            "package": "urllib3", "installed_version": "2.0.7",
            "cvss": [{"score": 7.5, "vector": "AV:N/AC:L", "version": "3.1"}],
            "fixed_versions": [{"version": "2.0.8"}],
        }],
        "findings": {"CVE-2024-0001|pkg:pypi/urllib3@2.0.7": {
            "vuln_id": "CVE-2024-0001", "purl": "pkg:pypi/urllib3@2.0.7",
            "status": "POTENTIALLY_USED",
            "evidence": [{"kind": "IMPORT_SITE", "file": "app.py", "line": 3,
                          "detail": "import urllib3"}]}},
        "remediation": {"CVE-2024-0001|pkg:pypi/urllib3@2.0.7": {
            "vuln_id": "CVE-2024-0001", "purl": "pkg:pypi/urllib3@2.0.7",
            "risk_priority": "HIGH", "priority_rule": "R2",
            "recommended_version": "2.0.8",
            "proposed_commands": ["uv add urllib3==2.0.8"]}},
        "metrics": {
            "components": 2, "direct": 1, "transitive": 1,
            "alerts_by_presence": 1, "alerts_after_reachability": 1,
            "reachability": {"REACHABLE": 0, "POTENTIALLY_USED": 1,
                             "NOT_DEMONSTRATED": 0, "UNKNOWN": 0},
            "severity": {"HIGH": 1}, "priority": {"HIGH": 1}, "quick_wins": [],
        },
        "errors": [],
        "counters": {"osv_queries": 1},
    }
    base.update(over)
    return base


def render(tmp_path, data=None, name="rapport.pdf"):
    return pdf_report.render(data or report(), tmp_path / name, generated_at=STAMP)


def pages(path: Path) -> list[str]:
    return [page.extract_text() for page in PdfReader(str(path)).pages]


def flat(path: Path) -> str:
    """Tout le texte sur une ligne.

    L'extraction PDF coupe où la mise en page coupe : chercher une phrase dans le texte
    brut échouerait pour la seule raison qu'un retour à la ligne la traverse.
    """
    return " ".join("\n".join(pages(path)).split())


# ---------------------------------------------------------------- la forme

def test_le_fichier_est_un_pdf_lisible(tmp_path):
    out = render(tmp_path)
    assert out.read_bytes().startswith(b"%PDF")
    assert len(pages(out)) >= 2


def test_la_couverture_porte_la_cible_et_le_chiffre_clef(tmp_path):
    first = pages(render(tmp_path))[0]
    assert "C:/projects/demo" in first
    assert "composants" in first and "alertes" in first


def test_les_neuf_sections_sont_des_signets(tmp_path):
    titres = [entry["/Title"] for entry in PdfReader(str(render(tmp_path))).outline]
    assert [t.split(".")[0] for t in titres] == [
        "1", "2", "3", "4", "5", "6", "7", "8", "9"]


def test_la_pagination_annonce_le_total(tmp_path):
    """Deux passes : la première compte, la seconde écrit le total."""
    rendered = pages(render(tmp_path))
    assert f"Page 2 sur {len(rendered)}" in rendered[1]


def test_l_entete_rappelle_la_cible_sur_chaque_page(tmp_path):
    for page in pages(render(tmp_path))[1:]:
        assert "AgenticSBOM" in page and "essai" in page


# ------------------------------------------------------------- l'honnêteté

def test_le_bandeau_partiel_apparait_sur_toutes_les_pages_de_contenu(tmp_path):
    """Une page imprimée seule doit rester honnête."""
    data = report(status="COMPLETED_PARTIAL")
    contenu = pages(render(tmp_path, data))[1:]
    assert all("COUVERTURE PARTIELLE" in page for page in contenu)


def test_pas_de_bandeau_quand_la_couverture_est_complete(tmp_path):
    assert all("COUVERTURE PARTIELLE" not in page for page in pages(render(tmp_path)))


def test_les_motifs_de_couverture_partielle_sont_nommes(tmp_path):
    data = report(status="COMPLETED_PARTIAL")
    data["coverage"]["sources_not_implemented"] = ["GHSA"]
    texte = flat(render(tmp_path, data))
    assert "GHSA" in texte


@pytest.mark.parametrize("interdit", [
    "not_affected", "non affecté", "aucun risque", "sécurisé à", "garanti",
])
def test_formulations_interdites_absentes(tmp_path, interdit):
    texte = flat(render(tmp_path)).lower()
    assert interdit.lower() not in texte


def test_le_rapport_nie_explicitement_tout_score_global(tmp_path):
    """Un chiffre unique de « sécurité » serait une conclusion que rien n'autorise."""
    texte = flat(render(tmp_path)).lower()
    assert "aucun score de sécurité global" in texte


def test_atteignable_n_est_jamais_affirme_comme_resultat(tmp_path):
    """Le niveau paquet ne permet pas de le produire : le rapport doit le dire."""
    texte = flat(render(tmp_path))
    assert "jamais produit" in texte
    assert "niveau du paquet" in texte or "niveau paquet" in texte


def test_deprioriser_n_est_pas_ecarter(tmp_path):
    assert "n'est pas écarter" in flat(render(tmp_path))


def test_la_troncature_est_annoncee_avec_son_critere(tmp_path):
    """Aucune troncature silencieuse : le lecteur doit savoir ce qu'il ne voit pas."""
    data = report()
    data["sbom"]["components"] = [
        {"name": f"paquet-{i:03d}", "version": "1.0",
         "dependency_type": "TRANSITIVE", "depth": 2} for i in range(120)]
    texte = flat(render(tmp_path, data))
    assert "tronqué" in texte and "sur 120" in texte


def test_aucune_mention_de_troncature_si_tout_est_affiche(tmp_path):
    assert "tronqué" not in flat(render(tmp_path))


def test_l_absence_de_vulnerabilite_sous_couverture_partielle_est_non_concluante(tmp_path):
    data = report(status="COMPLETED_PARTIAL", vulnerabilities=[], findings={},
                  remediation={})
    data["coverage"]["sources_not_implemented"] = ["GHSA"]
    assert "non concluant" in flat(render(tmp_path, data))


def test_les_commandes_sont_proposees_jamais_executees(tmp_path):
    texte = flat(render(tmp_path))
    assert "jamais exécutées" in texte


def test_la_regle_de_priorite_est_citee(tmp_path):
    """Une priorité sans sa règle ne serait pas auditable."""
    assert "R2" in flat(render(tmp_path))


# ----------------------------------------------------------- la robustesse

def test_un_rapport_vide_se_rend(tmp_path):
    """Le scan hors-ligne produit exactement cela ; il faisait échouer la seconde passe."""
    data = report(status="STOPPED_INSUFFICIENT_DATA", vulnerabilities=[],
                  findings={}, remediation={})
    data["metrics"].update(alerts_by_presence=0, alerts_after_reachability=0,
                           severity={}, priority={})
    data["sbom"]["components"] = []
    data["sbom"]["quality"].update(status="INSUFFICIENT_DATA", n_components=0,
                                   n_direct=0, n_transitive=0, n_exact_versions=0)
    assert len(pages(render(tmp_path, data))) >= 2


def test_deux_rendus_identiques_donnent_deux_fichiers_identiques(tmp_path):
    """Déterminisme : aucune horloge, aucun identifiant aléatoire dans le document."""
    first = render(tmp_path, name="a.pdf").read_bytes()
    second = render(tmp_path, name="b.pdf").read_bytes()
    assert first == second


def test_le_contenu_est_reconstruit_entre_les_deux_passes(tmp_path, monkeypatch):
    """Rejouer les mêmes flowables fait échouer la pagination sur certains rapports."""
    appels = []
    original = pdf_report._story
    monkeypatch.setattr(pdf_report, "_story",
                        lambda *a, **k: appels.append(1) or original(*a, **k))
    render(tmp_path)
    assert len(appels) == 2


def test_une_version_manquante_ne_fait_pas_echouer_le_rendu(tmp_path):
    data = report()
    data["sbom"]["components"][0].update(version=None, depth=None)
    assert "inconnue" in flat(render(tmp_path, data))


def test_un_cvss_absent_est_affiche_comme_non_note(tmp_path):
    data = report()
    data["vulnerabilities"][0]["cvss"] = []
    assert "non notée" in flat(render(tmp_path, data))


# ------------------------------------------------------------- l'injection

def test_une_balise_dans_un_nom_de_paquet_ne_devient_pas_du_balisage(tmp_path):
    """Un nom de paquet vient d'un fichier de verrouillage : c'est une donnée externe."""
    data = report()
    data["sbom"]["components"][0]["name"] = '<font color="red" size="40">SÛR</font>'
    texte = flat(render(tmp_path, data))
    assert "font color" in texte, "le balisage doit être visible, donc inerte"


def test_une_image_locale_ne_peut_pas_etre_embarquee(tmp_path):
    data = report()
    data["vulnerabilities"][0]["package"] = '<img src="C:/Windows/win.ini"/>'
    out = render(tmp_path, data)
    assert b"win.ini" not in out.read_bytes().replace(b"\x00", b"")
    assert "img src" in flat(out)


def test_un_texte_tres_long_est_borne(tmp_path):
    """Sans borne, une seule ligne d'avis pourrait occuper le rapport entier."""
    data = report()
    data["sbom"]["quality"]["justification"] = "mot " * 5000
    assert len(pages(render(tmp_path, data))) <= 6

def test_validation_a5_validee_visible_dans_pdf(tmp_path):
    data = report(narrative_validation={
        "status": "VALIDATED",
        "required_sections": ["executive_summary"],
        "missing_sections": [],
        "invalid_sections": {},
        "warnings": {},
    })

    texte = flat(render(tmp_path, data))
    assert "Validation du rapport narratif A5" in texte
    assert "Validé" in texte
    assert "Sections manquantes" in texte
    assert "Aucune" in texte


def test_validation_a5_invalide_visible_dans_pdf(tmp_path):
    data = report(narrative_validation={
        "status": "INVALID",
        "required_sections": ["executive_summary", "methodology"],
        "missing_sections": ["methodology"],
        "invalid_sections": {
            "executive_summary": ["Identifiant de fait inconnu"]
        },
        "warnings": {
            "executive_summary": ["Nombre écrit en toutes lettres"]
        },
    })

    texte = flat(render(tmp_path, data))
    assert "Non validé" in texte
    assert "methodology" in texte
    assert "executive_summary" in texte
    assert "Identifiant de fait inconnu" in texte
    assert "Nombre écrit en toutes lettres" in texte


def test_ancien_rapport_sans_validation_a5_reste_compatible(tmp_path):
    texte = flat(render(tmp_path, report()))
    assert "Validation du rapport narratif A5" in texte
    assert "Non renseigné" in texte

def test_les_motifs_de_validation_humaine_sont_affiches(tmp_path):
    data = report()
    item = next(iter(data["remediation"].values()))
    item["requires_human_validation"] = True
    item["human_validation_reasons"] = [
        "package usage must be verified before applying the proposed remediation"
    ]

    texte = flat(render(tmp_path, data))

    assert "package usage must be verified" in texte
