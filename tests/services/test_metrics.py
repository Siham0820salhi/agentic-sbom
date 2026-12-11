"""Répartition directe / transitive des résultats.

Ce comptage répond à la question de recherche elle-même : tant qu'un rapport ne sépare
pas les avis portant sur une dépendance directe de ceux portant sur une transitive, il
ne dit rien du risque transitif.

Les tests portent surtout sur ce qui ne doit **pas** se produire : un avis qui disparaît
d'un total, une absence de données présentée comme un résultat, un `UNKNOWN` compté du
côté rassurant.
"""
import pytest

from agenticsbom.services import metrics


def comp(name, purl=None, dependency_type="DIRECT", depth=1):
    return {"name": name, "purl": purl or f"pkg:pypi/{name}@1.0",
            "dependency_type": dependency_type, "depth": depth}


def vuln(vuln_id, purl):
    return {"vuln_id": vuln_id, "purl": purl}


def finding(status):
    return {"status": status}


# ------------------------------------------------------------- les composants

def test_un_inventaire_vide_ne_leve_pas():
    result = metrics.breakdown([], [], {})
    assert set(result) == set(metrics.FAMILIES)
    assert all(f["components"] == 0 and f["alerts"] == 0 for f in result.values())


def test_les_composants_sont_comptes_par_famille():
    result = metrics.breakdown(
        [comp("a"), comp("b"), comp("c", dependency_type="TRANSITIVE", depth=2)], [], {})
    assert result["DIRECT"]["components"] == 2
    assert result["TRANSITIVE"]["components"] == 1


def test_un_type_absent_devient_inconnu():
    """Un `requirements.txt` ne dit pas si un paquet a été choisi ou entraîné."""
    result = metrics.breakdown([{"name": "x", "purl": "pkg:pypi/x@1"}], [], {})
    assert result["UNKNOWN"]["components"] == 1


def test_un_type_inattendu_ne_cree_pas_de_famille():
    result = metrics.breakdown([comp("x", dependency_type="BIZARRE")], [], {})
    assert set(result) == set(metrics.FAMILIES)
    assert result["UNKNOWN"]["components"] == 1


def test_la_profondeur_maximale_est_relevee():
    result = metrics.breakdown(
        [comp("a", dependency_type="TRANSITIVE", depth=2),
         comp("b", dependency_type="TRANSITIVE", depth=5),
         comp("c", dependency_type="TRANSITIVE", depth=3)], [], {})
    assert result["TRANSITIVE"]["max_depth"] == 5


def test_une_profondeur_absente_laisse_le_maximum_vide():
    result = metrics.breakdown([comp("a", depth=None)], [], {})
    assert result["DIRECT"]["max_depth"] is None


# ------------------------------------------------------------------ les avis

def test_un_avis_est_rattache_a_la_famille_de_son_paquet():
    direct = comp("requests")
    transitive = comp("urllib3", dependency_type="TRANSITIVE", depth=2)
    result = metrics.breakdown(
        [direct, transitive],
        [vuln("CVE-1", direct["purl"]), vuln("CVE-2", transitive["purl"]),
         vuln("CVE-3", transitive["purl"])], {})
    assert result["DIRECT"]["alerts"] == 1
    assert result["TRANSITIVE"]["alerts"] == 2


def test_aucun_avis_ne_disparait_du_total():
    """Un avis qui sort d'un total est un avis que personne ne traitera."""
    connus = [comp("a"), comp("b", dependency_type="TRANSITIVE", depth=2)]
    avis = [vuln("CVE-1", connus[0]["purl"]), vuln("CVE-2", connus[1]["purl"]),
            vuln("CVE-3", "pkg:pypi/fantome@9.9")]
    result = metrics.breakdown(connus, avis, {})
    assert sum(f["alerts"] for f in result.values()) == len(avis)


def test_un_avis_sur_un_paquet_absent_de_l_inventaire_est_inconnu():
    result = metrics.breakdown([comp("a")], [vuln("CVE-9", "pkg:pypi/absent@1")], {})
    assert result["UNKNOWN"]["alerts"] == 1


# --------------------------------------------------------- l'atteignabilité

@pytest.mark.parametrize("statut", ["REACHABLE", "POTENTIALLY_USED", "UNKNOWN"])
def test_ces_statuts_restent_a_examiner(statut):
    """`UNKNOWN` compte du côté du travail à faire : ne pas savoir n'est pas un gain."""
    c = comp("a")
    result = metrics.breakdown([c], [vuln("CVE-1", c["purl"])],
                               {f'CVE-1|{c["purl"]}': finding(statut)})
    assert result["DIRECT"]["still_to_examine"] == 1


def test_non_demontre_ne_reste_pas_a_examiner():
    c = comp("a")
    result = metrics.breakdown([c], [vuln("CVE-1", c["purl"])],
                               {f'CVE-1|{c["purl"]}': finding("NOT_DEMONSTRATED")})
    assert result["DIRECT"]["still_to_examine"] == 0
    assert result["DIRECT"]["alerts"] == 1, "il reste compté dans le total"


def test_un_avis_sans_resultat_d_analyse_est_marque_non_analyse():
    c = comp("a")
    result = metrics.breakdown([c], [vuln("CVE-1", c["purl"])], {})
    assert result["DIRECT"]["reachability"] == {"UNANALYSED": 1}


def test_la_repartition_des_statuts_est_comptee():
    c = comp("a")
    t = comp("b", dependency_type="TRANSITIVE", depth=2)
    findings = {f'CVE-1|{c["purl"]}': finding("POTENTIALLY_USED"),
                f'CVE-2|{t["purl"]}': finding("NOT_DEMONSTRATED"),
                f'CVE-3|{t["purl"]}': finding("NOT_DEMONSTRATED")}
    result = metrics.breakdown(
        [c, t], [vuln("CVE-1", c["purl"]), vuln("CVE-2", t["purl"]),
                 vuln("CVE-3", t["purl"])], findings)
    assert result["TRANSITIVE"]["reachability"] == {"NOT_DEMONSTRATED": 2}


# ------------------------------------------------------- le graphe observé

def test_sans_transitive_le_graphe_n_est_pas_observe():
    """Le cas du corpus d'origine : le mécanisme existe, il n'a rien rencontré."""
    assert metrics.has_graph(metrics.breakdown([comp("a")], [], {})) is False


def test_avec_une_transitive_le_graphe_est_observe():
    result = metrics.breakdown([comp("a"), comp("b", dependency_type="TRANSITIVE")], [], {})
    assert metrics.has_graph(result) is True


def test_le_graphe_observe_ne_depend_pas_des_avis():
    """Un projet peut avoir un graphe et aucune vulnérabilité."""
    result = metrics.breakdown([comp("b", dependency_type="TRANSITIVE")], [], {})
    assert metrics.has_graph(result) is True


# ------------------------------------------------------------- la pureté

def test_la_fonction_ne_modifie_pas_ses_entrees():
    composants = [comp("a")]
    avis = [vuln("CVE-1", composants[0]["purl"])]
    copie_composants = [dict(c) for c in composants]
    copie_avis = [dict(v) for v in avis]
    metrics.breakdown(composants, avis, {})
    assert composants == copie_composants and avis == copie_avis


def test_deux_appels_donnent_le_meme_resultat():
    composants = [comp("a"), comp("b", dependency_type="TRANSITIVE")]
    avis = [vuln("CVE-1", composants[1]["purl"])]
    assert metrics.breakdown(composants, avis, {}) == metrics.breakdown(composants, avis, {})


# ------------------------------------------- vulnérabilités distinctes

def advisory(vuln_id, purl="pkg:pypi/a@1", aliases=()):
    return {"vuln_id": vuln_id, "purl": purl, "aliases": list(aliases)}


def test_sans_alias_chaque_avis_est_une_vulnerabilite():
    result = metrics.distinct_vulnerabilities([advisory("GHSA-1"), advisory("GHSA-2")])
    assert result["reported"] == 2 and result["distinct"] == 2
    assert result["duplicate_records"] == 0


def test_deux_avis_alias_l_un_de_l_autre_comptent_pour_un():
    """OSV rapporte la même faille sous GHSA et sous PYSEC."""
    result = metrics.distinct_vulnerabilities(
        [advisory("GHSA-1", aliases=["PYSEC-1"]), advisory("PYSEC-1", aliases=["GHSA-1"])])
    assert result["reported"] == 2 and result["distinct"] == 1
    assert result["duplicate_records"] == 1


def test_une_chaine_d_alias_est_regroupee_entierement():
    result = metrics.distinct_vulnerabilities(
        [advisory("A", aliases=["B"]), advisory("B", aliases=["C"]), advisory("C")])
    assert result["distinct"] == 1


def test_un_alias_declare_d_un_seul_cote_suffit():
    """Le rapprochement n'exige pas que les deux se déclarent mutuellement."""
    result = metrics.distinct_vulnerabilities([advisory("A", aliases=["B"]), advisory("B")])
    assert result["distinct"] == 1


def test_le_meme_avis_sur_deux_paquets_reste_deux_elements_de_travail():
    """Il faudra corriger les deux paquets : les fusionner masquerait du travail."""
    result = metrics.distinct_vulnerabilities(
        [advisory("GHSA-1", purl="pkg:pypi/a@1"), advisory("GHSA-1", purl="pkg:pypi/b@2")])
    assert result["distinct"] == 2


def test_un_alias_vers_un_avis_absent_ne_cree_pas_de_vulnerabilite():
    result = metrics.distinct_vulnerabilities([advisory("A", aliases=["Z-jamais-rapporte"])])
    assert result["distinct"] == 1


def test_aucun_avis_donne_zero():
    result = metrics.distinct_vulnerabilities([])
    assert result["reported"] == 0 and result["distinct"] == 0


def test_la_note_dit_que_les_deux_comptages_sont_publies():
    assert "aucun ne remplace l'autre" in metrics.distinct_vulnerabilities([])["note"]
