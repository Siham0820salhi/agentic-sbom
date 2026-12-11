"""Répartition des résultats entre dépendances directes et transitives.

Pourquoi ce module existe : la question de recherche porte sur le risque des
dépendances **transitives**. Tant qu'un rapport ne distingue pas les avis portant sur
une dépendance directe de ceux portant sur une transitive, il ne répond pas à la
question qu'il prétend poser.

Le calcul porte sur les données **déjà sérialisées** du rapport, et non sur les objets
typés. C'est volontaire : la même fonction sert au moment du scan et pour relire un
`scan.json` écrit auparavant, sans dupliquer la règle de comptage et sans risquer
qu'elle diverge entre les deux chemins.

Fonction pure : aucun réseau, aucun fichier, aucune horloge.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

#: Les trois familles possibles. `UNKNOWN` existe parce qu'un `requirements.txt` ne dit
#: pas si un paquet a été choisi ou entraîné : l'ignorer reviendrait à trancher sans
#: preuve.
FAMILIES = ("DIRECT", "TRANSITIVE", "UNKNOWN")

#: Statuts comptant du côté du travail restant. `UNKNOWN` en fait partie : ne pas
#: savoir n'est pas une bonne nouvelle.
STILL_TO_EXAMINE = ("REACHABLE", "POTENTIALLY_USED", "UNKNOWN")


def _family(component: Mapping[str, Any]) -> str:
    value = str(component.get("dependency_type") or "UNKNOWN").upper()
    return value if value in FAMILIES else "UNKNOWN"


def _empty() -> dict[str, Any]:
    return {"components": 0, "alerts": 0, "still_to_examine": 0,
            "reachability": {}, "max_depth": None}


def breakdown(
    components: Sequence[Mapping[str, Any]],
    vulnerabilities: Sequence[Mapping[str, Any]],
    findings: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Compte composants, avis et atteignabilité, par famille de dépendance.

    Un avis dont le paquet est introuvable dans l'inventaire est compté en `UNKNOWN`
    plutôt qu'écarté : un avis qui disparaît d'un total est un avis qu'on ne traitera
    jamais.
    """
    familles = {name: _empty() for name in FAMILIES}

    par_purl: dict[str, str] = {}
    for component in components:
        famille = _family(component)
        familles[famille]["components"] += 1
        purl = component.get("purl")
        if purl:
            par_purl[purl] = famille
        profondeur = component.get("depth")
        if isinstance(profondeur, int):
            courant = familles[famille]["max_depth"]
            familles[famille]["max_depth"] = (profondeur if courant is None
                                              else max(courant, profondeur))

    for vulnerability in vulnerabilities:
        purl = vulnerability.get("purl")
        famille = par_purl.get(purl, "UNKNOWN")
        entree = familles[famille]
        entree["alerts"] += 1
        finding = findings.get(f'{vulnerability.get("vuln_id")}|{purl}') or {}
        statut = str(finding.get("status") or "UNANALYSED")
        entree["reachability"][statut] = entree["reachability"].get(statut, 0) + 1
        if statut in STILL_TO_EXAMINE:
            entree["still_to_examine"] += 1

    return familles


def distinct_vulnerabilities(
    vulnerabilities: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Combien de vulnérabilités **distinctes** derrière les avis rapportés.

    OSV rapporte une même faille sous plusieurs espaces de noms : la même vulnérabilité
    revient en `GHSA-…` et en `PYSEC-…`, chacune se déclarant alias de l'autre. Compter
    les avis revient donc à compter certaines failles deux fois.

    Les alias forment un graphe ; chaque composante connexe est une vulnérabilité. Le
    regroupement se fait **par paquet** : le même avis touchant deux paquets reste deux
    éléments de travail, parce qu'il faudra corriger les deux.

    Ce comptage ne remplace pas celui des avis : les deux sont publiés. Un avis rapporté
    par deux sources n'a pas été confirmé deux fois, et une faille comptée deux fois
    n'est pas deux fois plus grave.
    """
    par_paquet: dict[str, list[Mapping[str, Any]]] = {}
    for vulnerability in vulnerabilities:
        par_paquet.setdefault(str(vulnerability.get("purl")), []).append(vulnerability)

    distincts = 0
    for groupe in par_paquet.values():
        distincts += len(_clusters(groupe))
    rapportes = len(vulnerabilities)
    return {
        "reported": rapportes,
        "distinct": distincts,
        "duplicate_records": rapportes - distincts,
        "note": "Un avis rapporté sous deux espaces de noms (GHSA et PYSEC par "
                "exemple) décrit une seule vulnérabilité. Les deux comptages sont "
                "publiés : aucun ne remplace l'autre.",
    }


def _clusters(vulnerabilities: Sequence[Mapping[str, Any]]) -> set[str]:
    """Les composantes connexes du graphe des alias, pour un même paquet."""
    parent: dict[str, str] = {}

    def racine(identifier: str) -> str:
        parent.setdefault(identifier, identifier)
        while parent[identifier] != identifier:
            parent[identifier] = parent[parent[identifier]]
            identifier = parent[identifier]
        return identifier

    def unir(a: str, b: str) -> None:
        ra, rb = racine(a), racine(b)
        if ra != rb:
            parent[ra] = rb

    for vulnerability in vulnerabilities:
        identifier = str(vulnerability.get("vuln_id"))
        racine(identifier)
        for alias in vulnerability.get("aliases") or []:
            unir(identifier, str(alias))
    return {racine(str(v.get("vuln_id"))) for v in vulnerabilities}


def has_graph(breakdown_result: Mapping[str, Mapping[str, Any]]) -> bool:
    """Le graphe a-t-il réellement été observé ?

    Répond `False` pour un projet décrit par un `requirements.txt` : le mécanisme
    transitif existe, mais il n'a rien rencontré. Distinguer les deux cas évite de
    présenter une absence de données comme un résultat.
    """
    return breakdown_result.get("TRANSITIVE", {}).get("components", 0) > 0


__all__ = ["FAMILIES", "STILL_TO_EXAMINE", "breakdown",
           "distinct_vulnerabilities", "has_graph"]
