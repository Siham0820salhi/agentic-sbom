"""Grype comme troisième source de vulnérabilités, et comme référence externe.

Grype est demandé par le sujet. Il tient ici deux rôles, et un seul des deux est une
nouveauté :

1. **une source de plus**, qui analyse le SBOM CycloneDX que le projet a produit ;
2. **la référence externe** dont l'absence était jusqu'ici la limite la plus citée du
   travail : pour la première fois, les résultats du projet peuvent être confrontés à
   ceux d'un outil indépendant, sur exactement le même inventaire.

Règles que ce module s'impose, et qui viennent de la consigne du projet :

- **aucun résultat n'est supprimé.** Un avis trouvé par OSV et absent de Grype reste
  dans le rapport, et réciproquement. La comparaison dit qui a vu quoi, elle n'arbitre
  pas ;
- **aucun dédoublonnage sans identité démontrée.** Deux avis ne sont réputés identiques
  que si leurs identifiants coïncident, directement ou par un alias que Grype publie
  lui-même. Un rapprochement par nom de paquet serait une supposition ;
- **Grype n'est jamais simulé.** Absent, il le dit et s'arrête ;
- sa sortie est une **donnée non fiable**, nettoyée avant d'entrer dans le programme.

Le nombre de bases ayant retourné un avis n'est **pas** un nombre de confirmations
indépendantes : OSV agrège déjà les avis GitHub, et Grype interroge la même base. Un
avis vu par les deux n'a pas été établi deux fois.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from agenticsbom.security.untrusted import sanitize_line
from agenticsbom.tools import runner

#: Un SBOM de gros projet s'analyse en quelques secondes ; au-delà, l'outil est bloqué.
DEFAULT_TIMEOUT_S = 300.0

#: Au-delà, on refuse de charger : ce n'est plus un rapport d'analyse.
MAX_MATCHES = 50_000

#: Sévérités que Grype publie, de la plus forte à la plus faible. Les siennes, pas les
#: nôtres : elles sont conservées telles quelles et jamais traduites en priorité, qui
#: reste calculée par nos propres règles.
SEVERITIES = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")


@dataclass
class GrypeMatch:
    """Un avis tel que Grype le rapporte, sans réinterprétation."""
    vuln_id: str
    package: str
    version: Optional[str]
    purl: Optional[str]
    severity: Optional[str]
    fixed_versions: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    data_source: Optional[str] = None

    @property
    def identifiers(self) -> set[str]:
        """Tous les identifiants sous lesquels cet avis peut être reconnu."""
        return {self.vuln_id, *self.aliases}


@dataclass
class GrypeResult:
    available: bool
    matches: list[GrypeMatch] = field(default_factory=list)
    tool_version: Optional[str] = None
    duration_s: float = 0.0
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.available and self.error is None


def available() -> bool:
    return runner.available("grype") is not None


def _clean(value: Any, limit: int = 200) -> Optional[str]:
    if value is None:
        return None
    text = sanitize_line(str(value), max_length=limit)
    return text or None


def parse(document: Mapping[str, Any]) -> tuple[list[GrypeMatch], Optional[str]]:
    """Lit le rapport JSON de Grype.

    Une entrée inexploitable est écartée plutôt que complétée par une valeur inventée :
    un avis sans identifiant n'est pas un avis.
    """
    raw = document.get("matches")
    if not isinstance(raw, list):
        return [], "le document ne contient pas de liste « matches »"
    if len(raw) > MAX_MATCHES:
        return [], f"document trop grand : {len(raw)} résultats"

    matches: list[GrypeMatch] = []
    for entry in raw:
        if not isinstance(entry, Mapping):
            continue
        vulnerability = entry.get("vulnerability")
        artifact = entry.get("artifact")
        if not isinstance(vulnerability, Mapping) or not isinstance(artifact, Mapping):
            continue
        vuln_id = _clean(vulnerability.get("id"), 80)
        package = _clean(artifact.get("name"), 200)
        if not vuln_id or not package:
            continue

        fix = vulnerability.get("fix")
        versions = fix.get("versions") if isinstance(fix, Mapping) else None
        fixed = [v for v in (_clean(x, 80) for x in (versions or [])) if v]

        related = entry.get("relatedVulnerabilities")
        aliases = []
        if isinstance(related, list):
            aliases = [v for v in (_clean(r.get("id"), 80) for r in related
                                   if isinstance(r, Mapping)) if v]

        matches.append(GrypeMatch(
            vuln_id=vuln_id, package=package,
            version=_clean(artifact.get("version"), 80),
            purl=_clean(artifact.get("purl"), 400),
            severity=_clean(vulnerability.get("severity"), 20),
            fixed_versions=sorted(set(fixed)), aliases=sorted(set(aliases)),
            data_source=_clean(vulnerability.get("dataSource"), 400)))
    return matches, None


def scan_sbom(sbom_path: Path, *, timeout_s: float = DEFAULT_TIMEOUT_S,
              run=runner.run) -> GrypeResult:
    """Analyse un SBOM CycloneDX déjà produit par le projet.

    On lui donne **notre** inventaire, pas le dossier du projet : les deux analyses
    portent ainsi exactement sur les mêmes composants, et un écart de résultats ne peut
    pas venir d'un écart d'inventaire.
    """
    if not available():
        return GrypeResult(available=False,
                           error="grype n'est pas installé sur ce poste, ou n'est pas "
                                 "dans le PATH de ce terminal")

    outcome = run("grype", [f"sbom:{sbom_path}", "-o", "json", "-q"],
                  timeout_s=timeout_s)
    if not outcome.ok:
        return GrypeResult(available=True, duration_s=outcome.duration_s,
                           error=outcome.error or
                           f"grype a échoué (code {outcome.returncode}) : "
                           f"{outcome.stderr.strip()[:300]}")
    if outcome.truncated:
        return GrypeResult(available=True, duration_s=outcome.duration_s,
                           error="sortie de grype tronquée : rapport non exploitable")

    try:
        document = json.loads(outcome.stdout)
    except ValueError as exc:
        return GrypeResult(available=True, duration_s=outcome.duration_s,
                           error=f"sortie de grype illisible : {exc}")
    if not isinstance(document, Mapping):
        return GrypeResult(available=True, duration_s=outcome.duration_s,
                           error="sortie de grype inattendue : objet JSON attendu")

    matches, error = parse(document)
    return GrypeResult(available=True, matches=matches,
                       tool_version=runner.version("grype"),
                       duration_s=outcome.duration_s, error=error)


def compare(ours: Sequence[Mapping[str, Any]],
            theirs: Sequence[GrypeMatch]) -> dict[str, Any]:
    """Confronte nos avis à ceux de Grype, sans en supprimer aucun.

    Le rapprochement se fait sur les **identifiants**, les nôtres comme leurs alias.
    Un avis que seul l'un des deux a vu est rapporté comme tel : c'est une question
    ouverte, pas une erreur attribuée à l'autre.
    """
    nos_ids: set[str] = set()
    for vulnerability in ours:
        identifier = vulnerability.get("vuln_id")
        if identifier:
            nos_ids.add(str(identifier))
        for alias in vulnerability.get("aliases") or []:
            nos_ids.add(str(alias))

    communs: list[str] = []
    eux_seuls: list[str] = []
    for match in theirs:
        (communs if match.identifiers & nos_ids else eux_seuls).append(match.vuln_id)

    vus_par_grype = {identifier for match in theirs for identifier in match.identifiers}
    nous_seuls = sorted(
        str(v.get("vuln_id")) for v in ours
        if not ({str(v.get("vuln_id"))} | {str(a) for a in (v.get("aliases") or [])})
        & vus_par_grype)

    severites = {name: 0 for name in SEVERITIES}
    for match in theirs:
        nom = (match.severity or "Unknown").capitalize()
        severites[nom] = severites.get(nom, 0) + 1

    return {
        "ours": len(ours),
        "grype": len(theirs),
        "both": len(sorted(set(communs))),
        "only_ours": nous_seuls[:50],
        "only_grype": sorted(set(eux_seuls))[:50],
        "n_only_ours": len(nous_seuls),
        "n_only_grype": len(set(eux_seuls)),
        "grype_severities": {k: v for k, v in severites.items() if v},
        "note": "Aucun avis n'est supprimé d'aucun côté. Le rapprochement se fait sur "
                "les identifiants et leurs alias, jamais sur le nom du paquet. Un avis "
                "vu par les deux outils n'a pas été établi deux fois : OSV agrège déjà "
                "les avis GitHub, que Grype interroge également.",
    }


__all__ = ["DEFAULT_TIMEOUT_S", "MAX_MATCHES", "SEVERITIES", "GrypeMatch",
           "GrypeResult", "available", "compare", "parse", "scan_sbom"]
