"""Syft comme source d'inventaire complémentaire.

Syft est demandé par le sujet. Il est ici un **second avis** sur l'inventaire, jamais un
remplaçant : le générateur du projet reste la source des résultats, et Syft sert à voir
ce qu'il aurait manqué — ou ce qu'il compte en trop.

Ce que ce module ne fait pas, volontairement :

- il n'écrase aucun composant du SBOM produit par le projet ;
- il ne **simule jamais** Syft : si l'outil est absent, la fonction le dit et s'arrête.
  Une comparaison inventée serait pire qu'une comparaison absente ;
- il n'interprète pas la sortie au-delà de ce qu'il peut vérifier : un document que
  Syft n'aurait pas écrit au format attendu est refusé, pas deviné.

La sortie de Syft est une **donnée non fiable** : elle vient d'un outil tiers qui a lu
des fichiers que nous n'avons pas écrits. Les noms, versions et PURL sont donc nettoyés
avant d'entrer dans le reste du programme.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from agenticsbom.runtime.inventory import canonical
from agenticsbom.security.untrusted import sanitize_line
from agenticsbom.tools import runner

#: Format demandé à Syft. Il écrit du CycloneDX, mais à **sa** version de spécification,
#: qui n'est pas forcément la 1.5 que le projet exporte. On lit donc le document comme
#: une source de composants, pas comme un SBOM à republier.
OUTPUT_FORMAT = "cyclonedx-json"

#: Un inventaire de gros projet tient très en deçà ; au-delà, l'outil est bloqué.
DEFAULT_TIMEOUT_S = 180.0

#: Au-delà, on refuse de charger : un document de cette taille n'est pas un inventaire.
MAX_COMPONENTS = 20_000


@dataclass
class SyftComponent:
    name: str
    version: Optional[str]
    purl: Optional[str]

    @property
    def key(self) -> str:
        """Clé de comparaison : nom normalisé PEP 503, et version.

        La normalisation vient de `runtime.inventory`, celle que le reste du projet
        applique déjà. En écrire une seconde ici reviendrait à créer deux vérités sur
        ce qu'est le même paquet.
        """
        return f"{canonical(self.name)}@{self.version or '?'}"


@dataclass
class SyftResult:
    """Ce que Syft a dit, ou pourquoi il n'a rien dit."""
    available: bool
    components: list[SyftComponent] = field(default_factory=list)
    tool_version: Optional[str] = None
    spec_version: Optional[str] = None
    duration_s: float = 0.0
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.available and self.error is None


def available() -> bool:
    return runner.available("syft") is not None


def _clean(value: Any, limit: int = 200) -> Optional[str]:
    if value is None:
        return None
    text = sanitize_line(str(value), max_length=limit)
    return text or None


def parse(document: Mapping[str, Any]) -> tuple[list[SyftComponent], Optional[str]]:
    """Extrait les composants d'un document CycloneDX produit par Syft.

    Un composant sans nom exploitable est écarté et **compté** par l'appelant à travers
    l'écart de longueur : il n'est pas remplacé par une valeur inventée.
    """
    components: list[SyftComponent] = []
    raw = document.get("components")
    if not isinstance(raw, list):
        return components, "le document ne contient pas de liste « components »"
    if len(raw) > MAX_COMPONENTS:
        return components, f"document trop grand : {len(raw)} composants"

    for entry in raw:
        if not isinstance(entry, Mapping):
            continue

        # On conserve uniquement les composants logiciels de type library.
        # Les fichiers détectés par Syft (ex. /uv.lock) ne sont pas des paquets.
        component_type = _clean(entry.get("type"))

        # Ignorer les types explicitement différents de "library".
        # Accepter aussi les anciens documents et fixtures sans champ "type".
        if component_type is not None and component_type != "library":
            continue

        name = _clean(entry.get("name"))
        if not name:
            continue

        components.append(SyftComponent(
            name=name,
            version=_clean(entry.get("version"), 80),
            purl=_clean(entry.get("purl"), 400),
        ))
    return components, None


def scan(root: Path, *, timeout_s: float = DEFAULT_TIMEOUT_S,
         run=runner.run) -> SyftResult:
    """Lance Syft sur un dossier et renvoie les composants qu'il déclare.

    L'absence de Syft n'est pas une erreur : c'est un résultat, et il est dit.
    """
    if not available():
        return SyftResult(available=False,
                          error="syft n'est pas installé sur ce poste, ou n'est pas "
                                "dans le PATH de ce terminal")

    outcome = run("syft", ["scan", f"dir:{root}", "-o", OUTPUT_FORMAT, "-q"],
                  timeout_s=timeout_s)
    if not outcome.ok:
        return SyftResult(available=True, duration_s=outcome.duration_s,
                          error=outcome.error or
                          f"syft a échoué (code {outcome.returncode}) : "
                          f"{outcome.stderr.strip()[:300]}")
    if outcome.truncated:
        return SyftResult(available=True, duration_s=outcome.duration_s,
                          error="sortie de syft tronquée : inventaire non exploitable")

    try:
        document = json.loads(outcome.stdout)
    except ValueError as exc:
        return SyftResult(available=True, duration_s=outcome.duration_s,
                          error=f"sortie de syft illisible : {exc}")
    if not isinstance(document, Mapping):
        return SyftResult(available=True, duration_s=outcome.duration_s,
                          error="sortie de syft inattendue : objet JSON attendu")

    components, error = parse(document)
    return SyftResult(available=True, components=components,
                      tool_version=runner.version("syft"),
                      spec_version=_clean(document.get("specVersion"), 20),
                      duration_s=outcome.duration_s, error=error)



def compare(ours: Sequence[Any],
            theirs: Sequence[SyftComponent]) -> dict[str, Any]:
    """Compare notre inventaire à celui de Syft, sans trancher.

    Accepte les composants sous forme de dictionnaires ou de modèles
    Pydantic, sans modifier les objets d'origine.
    """

    def ours_key(component: Any) -> str:
        if isinstance(component, Mapping):
            name = component.get("name")
            version = component.get("version")
        else:
            name = getattr(component, "name", None)
            version = getattr(component, "version", None)

        normalized_name = canonical(str(name or ""))
        return f"{normalized_name}@{version or '?'}"

    nous = {ours_key(component) for component in ours}
    eux = {component.key for component in theirs}

    return {
        "ours": len(nous),
        "syft": len(eux),
        "common": len(nous & eux),
        "only_ours": sorted(nous - eux)[:50],
        "only_syft": sorted(eux - nous)[:50],
        "n_only_ours": len(nous - eux),
        "n_only_syft": len(eux - nous),
        "note": (
            "Aucun des deux inventaires n'est déclaré juste. Syft lit "
            "les fichiers présents sur le disque ; le projet lit un "
            "fichier de verrouillage. Un verrou portant plusieurs "
            "résolutions conditionnelles d'un même paquet explique "
            "une partie des écarts."
        ),
    }


__all__ = ["DEFAULT_TIMEOUT_S", "MAX_COMPONENTS", "OUTPUT_FORMAT", "SyftComponent",
           "SyftResult", "available", "compare", "parse", "scan"]
