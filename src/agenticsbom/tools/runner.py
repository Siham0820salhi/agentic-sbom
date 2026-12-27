"""La porte unique d'exécution d'un outil externe.

Ce fichier et `worker/service.py` sont les deux seuls du projet autorisés à importer
`subprocess` — une règle du test d'architecture, écrite bien avant ce module. La règle
existait donc en attendant son fichier, ce qui empêchait l'effet de bord d'apparaître
ailleurs entre-temps.

Les garde-fous, qui viennent tous de la conception de l'étape 10 §6.4 :

- **liste blanche d'exécutables** : rien d'autre que `syft` et `grype` ne peut être
  lancé, et le nom est cherché dans le `PATH`, jamais construit depuis une entrée ;
- **arguments en liste**, jamais de chaîne remise à un interpréteur de commandes, et
  `shell=True` est interdit dans tout le projet ;
- **chaque argument est validé** : un argument qui ne ressemble pas à une option, à un
  chemin ou à une valeur simple est refusé avant le lancement ;
- **délai maximal** et **sortie bornée** : un outil qui ne rend pas la main, ou qui
  déverse, est arrêté ;
- **environnement épuré** : le processus fils reçoit le strict nécessaire. Il n'a aucune
  raison de voir une clé d'API, et il ne la verra pas ;
- **la sortie est une donnée non fiable** : elle est rendue telle quelle à l'appelant,
  qui doit la valider. Ce module ne l'interprète jamais.

Un échec est une **valeur de retour**, jamais une exception : un outil absent du poste
est une situation normale, pas une panne du scan.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Sequence

#: Les seuls exécutables que ce module acceptera de lancer.
ALLOWED = ("syft", "grype")

#: Au-delà, l'outil est considéré comme bloqué. Un inventaire de gros projet peut
#: demander une minute ; deux suffisent largement.
DEFAULT_TIMEOUT_S = 120.0

#: Au-delà, la sortie est tronquée. Un SBOM de gros projet tient très en deçà.
MAX_OUTPUT_BYTES = 32 * 1024 * 1024

#: Variables transmises au processus fils. Tout le reste est écarté, secrets compris.
#: `PATH` est nécessaire pour trouver les bibliothèques du système ; `SYSTEMROOT` et
#: `TEMP` le sont sous Windows, faute de quoi beaucoup d'outils refusent de démarrer.
PASSTHROUGH = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE",
               "LANG", "LC_ALL")

#: Forme acceptée pour un argument : option, chemin, ou valeur simple. Les caractères
#: qu'un interpréteur de commandes interprète sont absents de cette classe, ce qui rend
#: l'injection impossible même si l'appel passait un jour par un shell.
_ARGUMENT = re.compile(r"^[A-Za-z0-9 _.:,=+@/\\-]{1,4096}$")


class ToolRefused(ValueError):
    """L'appel a été refusé **avant** tout lancement."""


@dataclass
class ToolOutcome:
    """Résultat d'un lancement. `ok` ne dit rien de la pertinence de la sortie."""
    tool: str
    returncode: int
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    truncated: bool = False
    error: Optional[str] = None
    command: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and self.error is None


def available(tool: str) -> Optional[str]:
    """Le chemin de l'outil s'il est installé, sinon None.

    Sert à décider d'activer une fonctionnalité, jamais à construire une commande :
    c'est `run()` qui résout le chemin lui-même.
    """
    if tool not in ALLOWED:
        return None
    return shutil.which(tool)


def version(tool: str, *, timeout_s: float = 20.0) -> Optional[str]:
    """La version annoncée par l'outil, ou None s'il est absent ou muet.

    Enregistrer la version dans les résultats n'est pas cosmétique : deux versions de
    Syft n'inventorient pas forcément à l'identique.
    """
    outcome = run(tool, ["version"], timeout_s=timeout_s)
    if not outcome.ok:
        return None
    for line in outcome.stdout.splitlines():
        if line.lower().startswith("version:"):
            return line.split(":", 1)[1].strip()
    return outcome.stdout.strip().splitlines()[0] if outcome.stdout.strip() else None


def clean_environment() -> dict[str, str]:
    """L'environnement transmis au fils : le strict nécessaire.

    C'est la seule lecture de l'environnement hors de `config.py`, et le test
    d'architecture l'autorise explicitement pour ce fichier. Elle sert à **retirer**
    des variables, pas à en lire une en particulier.
    """
    return {name: os.environ[name] for name in PASSTHROUGH if name in os.environ}


def check_arguments(arguments: Sequence[str]) -> None:
    """Refuse un argument de forme inattendue, avant tout lancement."""
    for argument in arguments:
        if not isinstance(argument, str):
            raise ToolRefused(f"argument non textuel : {argument!r}")
        if not _ARGUMENT.match(argument):
            raise ToolRefused(f"argument refusé : {argument!r}")


def run(
    tool: str,
    arguments: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    runner=subprocess.run,
) -> ToolOutcome:
    """Lance un outil de la liste blanche et renvoie son résultat.

    Ne lève que si l'appel est **refusé** : un outil absent, en échec ou trop lent
    donne un `ToolOutcome` qui le dit.
    """
    if tool not in ALLOWED:
        raise ToolRefused(f"outil non autorisé : {tool!r}")
    check_arguments(arguments)

    chemin = shutil.which(tool)
    if chemin is None:
        return ToolOutcome(tool=tool, returncode=-1,
                           error=f"{tool} n'est pas installé sur ce poste")

    command = [chemin, *arguments]

    # Grype utilise sa base locale pendant les scans.
    # Les mises à jour sont effectuées séparément.
    env = clean_environment()

    if tool == "grype":
        # Utiliser le cache situé sur D: pour éviter de saturer C:.
        #env["GRYPE_DB_CACHE_DIR"] = r"D:\GrypeCache\db"
        #env["TEMP"] = r"D:\GrypeTemp"
        #env["TMP"] = r"D:\GrypeTemp"

        # Les mises à jour sont gérées séparément.
        env["GRYPE_DB_AUTO_UPDATE"] = "false"
        env["GRYPE_CHECK_FOR_APP_UPDATE"] = "false"

    from time import monotonic
    started = monotonic()
    try:
        completed = runner(command, capture_output=True, text=True, timeout=timeout_s,
                           cwd=str(cwd) if cwd else None, env=env,
                           shell=False)
    except subprocess.TimeoutExpired:
        return ToolOutcome(tool=tool, returncode=-1, command=command,
                           duration_s=round(monotonic() - started, 2),
                           error=f"{tool} a dépassé le délai de {timeout_s:.0f} s")
    except OSError as exc:
        return ToolOutcome(tool=tool, returncode=-1, command=command,
                           duration_s=round(monotonic() - started, 2),
                           error=f"{tool} n'a pas pu être lancé : {exc}")

    stdout = completed.stdout or ""
    stderr = completed.stderr or ""
    truncated = len(stdout.encode("utf-8", "replace")) > MAX_OUTPUT_BYTES
    if truncated:
        stdout = stdout.encode("utf-8", "replace")[:MAX_OUTPUT_BYTES].decode(
            "utf-8", "replace")
    return ToolOutcome(tool=tool, returncode=completed.returncode, stdout=stdout,
                       stderr=stderr[:4000], command=command, truncated=truncated,
                       duration_s=round(monotonic() - started, 2))


__all__ = ["ALLOWED", "DEFAULT_TIMEOUT_S", "MAX_OUTPUT_BYTES", "PASSTHROUGH",
           "ToolOutcome", "ToolRefused", "available", "check_arguments",
           "clean_environment", "run", "version"]
