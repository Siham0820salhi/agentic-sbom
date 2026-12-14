"""Lancement d'un scan dans un **sous-processus**.

Le tableau de bord ne doit jamais exécuter le graphe dans son propre processus
(décision 005 de l'architecture). Trois raisons, et elles sont toutes vérifiables :

- Streamlit rejoue son script à chaque interaction ; un scan lancé dans ce processus
  serait relancé ou interrompu à la moindre action de l'utilisateur ;
- un scan doit survivre à un rafraîchissement du navigateur ;
- un plantage du scan ne doit pas emporter l'interface.

Ce module est, avec `tools/runner.py`, l'un des deux seuls endroits autorisés à lancer
un processus. Le test d'architecture le vérifie, et le tableau de bord n'a le droit
d'importer **que** ce fichier du paquet `worker`.

Sécurité : les arguments sont passés en **liste**, jamais via un interpréteur de
commandes, et le chemin à analyser est validé avant d'être transmis.
"""
from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

#: Au-delà, on considère que le scan ne répond plus. Un gros projet avec NVD activé
#: peut demander plusieurs minutes, d'où une valeur généreuse.
DEFAULT_TIMEOUT_S = 900.0

#: Un identifiant de scan devient un nom de dossier : il doit rester simple.
_SAFE_SCAN_ID = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")


@dataclass
class ScanOutcome:
    """Résultat d'un lancement. Un échec est une valeur, pas une exception."""
    scan_id: str
    returncode: int
    output: str
    duration_s: float
    scan_json: Optional[Path] = None
    report_html: Optional[Path] = None
    report_pdf: Optional[Path] = None
    sbom_json: Optional[Path] = None
    grype_json: Optional[Path] = None
    started_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc))

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and self.scan_json is not None


def is_valid_scan_id(scan_id: str) -> bool:
    """Un identifiant devient un nom de dossier : ni séparateur, ni chemin relatif."""
    return (bool(scan_id) and len(scan_id) <= 64
            and set(scan_id) <= _SAFE_SCAN_ID
            and scan_id not in (".", ".."))


def build_command(
    path: str,
    scan_id: str,
    *,
    use_nvd: bool = False,
    nvd_max: int = 10,
    use_syft: bool = False,
    use_grype: bool = False,
    allow_any_path: bool = True,
    python: Optional[str] = None,
) -> list[str]:
    """La commande exacte qui sera lancée. Construite en liste, jamais en chaîne."""
    if not is_valid_scan_id(scan_id):
        raise ValueError(f"identifiant de scan invalide : {scan_id!r}")
    command = [python or sys.executable, "-m", "agenticsbom.cli", "scan",
               "--path", str(path), "--scan-id", scan_id]
    if allow_any_path:
        command.append("--allow-any-path")
    if use_nvd:
        command += ["--nvd", "--nvd-max", str(int(nvd_max))]
    if use_syft:
        command.append("--syft")

    if use_grype:
        command.append("--grype")
    return command


def build_report_command(scan_json: Path, *, python: Optional[str] = None) -> list[str]:
    """La commande qui régénère les rapports d'un scan déjà produit.

    Le tableau de bord ne peut pas fabriquer le PDF : la couche `reporting` ne lui est
    pas accessible, et c'est voulu — l'interface affiche, elle ne produit pas. Elle
    demande donc le document au même exécutable que le scan.
    """
    return [python or sys.executable, "-m", "agenticsbom.cli", "report",
            "--scan-json", str(scan_json)]


class ScanService:
    """Démarre des scans et retrouve leurs résultats.

    Le service ne lit jamais les résultats lui-même : il rend les chemins des fichiers
    produits, que l'appelant relit par la couche prévue pour cela.
    """

    def __init__(self, output_root: Path, *, runner=subprocess.run):
        self.output_root = Path(output_root)
        self.runner = runner

    def artifacts(self, scan_id: str) -> dict[str, Optional[Path]]:
        """Les fichiers produits par un scan, ou None pour ceux qui manquent."""
        directory = self.output_root / scan_id
        names = {"scan_json": "scan.json", "report_html": "rapport.html",
                 "report_pdf": "rapport.pdf", "sbom_json": "sbom.cdx.json","grype_json": "grype-results.json",}
        return {key: (directory / name) if (directory / name).is_file() else None
                for key, name in names.items()}

    def start(
        self,
        path: str,
        scan_id: str,
        *,
        use_nvd: bool = False,
        nvd_max: int = 10,
        use_syft: bool = False,
        use_grype: bool = False,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        cwd: Optional[Path] = None,
    ) -> ScanOutcome:
        """Lance le scan et attend sa fin. Ne lève pas sur un échec du scan."""
        command = build_command(
            path,
            scan_id,
            use_nvd=use_nvd,
            nvd_max=nvd_max,
            use_syft=use_syft,
            use_grype=use_grype,
        )
        started = datetime.now(timezone.utc)
        try:
            completed = self.runner(command, capture_output=True, text=True,
                                    timeout=timeout_s,
                                    cwd=str(cwd) if cwd else None)
            output = (completed.stdout or "") + (completed.stderr or "")
            returncode = completed.returncode
        except subprocess.TimeoutExpired:
            output = (f"Le scan a dépassé le délai de {timeout_s:.0f} s et a été "
                      "interrompu. Les résultats partiels ne sont pas conservés.")
            returncode = -1
        except OSError as exc:
            output = f"Le scan n'a pas pu être lancé : {exc}"
            returncode = -1

        duration = (datetime.now(timezone.utc) - started).total_seconds()
        found = self.artifacts(scan_id)
        return ScanOutcome(scan_id=scan_id, returncode=returncode, output=output,
                           duration_s=round(duration, 1), started_at=started, **found)

    def build_reports(self, scan_id: str, *, timeout_s: float = 120.0,
                      cwd: Optional[Path] = None) -> ScanOutcome:
        """Régénère les rapports d'un scan existant, sans rejouer l'analyse.

        Sert aux scans produits avant l'arrivée du PDF : leurs chiffres sont intacts,
        seul le document manque.
        """
        if not is_valid_scan_id(scan_id):
            raise ValueError(f"identifiant de scan invalide : {scan_id!r}")
        source = self.output_root / scan_id / "scan.json"
        started = datetime.now(timezone.utc)
        if not source.is_file():
            return ScanOutcome(scan_id=scan_id, returncode=-1, duration_s=0.0,
                               output=f"Aucun résultat à mettre en forme : {source} "
                                      "est introuvable.", started_at=started,
                               **self.artifacts(scan_id))
        try:
            completed = self.runner(build_report_command(source), capture_output=True,
                                    text=True, timeout=timeout_s,
                                    cwd=str(cwd) if cwd else None)
            output = (completed.stdout or "") + (completed.stderr or "")
            returncode = completed.returncode
        except subprocess.TimeoutExpired:
            output = f"La mise en forme a dépassé le délai de {timeout_s:.0f} s."
            returncode = -1
        except OSError as exc:
            output = f"La mise en forme n'a pas pu être lancée : {exc}"
            returncode = -1
        duration = (datetime.now(timezone.utc) - started).total_seconds()
        return ScanOutcome(scan_id=scan_id, returncode=returncode, output=output,
                           duration_s=round(duration, 1), started_at=started,
                           **self.artifacts(scan_id))

    def known_scans(self) -> list[str]:
        if not self.output_root.is_dir():
            return []
        return sorted(p.name for p in self.output_root.iterdir()
                      if p.is_dir() and (p / "scan.json").is_file())


__all__ = ["DEFAULT_TIMEOUT_S", "ScanOutcome", "ScanService", "build_command",
           "build_report_command", "is_valid_scan_id"]
