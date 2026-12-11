"""Construit un second corpus, identique au premier mais décrit par un `uv.lock`.

    python evaluation/build_locked_corpus.py

Pourquoi ce corpus existe
-------------------------
La question de recherche porte sur les dépendances **transitives**. Or les quatre
projets du corpus d'origine sont décrits par un `requirements.txt`, qui ne porte aucun
graphe : leurs analyses comptent zéro dépendance transitive. Le mécanisme de graphe du
projet est implémenté et testé, mais il n'a jamais rencontré de données.

Ce script produit donc un **second jeu**, pas un remplacement. Le corpus d'origine
reste la configuration de référence et ses résultats publiés ne sont pas touchés.

Ce que le corpus d'origine révèle
---------------------------------
En l'examinant pour écrire ce script, on constate que `requirements.txt` y déclare des
paquets qui sont en réalité des dépendances d'autres paquets déclarés : `urllib3`,
`idna`, `certifi` et `chardet` sont des dépendances de `requests`. Le graphe avait été
**aplati à la main**. C'est la cause directe du zéro transitive, et non une limite du
code d'analyse.

Conflit traité
--------------
`requests==2.19.0` exige `urllib3>=1.21.1,<1.24`, alors que le corpus épingle
`urllib3==1.24.1`. `pip` installe cet ensemble sans se plaindre ; un vrai résolveur le
refuse. Lorsqu'une épingle rend la résolution impossible, elle est retirée et le paquet
revient par son parent, à une version compatible. Chaque retrait est **enregistré** dans
`locking.json`, jamais silencieux.

Les versions sont résolues en `lowest-direct` : à contrainte égale, le résolveur prend la
version la plus basse. Les dépendances transitives restent donc anciennes, donc
réellement vulnérables, ce qui est le point de l'expérience.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "evaluation" / "corpus"
TARGET = ROOT / "evaluation" / "corpus_locked"

#: Au-delà, on considère que la résolution ne converge pas.
MAX_RETRAITS = 5

#: Le résolveur annonce le conflit en nommant l'épingle fautive en dernier.
_CONFLIT = re.compile(r"your project depends on ([A-Za-z0-9._-]+)==")


def pyproject(nom: str, epingles: list[str]) -> str:
    lignes = "\n".join(f'    "{e}",' for e in epingles)
    return (f'[project]\nname = "{nom}"\nversion = "0.1.0"\n'
            f'requires-python = ">=3.8"\ndependencies = [\n{lignes}\n]\n')


def epingles_de(requirements: Path) -> list[str]:
    return [ligne.strip() for ligne in requirements.read_text(encoding="utf-8").splitlines()
            if ligne.strip() and not ligne.lstrip().startswith("#")]


def verrouille(dossier: Path, nom: str, epingles: list[str]) -> tuple[bool, list[dict], str]:
    """Tente la résolution, en retirant une épingle impossible à la fois."""
    retires: list[dict] = []
    courantes = list(epingles)
    for _ in range(MAX_RETRAITS + 1):
        (dossier / "pyproject.toml").write_text(pyproject(nom, courantes), encoding="utf-8")
        (dossier / "uv.lock").unlink(missing_ok=True)
        issue = subprocess.run(["uv", "lock", "--resolution", "lowest-direct"],
                               cwd=str(dossier), capture_output=True, text=True,
                               timeout=600)
        if issue.returncode == 0:
            return True, retires, issue.stdout.strip().splitlines()[-1] if issue.stdout else ""
        message = (issue.stderr or "") + (issue.stdout or "")
        trouves = _CONFLIT.findall(message)
        if not trouves:
            return False, retires, message.strip()[-300:]
        fautif = trouves[-1]
        epingle = next((e for e in courantes
                        if e.split("==")[0].lower().replace("_", "-")
                        == fautif.lower().replace("_", "-")), None)
        if epingle is None:
            return False, retires, f"épingle introuvable pour {fautif}"
        courantes.remove(epingle)
        retires.append({
            "epingle": epingle,
            "raison": "épingle incompatible avec une contrainte d'un paquet parent ; "
                      "le paquet revient comme dépendance transitive",
        })
    return False, retires, "trop de retraits successifs"


def main() -> int:
    if shutil.which("uv") is None:
        print("uv est introuvable. Installez-le avant de lancer ce script.",
              file=sys.stderr)
        return 2
    if not SOURCE.is_dir():
        print(f"corpus introuvable : {SOURCE}", file=sys.stderr)
        return 2

    TARGET.mkdir(parents=True, exist_ok=True)
    journal = {}
    echecs = 0

    for projet in sorted(p for p in SOURCE.iterdir() if p.is_dir()):
        nom = projet.name
        dossier = TARGET / nom
        if dossier.exists():
            shutil.rmtree(dossier)
        dossier.mkdir(parents=True)

        # Le code source est copié tel quel : l'analyse d'atteignabilité doit voir
        # exactement les mêmes imports que dans le corpus d'origine.
        for fichier in sorted(projet.glob("*.py")):
            shutil.copy2(fichier, dossier / fichier.name)
        requirements = projet / "requirements.txt"
        shutil.copy2(requirements, dossier / "requirements.txt.origine")

        epingles = epingles_de(requirements)
        print(f"{nom} : résolution de {len(epingles)} épingles ...", flush=True)
        ok, retires, detail = verrouille(dossier, nom, epingles)
        journal[nom] = {"declarees": len(epingles), "epingles_retirees": retires,
                        "resolu": ok, "detail": detail}
        if ok:
            paquets = (dossier / "uv.lock").read_text(encoding="utf-8").count("[[package]]")
            journal[nom]["paquets_verrouilles"] = paquets
            print(f"  {paquets} paquets verrouillés"
                  + (f", {len(retires)} épingle(s) retirée(s)" if retires else ""))
        else:
            echecs += 1
            print(f"  ÉCHEC : {detail}")

    (TARGET / "locking.json").write_text(
        json.dumps(journal, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\njournal écrit : {TARGET / 'locking.json'}")

    retraits = sum(len(v["epingles_retirees"]) for v in journal.values())
    if retraits:
        print(f"\n{retraits} épingle(s) retirée(s) pour rendre la résolution possible :")
        for nom, info in journal.items():
            for retrait in info["epingles_retirees"]:
                print(f"   {nom:12} {retrait['epingle']}")
        print("Ces paquets reviennent comme dépendances transitives de leur parent.")
    return 1 if echecs else 0


if __name__ == "__main__":
    raise SystemExit(main())
