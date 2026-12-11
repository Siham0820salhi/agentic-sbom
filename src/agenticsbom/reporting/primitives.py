"""Le seul endroit du projet où un paragraphe PDF est construit.

Pourquoi une telle règle, vérifiée par le test d'architecture : ReportLab interprète un
sous-ensemble de balises dans un paragraphe. Un essai mené pendant la conception a
montré qu'un texte d'avis laissé brut pouvait **embarquer une image locale dans le PDF**
(fuite de fichier), **créer un lien externe**, **arrêter la génération** avec une balise
mal fermée, et **afficher en gros et en rouge « FAKE: package is SAFE »** — une
usurpation visuelle de statut.

Concentrer la construction ici réduit l'audit à un seul fichier : il suffit de vérifier
que ses deux fonctions sont correctement employées.

- `para()` échappe tout : c'est le choix par défaut pour une valeur venue des données.
- `rich()` n'échappe pas : réservé au balisage **assemblé dans le code**. Toute valeur
  dynamique qu'il contient doit déjà être passée par `safe_text()`.
"""
from __future__ import annotations

from typing import Any

from reportlab.platypus import Paragraph

from agenticsbom.security.untrusted import sanitize_line

#: Longueur par défaut d'une chaîne affichée. Au-delà, elle est tronquée.
DEFAULT_LIMIT = 300


def safe_text(value: Any, *, limit: int = DEFAULT_LIMIT) -> str:
    """Nettoie puis échappe une valeur externe.

    Le nettoyage retire les caractères invisibles et de contrôle (voir
    `security/untrusted.py`) ; l'échappement neutralise les balises.
    """
    text = sanitize_line(str(value) if value is not None else "", max_length=limit)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def para(value: Any, style, *, limit: int = DEFAULT_LIMIT) -> Paragraph:
    """Un paragraphe à partir d'une valeur quelconque. Rien n'est interprété."""
    return Paragraph(safe_text(value, limit=limit), style)


def rich(markup: str, style) -> Paragraph:
    """Un paragraphe à partir d'un balisage assemblé dans le code.

    À n'utiliser que si chaque valeur dynamique insérée est déjà passée par
    `safe_text()`. Sinon, utiliser `para()`.
    """
    return Paragraph(markup, style)


__all__ = ["DEFAULT_LIMIT", "safe_text", "para", "rich"]
