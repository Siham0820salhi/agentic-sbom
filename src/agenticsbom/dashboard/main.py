"""Dashboard Streamlit : lecture seule sur les scans déjà produits.

Règles d'architecture respectées ici, et vérifiées par le test d'imports :

- le dashboard **n'exécute jamais** le graphe dans son processus et **ne contient aucun
  client LLM** : il lit des fichiers JSON écrits par `agenticsbom scan` ;
- il n'affiche **aucun contenu externe en markdown** : les textes d'avis, noms de
  paquets et chemins passent par `st.text`, `st.code` ou `st.dataframe`, jamais par
  `st.markdown`, qui interpréterait liens et images distantes ;
- `unsafe_allow_html` est interdit dans tout le projet.

Vocabulaire (étape 8 §2) : aucun « Safe », aucun « Not affected », **aucun vert** dans
une colonne de sécurité, et les lignes « Non démontré » et « Inconnu » sont visibles par
défaut.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Optional

import streamlit as st

STATUS_FR = {
    "REACHABLE": "Atteignable",
    "POTENTIALLY_USED": "Potentiellement utilisé",
    "NOT_DEMONSTRATED": "Non démontré",
    "UNKNOWN": "Inconnu",
}
PRIORITY_FR = {"CRITICAL": "Critique", "HIGH": "Élevée", "MEDIUM": "Moyenne",
               "LOW": "Faible", "UNKNOWN": "Non calculée"}
RUN_STATUS_FR = {
    "COMPLETED": "Terminé",
    "COMPLETED_PARTIAL": "Terminé — couverture partielle",
    "STOPPED_INSUFFICIENT_DATA": "Arrêté : données insuffisantes",
    "FAILED": "Échec", "CANCELLED": "Annulé", "RUNNING": "En cours",
    "QUEUED": "En attente", "WAITING_HUMAN": "En attente de revue",
}
QUALITY_FR = {"COMPLETE": "Complet", "PARTIAL": "Partiel",
              "INSUFFICIENT_DATA": "Données insuffisantes"}

TOOLTIPS = {
    "Atteignable": "Chemin d'usage pertinent démontré. Jamais produit au niveau paquet.",
    "Potentiellement utilisé": "Le paquet est importé. L'appel du code vulnérable n'est pas établi.",
    "Non démontré": "Aucun chemin démontré dans le périmètre analysé. Ce n'est PAS une preuve d'absence de risque.",
    "Inconnu": "Données insuffisantes pour conclure.",
}


@st.cache_data(show_spinner=False)
def load_scans(directory: str) -> dict[str, dict]:
    """Lit les scans d'un dossier. Un fichier illisible est signalé, jamais ignoré."""
    scans: dict[str, dict] = {}
    root = Path(directory)
    if not root.is_dir():
        return scans
    for path in sorted(root.rglob("*.json")):
        if path.name in ("sbom.cdx.json",):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            scans[f"{path.name} (illisible)"] = {}
            continue
        if isinstance(data, dict) and "metrics" in data:
            scans[data.get("scan_id") or path.stem] = data
    return scans


def chart_series(counts: Mapping[str, int], labels: Mapping[str, str]) -> dict[str, int]:
    """Prépare les données d'un graphique, en ne gardant que les séries non vides.

    Fonction pure, et c'est volontaire : un scan hors ligne n'a aucune priorité, et un
    graphique sans série fait planter Streamlit lorsqu'une couleur est imposée. Le
    garde-fou est donc testable sans lancer l'interface.
    """
    return {labels.get(key, key): value for key, value in counts.items() if value}


def bar(counts: Mapping[str, int], labels: Mapping[str, str], colour: str,
        empty_message: str) -> None:
    """Affiche un graphique, ou dit pourquoi il n'y en a pas. Jamais une zone vide."""
    series = chart_series(counts, labels)
    if not series:
        st.caption(empty_message)
        return
    st.bar_chart(series, horizontal=True, color=colour)


def kpi_row(report: dict) -> None:
    metrics = report["metrics"]
    before, after = metrics["alerts_by_presence"], metrics["alerts_after_reachability"]
    columns = st.columns(5)
    columns[0].metric("Composants", metrics["components"])
    columns[1].metric("Alertes par présence", before)
    columns[2].metric("Alertes à examiner", after)
    columns[3].metric("Dépriorisé",
                      f"{100.0 * (before - after) / before:.0f} %" if before else "n/a")
    columns[4].metric("Directes / transitives",
                      f"{metrics['direct']} / {metrics['transitive']}")


def page_overview(report: dict) -> None:
    st.subheader("Vue d'ensemble")
    kpi_row(report)

    st.caption("Déprioriser n'est pas écarter : une alerte « Non démontré » reste dans "
               "le rapport, classée plus bas. Les « Inconnu » comptent du côté du "
               "travail à faire.")

    counts = report["metrics"]["reachability"]
    st.write("**Atteignabilité**")
    bar(counts, STATUS_FR, "#b45309",
        "Aucune vulnérabilité analysée : il n'y a pas de statut à répartir.")
    for label, tip in TOOLTIPS.items():
        if counts.get([k for k, v in STATUS_FR.items() if v == label][0], 0):
            st.caption(f"{label} — {tip}")

    st.write("**Priorité de remédiation**")
    bar(report["metrics"].get("priority", {}), PRIORITY_FR, "#7f1d1d",
        "Aucun élément de remédiation : aucune vulnérabilité n'a été retenue.")

    wins = report["metrics"].get("quick_wins") or []
    if wins:
        st.write("**Premières mises à jour** — une correction, plusieurs avis")
        st.dataframe([{"Paquet": w["purl"].split("/")[-1], "Version": w["version"],
                       "Avis corrigés": w["fixes"]} for w in wins[:10]],
                     hide_index=True, width="stretch")


def page_sbom(report: dict) -> None:
    st.subheader("Inventaire des dépendances")
    quality = report["sbom"]["quality"]
    columns = st.columns(4)
    columns[0].metric("Qualité du SBOM", QUALITY_FR.get(quality["status"]))
    columns[1].metric("Composants", quality["n_components"])
    columns[2].metric("Versions exactes",
                      f'{quality["n_exact_versions"]} / {quality["n_components"]}')
    columns[3].metric("Versions inconnues", quality["n_unknown_versions"])
    st.text(quality["justification"])
    if quality.get("limitations"):
        st.write("**Limites de l'inventaire**")
        for limit in quality["limitations"]:
            st.text(f"• {limit}")
    st.dataframe(
        [{"Paquet": c["name"], "Version": c.get("version") or "inconnue",
          "Type": {"DIRECT": "Directe", "TRANSITIVE": "Transitive"}.get(
              c["dependency_type"], "Inconnu"),
          "Profondeur": c.get("depth"), "PURL": c["purl"]}
         for c in report["sbom"]["components"]],
        hide_index=True, width="stretch")


def page_vulnerabilities(report: dict) -> None:
    st.subheader("Vulnérabilités")
    findings = report.get("findings") or {}
    rows = []
    for vuln in report.get("vulnerabilities") or []:
        scores = [s["score"] for s in vuln.get("cvss") or []]
        finding = findings.get(f'{vuln["vuln_id"]}|{vuln["purl"]}') or {}
        rows.append({
            "Avis": vuln["vuln_id"],
            "Paquet": vuln["package"],
            "Version": vuln.get("installed_version") or "inconnue",
            "CVSS": max(scores) if scores else None,
            "Corrigé en": ", ".join(sorted({f["version"]
                                            for f in vuln.get("fixed_versions") or []})) or "aucune",
            "Atteignabilité": STATUS_FR.get(finding.get("status"), "Non analysé"),
        })
    rows.sort(key=lambda row: (-(row["CVSS"] or -1), row["Avis"]))

    choices = ["(toutes)"] + sorted({row["Atteignabilité"] for row in rows})
    selected = st.selectbox("Filtrer par atteignabilité", choices)
    shown = rows if selected == "(toutes)" else [r for r in rows
                                                 if r["Atteignabilité"] == selected]
    st.caption(f"{len(shown)} ligne(s) sur {len(rows)}. Les lignes « Non démontré » et "
               "« Inconnu » sont visibles par défaut.")
    st.dataframe(shown, hide_index=True, width="stretch")
    st.caption("Le nombre de bases ayant retourné une vulnérabilité n'est pas un nombre "
               "de confirmations indépendantes : une seule source a été interrogée.")


def page_reachability(report: dict) -> None:
    st.subheader("Atteignabilité")
    st.info("L'analyse est **statique et au niveau du paquet**. Le statut « Atteignable » "
            "n'est jamais produit : il faudrait démontrer que la fonction vulnérable est "
            "appelée. « Non démontré » signifie qu'aucun chemin n'a été démontré dans le "
            "périmètre examiné — ce n'est pas une preuve d'absence de risque.")
    findings = list((report.get("findings") or {}).values())
    used = [f for f in findings if f["status"] in ("REACHABLE", "POTENTIALLY_USED")]
    st.write(f"**Paquets dont l'usage est établi : {len(used)}**")
    rows = []
    for finding in used:
        evidence = finding.get("evidence") or []
        rows.append({
            "Avis": finding["vuln_id"],
            "Paquet": finding["purl"].split("/")[-1],
            "Statut": STATUS_FR.get(finding["status"]),
            "Niveau": "Niveau paquet",
            "Preuve": next((f'{e["file"]}:{e["line"]}' for e in evidence
                            if e.get("file")), "—"),
            "Chemin": next((e["detail"] for e in evidence
                            if e["kind"] == "DEPENDENCY_PATH"), "dépendance directe"),
        })
    st.dataframe(rows, hide_index=True, width="stretch")

    selected = st.selectbox("Voir le détail d'un résultat",
                            ["(aucun)"] + [f'{f["vuln_id"]} — {f["purl"]}'
                                           for f in findings])
    if selected != "(aucun)":
        finding = next(f for f in findings
                       if f'{f["vuln_id"]} — {f["purl"]}' == selected)
        st.write(f"**Statut** : {STATUS_FR.get(finding['status'])} "
                 f"({TOOLTIPS.get(STATUS_FR.get(finding['status']), '')})")
        st.write(f"**Confiance** : {finding['confidence']}")
        st.text(finding["confidence_justification"])
        if finding.get("analyzed_scope"):
            st.write("**Périmètre analysé**")
            for scope in finding["analyzed_scope"]:
                st.text(f"• {scope}")
        if finding.get("limitations"):
            st.write("**Limites**")
            for limit in finding["limitations"]:
                st.text(f"• {limit}")


def page_remediation(report: dict) -> None:
    st.subheader("Remédiation")
    st.caption("Les commandes sont **proposées, jamais exécutées** par le système. "
               "Chacune passe une liste blanche stricte. Les contraintes du projet ne "
               "sont pas vérifiées : chaque mise à jour demande une validation humaine.")
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    items = sorted((report.get("remediation") or {}).values(),
                   key=lambda i: (order.get(i["risk_priority"], 9), i["vuln_id"]))
    st.dataframe(
        [{"Avis": i["vuln_id"], "Paquet": i["purl"].split("/")[-1],
          "Priorité": PRIORITY_FR.get(i["risk_priority"]),
          "Règle appliquée": i["priority_rule"],
          "Version recommandée": i.get("recommended_version") or "aucune",
          "Validation humaine": "oui" if i["requires_human_validation"] else "non"}
         for i in items], hide_index=True, width="stretch")

    selected = st.selectbox("Voir une commande proposée",
                            ["(aucune)"] + [f'{i["vuln_id"]} — {i["purl"]}'
                                            for i in items if i.get("proposed_commands")])
    if selected != "(aucune)":
        item = next(i for i in items if f'{i["vuln_id"]} — {i["purl"]}' == selected)
        st.code("\n".join(item["proposed_commands"]), language="powershell")
        st.text(item["justification"])
        st.write("**Pourquoi une validation humaine est demandée**")
        for reason in item.get("human_validation_reasons") or []:
            st.text(f"• {reason}")


def page_audit(report: dict) -> None:
    st.subheader("Traçabilité")
    coverage = report["coverage"]
    st.write("**Couverture de cette analyse**")
    st.text(f"Sources interrogées      : {', '.join(coverage['sources_queried'])}")
    st.text(f"Sources non implémentées : {', '.join(coverage['sources_not_implemented'])}")
    st.text(f"Niveau d'atteignabilité  : {coverage['reachability_level']}")
    st.text(f"Modèle de langage        : {'utilisé' if coverage['llm_used'] else 'aucun'}")
    for note in coverage.get("notes") or []:
        st.text(f"• {note}")

    st.write("**Compteurs d'exécution**")
    st.dataframe([{"Indicateur": key, "Valeur": value}
                  for key, value in sorted((report.get("counters") or {}).items())],
                 hide_index=True, width="stretch")

    errors = report.get("errors") or []
    st.write(f"**Erreurs : {len(errors)}**")
    if errors:
        st.dataframe([{"Nœud": e["node"], "Catégorie": e["category"],
                       "Message": e["message"]} for e in errors],
                     hide_index=True, width="stretch")
    else:
        st.text("Aucune erreur enregistrée.")


PAGES = {
    "Vue d'ensemble": page_overview,
    "SBOM": page_sbom,
    "Vulnérabilités": page_vulnerabilities,
    "Atteignabilité": page_reachability,
    "Remédiation": page_remediation,
    "Traçabilité": page_audit,
}


def run(scans_directory: str = "output/scans") -> None:
    st.set_page_config(page_title="AgenticSBOM", page_icon="🛡", layout="wide")
    st.title("AgenticSBOM")
    st.caption("Analyse de la chaîne d'approvisionnement logicielle — lecture seule. "
               "Ce tableau de bord n'exécute aucun scan et n'appelle aucun modèle.")

    directory = st.sidebar.text_input("Dossier des scans", scans_directory)
    scans = load_scans(directory)
    if not scans:
        st.warning(f"Aucun scan trouvé dans « {directory} ».")
        st.write("Lancez d'abord une analyse :")
        st.code("agenticsbom scan --path C:\\chemin\\du\\projet --allow-any-path",
                language="powershell")
        return

    name = st.sidebar.selectbox("Scan", sorted(scans))
    report = scans[name]
    if not report:
        st.error("Ce fichier n'a pas pu être relu (format incompatible).")
        return

    status = report["status"]
    label = RUN_STATUS_FR.get(status, status)
    if status == "COMPLETED_PARTIAL":
        st.warning(f"**{label}** — la couverture est partielle, les résultats sont à "
                   "lire avec leurs limites.")
    elif status in ("FAILED", "STOPPED_INSUFFICIENT_DATA"):
        st.error(f"**{label}**")
    else:
        st.info(f"**{label}**")
    st.sidebar.text(f"Cible :\n{report['target']}")

    page = st.sidebar.radio("Page", list(PAGES))
    PAGES[page](report)


if __name__ == "__main__":
    run()
