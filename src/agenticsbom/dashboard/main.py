"""Tableau de bord Streamlit.

Règles d'architecture respectées ici, et vérifiées par le test d'imports :

- le tableau de bord **n'exécute jamais** le graphe dans son processus et **ne contient
  aucun client LLM** : il lit des fichiers JSON écrits par `agenticsbom scan`. Lancer une
  analyse depuis l'interface reste possible, mais passe par `worker.service`, qui
  démarre un **sous-processus** — seul import autorisé du paquet `worker` ;
- il ne produit pas non plus les rapports : la couche `reporting` ne lui est pas
  accessible. Un PDF manquant est **demandé** au même exécutable, jamais fabriqué ici ;
- il n'affiche **aucun contenu externe en markdown** : les textes d'avis, noms de
  paquets et chemins passent par `st.text`, `st.code` ou `st.dataframe`, jamais par
  `st.markdown`, qui interpréterait liens et images distantes ;
- `unsafe_allow_html` est interdit dans tout le projet.

Vocabulaire (étape 8 §2) : aucun « Safe », aucun « Not affected », **aucun vert** dans
une colonne de sécurité, et les lignes « Non démontré » et « Inconnu » sont visibles par
défaut.

Apparence : le thème sombre est défini dans `.streamlit/config.toml`, avec sa variante
claire. Aucune couleur n'est écrite en dur dans une balise — le projet n'en produit
pas — et les seules teintes choisies ici sont celles des graphiques, qui s'adaptent au
thème actif.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Optional

import streamlit as st

from agenticsbom.worker.service import ScanService, build_command, is_valid_scan_id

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

#: Teintes des graphiques, par thème. Jamais de vert : le vert se lit « sans danger »,
#: et l'analyse ne produit jamais cette conclusion.
PALETTES = {
    "dark": {"accent": "#f87171", "warn": "#fbbf24"},
    "light": {"accent": "#7f1d1d", "warn": "#b45309"},
}

#: Fichiers téléchargeables depuis l'interface : libellé, nom et type.
ARTIFACTS = [
    ("report_pdf", "Rapport PDF", "rapport.pdf", "application/pdf"),
    ("report_html", "Rapport HTML", "rapport.html", "text/html"),
    ("sbom_json", "SBOM CycloneDX", "sbom.cdx.json", "application/json"),
    ("grype_json", "Résultats détaillés Grype", "grype-results.json", "application/json"),
    ("scan_json", "Données brutes", "scan.json", "application/json"),
]


def palette() -> dict[str, str]:
    """Les couleurs du thème actif. Le thème clair reste accessible via le menu."""
    try:
        active = st.context.theme.type
    except Exception:  # hors exécution Streamlit, ou version sans `context`
        active = "dark"
    return PALETTES.get(active or "dark", PALETTES["dark"])


@st.cache_data(show_spinner=False)

def load_scans(directory: str) -> dict[str, dict]:
    """Lit les scans et leurs résultats Grype associés."""
    scans: dict[str, dict] = {}
    root = Path(directory)

    if not root.is_dir():
        return scans

    for path in sorted(root.rglob("*.json")):
        if path.name in ("sbom.cdx.json", "grype-results.json"):
            continue

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            scans[f"{path.name} (illisible)"] = {}
            continue

        if isinstance(data, dict) and "metrics" in data:
            grype_path = path.with_name("grype-results.json")

            if grype_path.is_file():
                try:
                    data["grype_results"] = json.loads(
                        grype_path.read_text(encoding="utf-8")
                    )
                except (OSError, ValueError):
                    data["grype_results"] = []
            else:
                data["grype_results"] = []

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
    columns[0].metric("Composants", metrics["components"], border=True)
    columns[1].metric("Alertes par présence", before, border=True)
    columns[2].metric("Alertes à examiner", after,
                      delta=f"{after - before}" if before else None,
                      delta_color="inverse", border=True)
    columns[3].metric("Dépriorisé",
                      f"{100.0 * (before - after) / before:.0f} %" if before else "n/a",
                      border=True)
    columns[4].metric("Directes / transitives",
                      f"{metrics['direct']} / {metrics['transitive']}", border=True)


def page_overview(report: dict) -> None:
    st.subheader("Vue d'ensemble")
    kpi_row(report)

    st.caption("Déprioriser n'est pas écarter : une alerte « Non démontré » reste dans "
               "le rapport, classée plus bas. Les « Inconnu » comptent du côté du "
               "travail à faire.")

    colours = palette()
    left, right = st.columns(2)
    with left.container(border=True):
        st.write("**Atteignabilité**")
        counts = report["metrics"]["reachability"]
        bar(counts, STATUS_FR, colours["warn"],
            "Aucune vulnérabilité analysée : il n'y a pas de statut à répartir.")
        for label, tip in TOOLTIPS.items():
            if counts.get([k for k, v in STATUS_FR.items() if v == label][0], 0):
                st.caption(f"{label} — {tip}")

    with right.container(border=True):
        st.write("**Priorité de remédiation**")
        bar(report["metrics"].get("priority", {}), PRIORITY_FR, colours["accent"],
            "Aucun élément de remédiation : aucune vulnérabilité n'a été retenue.")

    wins = report["metrics"].get("quick_wins") or []
    if wins:
        with st.container(border=True):
            st.write("**Premières mises à jour** — une correction, plusieurs avis")
            st.dataframe([{"Paquet": w["purl"].split("/")[-1], "Version": w["version"],
                           "Avis corrigés": w["fixes"]} for w in wins[:10]],
                         hide_index=True, width="stretch")


def page_sbom(report: dict) -> None:
    st.subheader("Inventaire des dépendances")
    quality = report["sbom"]["quality"]
    columns = st.columns(4)
    columns[0].metric("Qualité du SBOM", QUALITY_FR.get(quality["status"]), border=True)
    columns[1].metric("Composants", quality["n_components"], border=True)
    columns[2].metric("Versions exactes",
                      f'{quality["n_exact_versions"]} / {quality["n_components"]}',
                      border=True)
    columns[3].metric("Versions inconnues", quality["n_unknown_versions"], border=True)
    with st.container(border=True):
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



def page_grype(report: dict) -> None:
    """Affiche les résultats détaillés de l'analyse Grype."""
    st.header("Comparaison Grype")
    st.caption(
        "Résultats du scanner Grype sur le SBOM généré. "
        "Ces résultats sont indépendants des alertes OSV."
    )

    grype_info = report.get("grype") or {}
    matches = report.get("grype_results") or []

    if not grype_info.get("queried"):
        st.info(
            "Grype n'a pas été exécuté pour cette analyse. "
            "Relancez un scan avec l'option --grype."
        )
        return

    if not grype_info.get("available"):
        st.warning(
            "Grype n'est pas disponible ou son exécution a échoué."
        )
        if grype_info.get("error"):
            st.caption(str(grype_info["error"]))
        return

    # Indicateurs principaux
    total = len(matches)
    columns = st.columns(4)

    severity_levels = ["Critical", "High", "Medium", "Low"]
    severity_counts = {
        level: sum(
            1 for match in matches
            if str(match.get("severity", "")).lower() == level.lower()
        )
        for level in severity_levels
    }

    columns[0].metric("Vulnérabilités détectées", total)
    columns[1].metric("Critical", severity_counts["Critical"])
    columns[2].metric("High", severity_counts["High"])
    columns[3].metric(
        "Medium / Low",
        severity_counts["Medium"] + severity_counts["Low"],
    )

    st.divider()

    if not matches:
        st.success("Grype n'a détecté aucune vulnérabilité.")
        return

    # Répartition par sévérité
    st.subheader("Répartition par sévérité")
    st.bar_chart(severity_counts)

    # Tableau détaillé
    st.subheader("Vulnérabilités détectées par Grype")

    rows = []
    for match in matches:
        if not isinstance(match, dict):
            continue

        fixed = match.get("fixed_versions") or []
        rows.append({
            "Identifiant": match.get("vuln_id", "N/A"),
            "Package": match.get("package", "N/A"),
            "Version": match.get("version", "N/A"),
            "Sévérité": match.get("severity", "Unknown"),
            "Versions corrigées": (
                ", ".join(map(str, fixed))
                if isinstance(fixed, list)
                else str(fixed)
            ),
            "Source": match.get("data_source", "N/A"),
        })

    if rows:
        st.dataframe(
            rows,
            use_container_width=True,
            hide_index=True,
        )

    st.caption(
        f"Version Grype : {grype_info.get('tool_version') or 'Inconnue'} "
        f"— Durée : {grype_info.get('duration_s', 0):.2f} s. "
        "Les résultats complets sont disponibles dans grype-results.json."
    )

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
        with st.container(border=True):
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
        with st.container(border=True):
            st.code("\n".join(item["proposed_commands"]), language="powershell")
            st.text(item["justification"])
            st.write("**Pourquoi une validation humaine est demandée**")
            for reason in item.get("human_validation_reasons") or []:
                st.text(f"• {reason}")


def page_audit(report: dict) -> None:
    st.subheader("Traçabilité")
    coverage = report["coverage"]
    with st.container(border=True):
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


# ------------------------------------------------------------- nouveau scan

def scan_form(directory: str) -> None:
    """Analyser un projet depuis l'interface.

    L'analyse tourne dans un **sous-processus** : Streamlit rejoue son script à chaque
    interaction, et un scan lancé ici serait relancé ou interrompu à la moindre action.
    """
    st.subheader("Analyser un projet")
    st.caption("Indiquez le dossier du projet à examiner. L'analyse interroge OSV.dev "
               "et n'envoie que des noms et des versions de paquets — jamais votre code.")

    service = ScanService(Path(directory))
    with st.form("nouveau_scan"):
        path = st.text_input("Dossier du projet", placeholder=r"C:\chemin\du\projet")
        scan_id = st.text_input("Nom de l'analyse", value="mon-projet",
                                help="Il devient le nom du dossier de résultats : "
                                     "lettres, chiffres, tiret, point.")
        columns = st.columns(2)
        use_nvd = columns[0].toggle(
            "Enrichir avec NVD", value=False,
            help="Ajoute les scores CVSS et les correspondances CPE disponibles. "
                 "Le nombre de CVE sélectionnées est limité par le plafond ci-dessous. "
                 "Le connecteur espace les requétes selon la configuration NVD.")

        nvd_max = columns[1].number_input(
            "Nombre maximal de CVE sélectionnées par NVD",
            1, 100, 10,
            disabled=not use_nvd,
        )

        st.divider()
        st.write("**Outils externes d'analyse**")

        tool_columns = st.columns(2)

        use_syft = tool_columns[0].toggle(
            "Activer Syft",
            value=True,
            help="Demander à Syft un second inventaire logiciel pour comparer le SBOM.",
        )

        use_grype = tool_columns[1].toggle(
            "Activer Grype",
            value=True,
            help="Analyser le SBOM avec Grype pour détecter les vulnérabilités.",
        )

        submitted = st.form_submit_button(
            "Lancer l'analyse",
            type="primary",
        )

    if not submitted:
        st.caption("La même analyse en ligne de commande :")
        st.code("agenticsbom scan --path C:\\chemin\\du\\projet --scan-id mon-projet "
                "--allow-any-path", language="powershell")
        return

    if not path.strip():
        st.error("Indiquez d'abord le dossier du projet à analyser.")
        return
    if not is_valid_scan_id(scan_id):
        st.error("Nom d'analyse refusé : lettres, chiffres, tiret, tiret bas et point "
                 "uniquement, 64 caractères au plus. Il devient un nom de dossier.")
        return
    if not Path(path).is_dir():
        st.error("Ce dossier est introuvable depuis ce poste.")
        return

    command = build_command(
        path,
        scan_id,
        use_nvd=use_nvd,
        nvd_max=nvd_max,
        use_syft=use_syft,
        use_grype=use_grype,
    )

    st.code(" ".join(command), language="powershell")
    with st.status("Analyse en cours — SBOM, OSV.dev, atteignabilité, remédiation…",
                   expanded=False) as status:
        outcome = service.start(
            path,
            scan_id,
            use_nvd=use_nvd,
            nvd_max=int(nvd_max),
            use_syft=use_syft,
            use_grype=use_grype,
        )
        st.text(outcome.output[-4000:] or "(aucune sortie)")
        status.update(
            label=f"Analyse terminée en {outcome.duration_s:.0f} s"
            if outcome.ok else "L'analyse n'a pas abouti",
            state="complete" if outcome.ok else "error")

    if not outcome.ok:
        st.error("Aucun résultat n'a été produit. Le détail de la sortie est ci-dessus.")
        return

    load_scans.clear()
    st.success(f"Résultats écrits dans « {Path(directory) / scan_id} ». "
               "Sélectionnez cette analyse dans le menu de gauche pour la consulter.")


def downloads(directory: str, scan_id: str) -> None:
    """Les fichiers produits, téléchargeables. Le PDF manquant est demandé, pas fabriqué."""
    if not is_valid_scan_id(scan_id):
        return  # nom venu d'un fichier hors convention : aucun dossier à ouvrir
    service = ScanService(Path(directory))
    found = service.artifacts(scan_id)
    if not any(found.values()):
        return
    st.sidebar.write("**Rapports**")

    if found["report_pdf"] is None and found["scan_json"] is not None:
        st.sidebar.caption("Aucun PDF pour cette analyse.")
        if st.sidebar.button("Générer le rapport PDF", width="stretch"):
            with st.spinner("Mise en forme du rapport…"):
                outcome = service.build_reports(scan_id)
            if outcome.report_pdf is None:
                st.sidebar.error("La mise en forme a échoué.")
                st.sidebar.text(outcome.output[-500:])
                return
            found = service.artifacts(scan_id)

    for key, label, filename, mime in ARTIFACTS:
        path = found.get(key)
        if path is None:
            continue
        st.sidebar.download_button(
            label, data=path.read_bytes(), file_name=f"{scan_id}-{filename}",
            mime=mime, width="stretch")


PAGES = {
    "Vue d'ensemble": page_overview,
    "SBOM": page_sbom,
    "Vulnérabilités": page_vulnerabilities,
    "Comparaison Grype": page_grype,
    "Atteignabilité": page_reachability,
    "Remédiation": page_remediation,
    "Traçabilité": page_audit,
}

NEW_SCAN = "Analyser un projet"


def status_banner(report: dict) -> None:
    status = report["status"]
    label = RUN_STATUS_FR.get(status, status)
    if status == "COMPLETED_PARTIAL":
        st.warning(f"**{label}** — la couverture est partielle, les résultats sont à "
                   "lire avec leurs limites.")
    elif status in ("FAILED", "STOPPED_INSUFFICIENT_DATA"):
        st.error(f"**{label}**")
    else:
        st.info(f"**{label}**")


def syft_banner(report: dict) -> None:
    """Affiche le résultat de l'inventaire complémentaire Syft."""
    syft_info = report.get("syft") or {}
    status = syft_info.get("status")

    # Compatibilité avec les anciens rapports sans champ status.
    if not status:
        if not syft_info.get("queried"):
            status = "NOT_REQUESTED"
        elif syft_info.get("available"):
            status = "OK"
        else:
            status = "UNAVAILABLE"

    st.subheader("Inventaire complémentaire Syft")

    if status == "NOT_REQUESTED":
        st.info(
            "Syft n'a pas été demandé pendant cette analyse. "
            "Le rapport repose sur l'inventaire principal."
        )
        return

    if status == "UNAVAILABLE":
        st.warning(
            "Syft n'est pas disponible. "
            "L'analyse a continué sans son inventaire complémentaire."
        )
        if syft_info.get("error"):
            st.text(str(syft_info["error"]))
        return

    if status == "FAILED":
        st.warning(
            "L'exécution de Syft a échoué. "
            "L'analyse a continué sans son inventaire complémentaire."
        )
        if syft_info.get("error"):
            st.text(str(syft_info["error"]))
        return

    if status != "OK":
        st.warning(f"Statut Syft non reconnu : {status}")
        return

    components = syft_info.get("components") or []
    if not isinstance(components, list):
        components = []

    # Indicateurs de l'exécution Syft.
    columns = st.columns(3)
    columns[0].metric(
        "Composants trouvés",
        syft_info.get("n_components", len(components)),
        border=True,
    )
    columns[1].metric(
        "Version Syft",
        syft_info.get("tool_version") or "Inconnue",
        border=True,
    )

    try:
        duration = float(syft_info.get("duration_s") or 0.0)
    except (TypeError, ValueError):
        duration = 0.0

    columns[2].metric(
        "Durée du scan",
        f"{duration:.2f} s",
        border=True,
    )

    st.caption(
        "Cet inventaire est complémentaire au SBOM principal. "
        "Il ne démontre pas les relations directes ou transitives "
        "entre les composants."
    )

    if not components:
        st.info(
            "Syft a terminé correctement, mais aucun composant "
            "n'a été trouvé."
        )
        return

    rows = []
    for component in components:
        if not isinstance(component, dict):
            continue

        rows.append({
            "Paquet": component.get("name") or "Inconnu",
            "Version": component.get("version") or "Inconnue",
            "PURL": component.get("purl") or "Non disponible",
        })

    if rows:
        st.write("**Composants détectés par Syft**")
        st.dataframe(
            rows,
            hide_index=True,
            width="stretch",
        )
    else:
        st.info("Aucun composant exploitable dans le résultat Syft.")


def run(scans_directory: str = "output/scans") -> None:
    st.set_page_config(page_title="AgenticSBOM", page_icon="🛡", layout="wide",
                       initial_sidebar_state="expanded")
    st.title("AgenticSBOM")
    st.caption("Risque réel des dépendances transitives — SBOM, vulnérabilités, "
               "atteignabilité, remédiation.")
    badges = st.columns(4)
    badges[0].badge("Aucun modèle de langage", icon=":material/smart_toy:", color="gray")
    badges[1].badge("Atteignabilité niveau paquet", icon=":material/layers:", color="gray")
    badges[2].badge("Source : OSV.dev", icon=":material/database:", color="gray")
    badges[3].badge("Commandes proposées, jamais exécutées",
                    icon=":material/terminal:", color="gray")
    st.divider()

    directory = st.sidebar.text_input("Dossier des scans", scans_directory)
    scans = load_scans(directory)

    # Analyser passe en premier : sur un poste neuf, il n'y a encore rien à lire.
    page = st.sidebar.radio("Page", [NEW_SCAN] + list(PAGES),
                            index=1 if scans else 0)

    if page == NEW_SCAN:
        scan_form(directory)
        return

    if not scans:
        st.warning(f"Aucune analyse trouvée dans « {directory} ».")
        st.write(f"Utilisez « {NEW_SCAN} » dans le menu de gauche, ou la ligne de "
                 "commande :")
        st.code("agenticsbom scan --path C:\\chemin\\du\\projet --allow-any-path",
                language="powershell")
        return

    name = st.sidebar.selectbox("Analyse", sorted(scans))
    report = scans[name]
    if not report:
        st.error("Ce fichier n'a pas pu être relu (format incompatible).")
        return

    status_banner(report)
    syft_banner(report)

    st.sidebar.text(f"Cible :\n{report['target']}")
    downloads(directory, name)
    PAGES[page](report)


if __name__ == "__main__":
    run()
