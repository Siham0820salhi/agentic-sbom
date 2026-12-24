"""Le rapport d'analyse, en HTML autonome et en français.

HTML plutôt que PDF : aucune dépendance, aucune police à embarquer, et le navigateur
produit un PDF avec Ctrl+P si le jury en veut un. Le fichier est **autonome** — styles
et figures à l'intérieur — donc il s'ouvre partout et se transmet en un seul fichier.

Les règles de vocabulaire du projet s'appliquent ici :

- les mots « sûr », « non affecté », « résolu », « propre » ne sont jamais employés
  comme statut ;
- `NOT_DEMONSTRATED` est traduit par « Non démontré », suivi de sa mise en garde ;
- aucun vert dans les figures de sécurité ;
- tout contenu venu de l'extérieur passe par un échappement avant d'être affiché, donc
  aucun texte d'avis ne peut injecter de balise.
"""
from __future__ import annotations

import html
from datetime import datetime
from typing import Any, Mapping, Optional, Sequence

from agenticsbom.reporting import charts

#: Vocabulaire, défini une seule fois (voir docs/step9 §4).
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
    "COMPLETED_PARTIAL": "Terminé avec couverture partielle",
    "STOPPED_INSUFFICIENT_DATA": "Arrêté : données insuffisantes",
    "FAILED": "Échec",
    "CANCELLED": "Annulé",
    "RUNNING": "En cours",
    "QUEUED": "En attente",
    "WAITING_HUMAN": "En attente de revue humaine",
}
QUALITY_FR = {"COMPLETE": "Complet", "PARTIAL": "Partiel",
              "INSUFFICIENT_DATA": "Données insuffisantes"}

MAX_ROWS = 60

STYLE = """
:root { --ink:#1f2937; --muted:#6b7280; --line:#e5e7eb; --bg:#ffffff;
        --warn:#fef3c7; --warnline:#d97706; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", system-ui, sans-serif; color: var(--ink);
       background: var(--bg); margin: 0 auto; max-width: 960px; padding: 32px 24px 80px;
       line-height: 1.55; }
h1 { font-size: 1.9rem; margin: 0 0 4px; }
h2 { font-size: 1.25rem; margin: 40px 0 10px; padding-bottom: 6px;
     border-bottom: 2px solid var(--line); }
h3 { font-size: 1rem; margin: 22px 0 6px; }
.subtitle { color: var(--muted); margin: 0 0 24px; }
.banner { background: var(--warn); border-left: 5px solid var(--warnline);
          padding: 14px 18px; margin: 18px 0 8px; border-radius: 4px; }
.banner strong { display:block; margin-bottom:4px; }
.tiles { display: flex; flex-wrap: wrap; gap: 12px; margin: 18px 0; }
.tile { flex: 1 1 150px; border: 1px solid var(--line); border-radius: 6px;
        padding: 12px 14px; }
.tile .value { font-size: 1.7rem; font-weight: 600; }
.tile .label { color: var(--muted); font-size: .82rem; }
table { border-collapse: collapse; width: 100%; font-size: .88rem; margin: 10px 0 4px; }
th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--line);
         vertical-align: top; }
th { background: #f8fafc; font-weight: 600; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
code, .mono { font-family: Consolas, "Courier New", monospace; font-size: .85rem; }
.note { color: var(--muted); font-size: .85rem; margin: 6px 0 0; }
.empty { color: var(--muted); font-style: italic; }
ul.limits { margin: 6px 0 0; padding-left: 20px; }
ul.limits li { margin: 3px 0; }
.svg-title { font: 600 12px "Segoe UI", sans-serif; fill: #374151; }
.svg-label { font: 12px "Segoe UI", sans-serif; fill: #374151; }
.svg-value { font: 600 12px "Segoe UI", sans-serif; fill: #374151; }
footer { margin-top: 50px; border-top: 1px solid var(--line); padding-top: 12px;
         color: var(--muted); font-size: .8rem; }
@media print { body { max-width: none; padding: 0 12mm; } h2 { page-break-after: avoid; } }
"""


def esc(value: Any) -> str:
    """Tout contenu externe passe par ici : aucune balise ne peut être injectée."""
    return html.escape(str(value), quote=True)


def _tile(value: Any, label: str) -> str:
    return (f'<div class="tile"><div class="value">{esc(value)}</div>'
            f'<div class="label">{esc(label)}</div></div>')


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]],
           numeric: Sequence[int] = ()) -> str:
    if not rows:
        return '<p class="empty">Aucune ligne.</p>'
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = []
    for row in rows:
        cells = "".join(
            f'<td class="num">{esc(cell)}</td>' if index in numeric
            else f"<td>{esc(cell)}</td>"
            for index, cell in enumerate(row))
        body.append(f"<tr>{cells}</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _truncation(total: int, shown: int, criterion: str) -> str:
    if total <= shown:
        return ""
    return (f'<p class="note">Tableau tronqué : {shown} lignes affichées sur {total}, '
            f'triées par {esc(criterion)}. La liste complète est dans l\'export JSON.</p>')


def render(report: Mapping[str, Any], *, generated_at: Optional[datetime] = None) -> str:
    """Produit le rapport complet à partir du dictionnaire de scan."""
    metrics = report["metrics"]
    quality = report["sbom"]["quality"]
    coverage = report["coverage"]
    status = report["status"]
    findings = report.get("findings") or {}
    remediation = report.get("remediation") or {}
    vulnerabilities = report.get("vulnerabilities") or []
    stamp = (generated_at or datetime.now()).strftime("%d/%m/%Y %H:%M")

    before = metrics["alerts_by_presence"]
    after = metrics["alerts_after_reachability"]
    reduction = f"{100.0 * (before - after) / before:.0f} %" if before else "n/a"

    parts: list[str] = []
    add = parts.append

    # ------------------------------------------------------------ 1. couverture
    add(f"<h1>Rapport d'analyse de la chaîne d'approvisionnement</h1>")
    add(f'<p class="subtitle">Cible : <span class="mono">{esc(report["target"])}</span>'
        f' &middot; Scan <span class="mono">{esc(report["scan_id"])}</span>'
        f' &middot; Généré le {esc(stamp)} &middot; AgenticSBOM '
        f'{esc(report.get("tool_version", "0.1.0"))}</p>')

    reasons = []
    if status != "COMPLETED":
        if coverage.get("sources_not_implemented"):
            reasons.append("sources non interrogées : "
                           + ", ".join(coverage["sources_not_implemented"]))
        if quality["status"] != "COMPLETE":
            reasons.append(f"qualité du SBOM : {QUALITY_FR.get(quality['status'])}")
        if report.get("errors"):
            reasons.append(f"{len(report['errors'])} erreur(s) de nœud")
    add('<div class="banner"><strong>Fiabilité de ce rapport</strong>'
        f'Statut d\'exécution : <b>{esc(RUN_STATUS_FR.get(status, status))}</b>. '
        f'Qualité du SBOM : <b>{esc(QUALITY_FR.get(quality["status"], quality["status"]))}</b>. '
        f'Mode LLM : <b>aucun appel à un modèle de langage</b>. '
        f'Niveau d\'analyse d\'atteignabilité : <b>niveau paquet</b>.'
        + (f'<br>Motifs de couverture partielle : {esc(" ; ".join(reasons))}.'
           if reasons else "")
        + '</div>')

    # ------------------------------------------------------------- 2. synthèse
    add("<h2>1. Résumé exécutif</h2>")
    add('<div class="tiles">'
        + _tile(metrics["components"], "composants")
        + _tile(before, "alertes par présence")
        + _tile(after, "alertes à examiner")
        + _tile(reduction, "dépriorisé")
        + "</div>")
    add(charts.comparison_bars(before, after))
    add('<p class="note"><b>Déprioriser n\'est pas écarter.</b> Une alerte '
        '« Non démontré » reste dans ce rapport ; elle est classée plus bas parce '
        "qu'aucun chemin d'usage n'a été démontré dans le périmètre examiné. "
        "Les résultats « Inconnu » comptent du côté du travail à faire.</p>")

    if not vulnerabilities:
        conclusive = quality["status"] == "COMPLETE" and not coverage.get(
            "sources_not_implemented")
        add("<p>" + ("Aucune vulnérabilité connue dans les sources couvertes."
                     if conclusive else
                     "Aucune vulnérabilité trouvée, <b>non concluant</b> : la couverture "
                     "est partielle.") + "</p>")

    # --------------------------------------------------------------- 3. SBOM
    add("<h2>2. Inventaire des dépendances (SBOM)</h2>")
    add('<div class="tiles">'
        + _tile(quality["n_components"], "composants")
        + _tile(quality["n_direct"], "directes")
        + _tile(quality["n_transitive"], "transitives")
        + _tile(f'{quality["n_exact_versions"]} / {quality["n_components"]}',
                "versions exactes")
        + "</div>")
    add(f"<p>{esc(quality['justification'])}</p>")
    if quality.get("limitations"):
        add("<ul class='limits'>"
            + "".join(f"<li>{esc(limit)}</li>" for limit in quality["limitations"])
            + "</ul>")
    components = report["sbom"]["components"]
    rows = [(c["name"], c.get("version") or "inconnue",
             "Directe" if c["dependency_type"] == "DIRECT"
             else ("Transitive" if c["dependency_type"] == "TRANSITIVE" else "Inconnu"),
             c.get("depth") if c.get("depth") is not None else "—")
            for c in components[:MAX_ROWS]]
    add(_table(["Paquet", "Version", "Type", "Profondeur"], rows, numeric=(3,)))
    add(_truncation(len(components), len(rows), "ordre alphabétique du PURL"))

    # Inventaire complémentaire fourni par Syft (sans remplacer le SBOM).
    syft_info = report.get("syft") or {}
    syft_status = syft_info.get("status")

    # Compatibilité avec les anciens rapports qui n'ont pas de champ status.
    if not syft_status:
        if not syft_info.get("queried"):
            syft_status = "NOT_REQUESTED"
        elif syft_info.get("available"):
            syft_status = "OK"
        else:
            syft_status = "UNAVAILABLE"

    add("<h3>Inventaire complémentaire Syft</h3>")

    if syft_status == "NOT_REQUESTED":
        add('<p class="empty">Syft n’a pas été demandé pour cette analyse.</p>')

    elif syft_status == "UNAVAILABLE":
        error = syft_info.get("error") or "Outil Syft introuvable."
        add(f'<p class="empty">Syft était indisponible : {esc(error)}. '
            "L’analyse a continué sans son inventaire complémentaire.</p>")

    elif syft_status == "FAILED":
        error = syft_info.get("error") or "Erreur non précisée."
        add(f'<p class="empty">L’exécution de Syft a échoué : {esc(error)}. '
            "L’analyse a continué sans son inventaire complémentaire.</p>")

    elif syft_status == "OK":
        syft_components = syft_info.get("components") or []
        add('<div class="tiles">'
            + _tile(syft_info.get("n_components", len(syft_components)),
                    "composants Syft")
            + _tile(syft_info.get("tool_version") or "Inconnue",
                    "version Syft")
            + _tile(f'{syft_info.get("duration_s", 0.0):.2f} s',
                    "durée du scan")
            + "</div>")

        if syft_components:
            syft_rows = [
                (
                    component.get("name") or "Inconnu",
                    component.get("version") or "Inconnue",
                    component.get("purl") or "Non disponible",
                )
                for component in syft_components[:MAX_ROWS]
            ]
            add(_table(
                ["Paquet", "Version", "PURL"],
                syft_rows,
            ))
            add(_truncation(
                len(syft_components),
                len(syft_rows),
                "inventaire Syft",
            ))
        else:
            add('<p class="empty">Syft a terminé correctement, '
                "mais n’a trouvé aucun composant.</p>")

        add('<p class="note">Cet inventaire est complémentaire. '
            "Il ne démontre pas les relations directes ou transitives "
            "entre les composants et ne remplace pas le SBOM principal.</p>")

    else:
        add(f'<p class="empty">Statut Syft non reconnu : '
            f'{esc(syft_status)}.</p>')


    # ------------------------------------------------------- 4. vulnérabilités
    add("<h2>3. Vulnérabilités détectées</h2>")
    add(charts.severity_bars(metrics.get("severity", {})))
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3,
                     "NONE": 4, "UNRATED": 5}

    def worst_score(entry: Mapping[str, Any]) -> float:
        scores = [s["score"] for s in entry.get("cvss") or []]
        return max(scores) if scores else -1.0

    ordered = sorted(vulnerabilities, key=lambda v: (-worst_score(v), v["vuln_id"]))
    rows = []
    for vuln in ordered[:MAX_ROWS]:
        score = worst_score(vuln)
        key = f'{vuln["vuln_id"]}|{vuln["purl"]}'
        finding = findings.get(key) or {}
        fixed = ", ".join(sorted({f["version"] for f in vuln.get("fixed_versions") or []}))
        rows.append((vuln["vuln_id"], vuln["package"],
                     vuln.get("installed_version") or "inconnue",
                     f"{score:g}" if score >= 0 else "non notée",
                     fixed or "aucune",
                     STATUS_FR.get(finding.get("status"), "Non analysé")))
    add(_table(["Avis", "Paquet", "Version installée", "CVSS", "Corrigé en",
                "Atteignabilité"], rows, numeric=(3,)))
    add(_truncation(len(vulnerabilities), len(rows), "score CVSS décroissant"))
    add('<p class="note">Le nombre de bases ayant retourné une vulnérabilité ne '
    "représente pas un nombre de confirmations indépendantes : les bases de "
    "vulnérabilités peuvent partager ou redistribuer les mêmes avis. "
    "Les résultats doivent être interprétés en tenant compte du chevauchement "
    "entre les sources interrogées.</p>")

    # ---------------------------------------------------------- 5. résultats Grype
    add("<h2>4. Comparaison et résultats détaillés de Grype</h2>")

    grype_info = report.get("grype") or {}
    grype_results = report.get("grype_results") or []

    if not grype_info.get("queried"):
        add('<p class="empty">Grype n’a pas été utilisé pendant cette analyse.</p>')

    elif not grype_info.get("available"):
        error = grype_info.get("error") or "Aucun détail fourni."
        add(f'<p class="empty">Grype était indisponible : {esc(error)}</p>')

    else:
        comparison = grype_info.get("comparison") or {}
        severities = comparison.get("grype_severities") or {}


        add('<div class="tiles">'
            + _tile(grype_info.get("n_matches", len(grype_results)),
                    "Résultats Grype")
            + _tile(comparison.get("both", 0),
                    "Correspondances ID / alias")
            + _tile(comparison.get("n_only_grype", 0),
                    "Uniquement Grype")
            + _tile(comparison.get("n_only_ours", 0),
                    "Uniquement AgenticSBOM")
            + '</div>')

        add('<p class="note">La comparaison repose sur les identifiants '
            'de vulnérabilité et leurs alias. Une correspondance ne constitue '
            'pas une confirmation indépendante ni une preuve d’exploitabilité.</p>')



        if severities:
            severity_rows = [
                (label, severities.get(key, 0))
                for key, label in [
                    ("Critical", "Critique"),
                    ("High", "Élevée"),
                    ("Medium", "Moyenne"),
                    ("Low", "Faible"),
                ]
            ]
            add(_table(
                ["Sévérité Grype", "Nombre d’avis"],
                severity_rows,
                numeric=(1,),
            ))

        if grype_results:
            severity_order = {
                "critical": 0,
                "high": 1,
                "medium": 2,
                "low": 3,
            }

            ordered_grype = sorted(
                grype_results,
                key=lambda item: (
                    severity_order.get(
                        str(item.get("severity") or "").lower(), 4
                    ),
                    str(item.get("vuln_id") or ""),
                    str(item.get("package") or ""),
                    str(item.get("version") or ""),
                ),
            )

            rows = []
            for match in ordered_grype[:MAX_ROWS]:
                fixed = match.get("fixed_versions") or []
                rows.append((
                    match.get("vuln_id") or "Inconnu",
                    match.get("package") or "Inconnu",
                    match.get("version") or "inconnue",
                    match.get("severity") or "Inconnue",
                    ", ".join(map(str, fixed)) or "Non précisé",
                    match.get("data_source") or "Non précisée",
                ))

            add(_table(
                ["Avis", "Paquet", "Version", "Sévérité",
                 "Corrigé en", "Source"],
                rows,
            ))
            add(_truncation(
                len(grype_results),
                len(rows),
                "sévérité décroissante puis identifiant",
            ))
            add('<p class="note">Résultats complets disponibles dans '
                '<code>grype-results.json</code>.</p>')

        else:
            add('<p class="empty">Aucun résultat détaillé Grype disponible.</p>')

        add('<p class="note">Les sévérités affichées proviennent de Grype. '
            'Elles ne remplacent pas les priorités calculées par AgenticSBOM.</p>')

   
    # ------------------------------------------------------- 5. atteignabilité
    add("<h2>5. Analyse d'atteignabilité</h2>")
    add(charts.reachability_bars(metrics["reachability"]))
    add("<p>L'analyse est <b>statique et au niveau du paquet</b> : elle constate qu'un "
        "paquet est importé par le code analysé, elle ne démontre pas que la fonction "
        "vulnérable est appelée. Le statut <b>« Atteignable » n'est donc jamais "
        "produit</b>. Un statut « Non démontré » signifie qu'aucun chemin d'usage n'a "
        "été démontré dans le périmètre examiné : <b>ce n'est pas une preuve d'absence "
        "de risque</b>.</p>")
    used = [f for f in findings.values()
            if f["status"] in ("REACHABLE", "POTENTIALLY_USED")]
    rows = []
    for finding in used[:MAX_ROWS]:
        evidence = finding.get("evidence") or []
        where = next((f'{e["file"]}:{e["line"]}' for e in evidence if e.get("file")), "—")
        path = next((e["detail"] for e in evidence
                     if e["kind"] == "DEPENDENCY_PATH"), "")
        rows.append((finding["vuln_id"], finding["purl"].split("/")[-1],
                     STATUS_FR.get(finding["status"]), where,
                     path or "dépendance directe"))
    add("<h3>Paquets dont l'usage est établi</h3>")
    add(_table(["Avis", "Paquet", "Statut", "Preuve (fichier:ligne)",
                "Chemin de dépendance"], rows))
    add(_truncation(len(used), len(rows), "ordre de découverte"))

    # --------------------------------------------------------- 6. remédiation
    add("<h2>6. Priorisation et plan de remédiation</h2>")
    add(charts.priority_bars(metrics.get("priority", {})))
    add("<p>La priorité est <b>ordinale et auditable</b> : chaque ligne porte "
        "l'identifiant de la règle appliquée et les faits qu'elle a utilisés. "
        "Il n'existe <b>aucun score de sécurité global</b>, qui donnerait une fausse "
        "précision. Une priorité est une aide à la décision, pas une preuve "
        "d'exploitabilité.</p>")
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    items = sorted(remediation.values(),
                   key=lambda i: (order.get(i["risk_priority"], 9), i["vuln_id"]))
    rows = [(item["vuln_id"], item["purl"].split("/")[-1],
             PRIORITY_FR.get(item["risk_priority"], item["risk_priority"]),
             item["priority_rule"],
             item.get("recommended_version") or "aucune",
             ", ".join(item.get("proposed_commands") or []) or "—")
            for item in items[:MAX_ROWS]]
    add(_table(["Avis", "Paquet", "Priorité", "Règle appliquée", "Version recommandée",
                "Commande proposée"], rows))
    add(_truncation(len(items), len(rows), "priorité décroissante"))
    human_validation_items = [
        item for item in items
        if item.get("requires_human_validation", False)
    ]

    if human_validation_items:
        add("<h3>Validations humaines requises</h3>")
        add("<ul>")
        for item in human_validation_items[:MAX_ROWS]:
            package = item["purl"].split("/")[-1]
            add(
                f"<li><b>{esc(package)}</b> "
                f"({esc(item['vuln_id'])})"
            )
            reasons = item.get("human_validation_reasons") or [
                "Une validation humaine est nécessaire."
            ]
            add("<ul>")
            for reason in reasons:
                add(f"<li>{esc(str(reason))}</li>")
            add("</ul></li>")
        add("</ul>")
        add(_truncation(
            len(human_validation_items),
            min(len(human_validation_items), MAX_ROWS),
            "validations humaines"
        ))
    add('<p class="note">Les commandes sont <b>proposées, jamais exécutées</b> par le '
        "système, et chacune passe une liste blanche stricte. Les contraintes du projet "
        "ne sont pas vérifiées (aucun résolveur n'est lancé) : chaque mise à jour "
        "demande une validation humaine.</p>")

    wins = metrics.get("quick_wins") or []
    if wins:
        add("<h3>Premières mises à jour (une correction, plusieurs avis)</h3>")
        add(_table(["Paquet", "Version", "Avis corrigés"],
                   [(w["purl"].split("/")[-1], w["version"], w["fixes"])
                    for w in wins[:12]], numeric=(2,)))

    # ------------------------------------------------------------ 7. limites
    add("<h2>7. Limites de cette analyse</h2>")
    add("<ul class='limits'>")
    add(f"<li>Sources interrogées : <b>{esc(', '.join(coverage['sources_queried']))}</b>. "
        f"Non interrogées : {esc(', '.join(coverage['sources_not_implemented']))}.</li>")
    add("<li>Atteignabilité au <b>niveau paquet</b> : le statut « Atteignable » n'est "
        "jamais produit.</li>")
    add("<li>Analyse <b>statique</b> : les imports dynamiques, la réflexion et le "
        "chargement de greffons échappent à l'analyse.</li>")
    add("<li><b>Aucun modèle de langage</b> n'a été utilisé pour produire ce "
        "rapport.</li>")
    add("<li>Écosystème <b>PyPI</b> uniquement ; comparaison de versions PEP 440.</li>")
    for note in coverage.get("notes") or []:
        if note.startswith((

            "Sources interrogées :",
            "Sources non interrogées :",
    )):
             continue
        add(f"<li>{esc(note)}</li>")
    add("</ul>")

    if report.get("errors"):
        add("<h3>Erreurs rencontrées</h3>")
        add(_table(["Nœud", "Catégorie", "Message"],
                   [(e["node"], e["category"], e["message"])
                    for e in report["errors"][:20]]))

    # ------------------------------------------------------------ 8. annexes
    add("<h2>8. Reproductibilité</h2>")
    counters = report.get("counters") or {}
    add(_table(["Indicateur", "Valeur"],
               [(key, value) for key, value in sorted(counters.items())], numeric=(1,)))
    add(f'<p class="note">Commande : <code>agenticsbom scan --path '
        f'{esc(report["target"])}</code>. Les données complètes sont dans '
        f'<code>scan.json</code> et le SBOM dans <code>sbom.cdx.json</code> '
        f'(CycloneDX 1.5).</p>')
    # --------------------------------------------------- 9. validation A5
    add("<h2>9. Validation du rapport narratif A5</h2>")
    validation = report.get("narrative_validation") or {}
    validation_status = validation.get("status")

    status_labels = {
        "VALIDATED": "Validé",
        "INVALID": "Non validé",
    }
    add(
        "<p>Statut de validation : <b>"
        + esc(status_labels.get(validation_status, "Non renseigné"))
        + "</b></p>"
    )

    missing = validation.get("missing_sections") or []
    invalid = validation.get("invalid_sections") or {}
    warnings = validation.get("warnings") or {}

    add("<h3>Sections manquantes</h3>")
    add(
        "<p>" + (
            esc(", ".join(missing)) if missing else "Aucune"
        ) + "</p>"
    )

    add("<h3>Sections invalides</h3>")
    if invalid:
        rows = [
            (section, "; ".join(str(error) for error in errors))
            for section, errors in sorted(invalid.items())
        ]
        add(_table(["Section", "Erreurs"], rows))
    else:
        add("<p>Aucune</p>")

    add("<h3>Avertissements</h3>")
    if warnings:
        rows = [
            (section, "; ".join(str(warning) for warning in items))
            for section, items in sorted(warnings.items())
        ]
        add(_table(["Section", "Avertissements"], rows))
    else:
        add("<p>Aucun</p>")

    add("<footer>AgenticSBOM — rapport généré automatiquement. "
        "Aucune partie de ce document n'a été rédigée par un modèle de langage. "
        "Les statuts négatifs ne sont pas des preuves d'absence de risque.</footer>")

    return (f"<!doctype html><html lang='fr'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>Rapport AgenticSBOM — {esc(report['scan_id'])}</title>"
            f"<style>{STYLE}</style></head><body>" + "".join(parts) + "</body></html>")


__all__ = ["render", "STATUS_FR", "PRIORITY_FR", "RUN_STATUS_FR", "esc"]
