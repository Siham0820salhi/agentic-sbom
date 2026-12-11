# MISSION FINALE — AUDIT, CORRECTION ET MISE EN CONFORMITÉ DU PROJET AGENTICSBOM


Ta mission est d'effectuer un audit technique complet du dépôt, d'identifier les écarts avec la consigne exacte du professeur, de corriger les incohérences et d'implémenter les améliorations indispensables qui peuvent être réalisées et testées dans le temps disponible.


---

# 1. CONSIGNE OFFICIELLE DU PROFESSEUR — SOURCE DE VÉRITÉ

Le professeur a donné les exigences suivantes :

**Objectif :**
Évaluer le risque réel des dépendances transitives.

**Agents demandés :**
1. Générateur-SBOM.
2. Vérificateur-CVE.
3. Évaluateur-Atteignabilité.
4. Planificateur-Mise-à-Jour.

**Sources de vulnérabilités :**
- OSV.dev.
- NVD.

**Outils demandés :**
- Syft.
- Grype.
- CycloneDX.

Ces exigences sont le référentiel obligatoire de ton audit.

Ne remplace pas ces exigences par une interprétation personnelle.

Pour chacune, détermine :
- Si elle est implémentée.
- Si elle est réellement utilisée dans le pipeline.
- Si elle est testée.
- Si elle fonctionne de bout en bout.
- Si elle est documentée.
- Si elle est seulement partiellement implémentée ou non supportée.

Ne considère jamais une documentation, une interface ou un test unitaire isolé comme une preuve suffisante d'une intégration complète.

# 2. ÉTAT ACTUEL DU PROJET À PRENDRE EN COMPTE

Le dépôt contient déjà plusieurs fonctionnalités importantes.

Ne les réécris pas inutilement.

## Architecture existante

- Python 3.11.
- Pydantic.
- LangGraph.
- Architecture modulaire.
- Services déterministes.
- Connecteur OSV.dev.
- Connecteur NVD optionnel avec `--nvd`.
- Lecture de fichiers de dépendances Python.
- Analyse statique des imports Python.
- Analyse d'atteignabilité au niveau paquet.
- Priorisation par règles déterministes.
- Export CycloneDX 1.5.
- Rapports HTML et PDF.
- Dashboard Streamlit.
- Exécution de scans réels.
- Évaluation sur quatre projets.
- Tests automatisés.
- Documentation technique et académique.

## Résultats d'évaluation existants

| Projet | Composants | Alertes initiales | Alertes restantes |
|---|---:|---:|---:|
| bigapp | 20 | 352 | 87 |
| cleanproj | 1 | 4 | 4 |
| dataproc | 5 | 176 | 22 |
| webapp | 6 | 77 | 10 |
| Total | 32 | 609 | 123 |

Réduction des alertes à examiner en priorité : environ 80 %.

Cette réduction signifie une dépriorisation, pas une suppression de vulnérabilités ni une mesure de faux positifs.

## Limites déjà reconnues

- Atteignabilité au niveau paquet et non fonction.
- Aucun statut `REACHABLE` actuellement produit.
- `NOT_DEMONSTRATED` ne signifie pas que le paquet est sûr.
- Pas de vérité terrain indépendante.
- Pas de mesure formelle de précision et de rappel.
- Pas de comparaison expérimentale complète avec Grype.
- Pas de support npm et Debian.
- Aucun appel LLM en exécution.
- Syft et Grype actuellement déclarés non supportés.
- SQLite persistant et file d'attente non implémentés.

Respecte ces limites. Ne transforme pas une fonctionnalité partielle en fonctionnalité complète par une simple modification documentaire.

# 3. PREMIÈRE PHASE — AUDIT DU DÉPÔT AVANT TOUTE MODIFICATION

Commence par inspecter réellement le dépôt.

Lis notamment :

- `README.md`
- `FEATURES.md`
- `LIMITATIONS.md`
- `DEMO.md`
- `INSTALLATION.md` ou `INSTALL.md`
- `evaluation/results/RESULTS.md`
- `docs/guide_technique.md`
- `pyproject.toml`
- `src/agenticsbom/`
- `tests/`
- `evaluation/`
- `scripts/`

Vérifie les noms et chemins réels avant de supposer qu'un fichier existe.

Inspecte le code réel et les tests.

Ne te contente pas de lire les descriptions.

Établis une matrice :

| Exigence professeur | Code réel | Tests | Documentation | Statut | Action nécessaire |
|---|---|---|---|---|---|
| Générateur SBOM | | | | | |
| Vérificateur CVE | | | | | |
| Évaluateur atteignabilité | | | | | |
| Planificateur mise à jour | | | | | |
| OSV.dev | | | | | |
| NVD | | | | | |
| Syft | | | | | |
| Grype | | | | | |
| CycloneDX | | | | | |
| Dépendances transitives | | | | | |

Pour chaque ligne, indique une preuve concrète : fichier, fonction, test, commande ou artefact.

Identifie également toutes les contradictions entre le code, les tests et les fichiers Markdown.

Ne commence pas à modifier le code avant d'avoir compris l'architecture actuelle.

# 4. PRIORITÉ ABSOLUE — SYFT ET GRYPE

Le professeur demande explicitement Syft et Grype.

Le projet déclare actuellement ces outils `NOT_SUPPORTED`.

Tu dois examiner la possibilité d'une intégration minimale, réelle et reproductible.

## 4.1 Syft — Génération SBOM

Vérifie si Syft est installé ou disponible sur la machine.

Si disponible, identifie sa version et teste une génération réelle sur un projet du corpus.

Objectif :
- Utiliser Syft pour détecter les composants.
- Produire un SBOM au format CycloneDX JSON.
- Vérifier que le fichier généré est valide.
- Comparer les composants détectés par Syft avec ceux du générateur Python existant.
- Conserver les PURL, versions, dépendances et informations de provenance disponibles.
- Ne pas écraser les résultats existants.

Si Syft n'est pas disponible, vérifie si une installation locale est raisonnablement possible.

Ne télécharge pas de dépendances volumineuses sans nécessité et ne rends pas le projet dépendant d'un outil qui n'est pas installé.


## 4.2 Grype — Analyse de vulnérabilités

Vérifie si Grype est disponible.

Si disponible :
- Analyse un SBOM CycloneDX produit par Syft ou par le projet.
- Récupère les résultats réels.
- Normalise les identifiants CVE, les sévérités, les versions et les références.
- Conserve la provenance de chaque résultat.
- Ne confonds pas les résultats Grype avec les résultats OSV.
- Ne supprime aucune alerte issue de la collecte existante.
- Évite les doublons uniquement lorsque leur identité est démontrée.

Si possible, ajoute une comparaison entre :
- Résultats OSV.
- Résultats NVD lorsque disponibles.
- Résultats Grype.

Distingue les résultats absents d'une source, les résultats non enrichis et les résultats réellement sans correspondance.

## 4.3 Architecture recommandée

Ne mélange pas les responsabilités.

Syft doit être utilisé pour la génération ou la détection des composants.

Grype doit être utilisé comme outil d'analyse SCA complémentaire.

CycloneDX reste le format d'échange et d'export du SBOM.

OSV et NVD restent les sources de vulnérabilités déjà intégrées.

Si l'intégration complète est trop risquée dans le temps disponible, réalise une intégration optionnelle minimale, testée et documentée.

Si tu ne peux pas réaliser l'intégration, conserve `NOT_SUPPORTED` et explique exactement ce qui manque.

Ne simule jamais Syft ou Grype.

Ne crée jamais de faux résultats de scan.

# 5. DÉPENDANCES TRANSITIVES — POINT CENTRAL DU SUJET

C'est la question de recherche principale.

Vérifie que le projet ne se limite pas aux dépendances directes.

Inspecte :
- Les fichiers de verrouillage.
- La reconstruction du graphe de dépendances.
- Les relations parent/enfant.
- La profondeur des dépendances.
- Les PURL.
- Les dépendances transitives.
- La propagation des vulnérabilités.
- L'analyse d'utilisation dans le code.
- La priorisation des vulnérabilités transitives.

Pour chaque projet du corpus, récupère si possible :

- Nombre de dépendances directes.
- Nombre de dépendances transitives.
- Nombre total de composants.
- Nombre d'avis associés aux dépendances directes.
- Nombre d'avis associés aux dépendances transitives.
- Répartition de ces avis selon l'atteignabilité.

Ajoute ces statistiques aux résultats d'évaluation si les données réelles permettent de les calculer.

Ne reconstitue jamais artificiellement un graphe absent.

Si `requirements.txt` ne permet pas de connaître les dépendances transitives, indique explicitement cette limite.

Le système doit distinguer :
- Dépendance directe.
- Dépendance transitive.
- Profondeur inconnue.
- Graphe incomplet.

# 6. LES QUATRE AGENTS DU PROFESSEUR

Vérifie la correspondance entre les rôles demandés et les composants actuels.

## Agent 1 — Générateur-SBOM

Responsabilités :
- Identifier les fichiers de dépendances.
- Détecter les composants.
- Extraire les versions.
- Construire le graphe de dépendances.
- Produire un SBOM.
- Prendre en charge CycloneDX.
- Exploiter Syft lorsque disponible.

## Agent 2 — Vérificateur-CVE

Responsabilités :
- Interroger OSV.dev.
- Interroger NVD lorsque demandé.
- Exploiter Grype lorsque disponible.
- Vérifier les plages de versions.
- Associer les vulnérabilités aux composants.
- Conserver les sources et preuves.
- Éviter les conclusions non justifiées.

## Agent 3 — Évaluateur-Atteignabilité

Responsabilités :
- Examiner l'utilisation des dépendances.
- Identifier les imports.
- Exploiter le graphe de dépendances.
- Distinguer utilisation potentielle, absence de preuve et inconnue.
- Conserver les limites de l'analyse statique.

Ne produis pas `REACHABLE` sans preuve de l'appel du code vulnérable.

## Agent 4 — Planificateur-Mise-à-Jour

Responsabilités :
- Prioriser les risques.
- Identifier les versions correctives lorsqu'elles sont connues.
- Proposer des mises à jour.
- Évaluer les contraintes de versions.
- Signaler les mises à jour majeures nécessitant une validation humaine.
- Produire des commandes sans les exécuter automatiquement.

Le reporting peut rester une étape transversale supplémentaire, mais ne doit pas brouiller les quatre rôles demandés.

Si le projet conserve A5 pour le reporting, explique clairement que c'est un rôle complémentaire et non un remplacement de l'un des quatre agents.

Important : la consigne ne demande pas explicitement des agents pilotés par LLM.

Ne dépense pas le temps restant à intégrer un LLM si cela compromet les fonctionnalités exigées.

Les services déterministes peuvent être conservés, mais leur fonctionnement réel doit être expliqué honnêtement.

# 7. CYCLONEDX

Vérifie la conformité réelle de l'export CycloneDX 1.5.

Contrôle :
- Métadonnées.
- Composants.
- PURL.
- Versions.
- Dépendances.
- Relations transitives.
- Vulnérabilités.
- CVSS.
- Références.
- États VEX.
- Identifiants et cohérence.

Si possible, valide le document avec le validateur officiel ou une bibliothèque conforme au schéma CycloneDX.

Ne considère pas un simple JSON valide comme une preuve de conformité CycloneDX.

Ne produis jamais un statut `not_affected` sans preuve suffisante.

Si la validation officielle n'est pas possible, conserve cette limite dans la documentation.

# 8. CORRECTION DES INCOHÉRENCES DOCUMENTAIRES

Inspecte les fichiers suivants et corrige-les uniquement en fonction du code réellement présent :

- `FEATURES.md`
- `LIMITATIONS.md`
- `README.md`
- `DEMO.md`
- `INSTALLATION.md` ou `INSTALL.md`
- `evaluation/results/RESULTS.md`
- `docs/guide_technique.md`

Vérifie notamment :

1. Les agents sont-ils de vrais traitements Python ou seulement des nœuds factices ?
2. Les agents LLM sont-ils réellement exécutés ?
3. Le SBOM est-il réellement généré ?
4. CycloneDX est-il réellement exporté ?
5. NVD est-il optionnel ou utilisé par défaut ?
6. Syft est-il intégré ?
7. Grype est-il intégré ?
8. Le dashboard fonctionne-t-il ?
9. Le PDF est-il produit ?
10. Le stockage SQLite est-il réellement implémenté ?
11. Combien de projets ont réellement été exécutés ?
12. Combien de tests réussissent actuellement ?

Corrige toutes les affirmations qui se contredisent.

Dans `FEATURES.md`, distingue systématiquement :

- `TESTED`
- `PARTIALLY_VALIDATED`
- `EXPERIMENTAL`
- `NOT_SUPPORTED`

Un statut `TESTED` exige une preuve issue du dépôt et, pour les fonctionnalités d'intégration, un test de l'intégration réelle.

Ne transforme pas une expérience effectuée hors dépôt en preuve de test du projet.

# 9. ÉVALUATION SCIENTIFIQUE

Conserve les résultats réels existants :

- 609 alertes initiales.
- 123 alertes restant à examiner en priorité.
- 486 alertes dépriorisées.
- Réduction d'environ 80 %.

Vérifie les calculs à partir des fichiers JSON d'origine.

Ne modifie jamais les résultats pour obtenir un meilleur pourcentage.

Explique clairement que :
- Dépriorisation n'est pas suppression.
- `NOT_DEMONSTRATED` n'est pas synonyme de sécurité.
- `POTENTIALLY_USED` ne prouve pas l'appel de la fonction vulnérable.
- L'évaluation sur quatre projets construits pour l'exercice ne constitue pas une vérité terrain indépendante.
- Les résultats ne donnent pas une précision ou un rappel formels.

Si une comparaison réelle avec Grype est réalisable, ajoute-la comme comparaison exploratoire, sans prétendre à une supériorité scientifique non démontrée.

# 10. TESTS ET NON-RÉGRESSION

Avant toute modification :
- Vérifie l'état Git.
- Identifie les modifications locales non commitées.
- Ne supprime aucun travail existant.
- Ne réinitialise pas le dépôt.
- Ne force aucun push.

Après chaque modification :
- Ajoute des tests ciblés.
- Exécute les tests concernés.
- Exécute ensuite la suite complète.
- Vérifie les commandes CLI.
- Effectue un scan réel sur au moins un projet du corpus.
- Vérifie les fichiers JSON et CycloneDX produits.
- Vérifie le dashboard et les rapports si leur code a été modifié.

Environnement cible :
- Windows.
- Python 3.11.9.
- LangGraph 1.3.2.
- Pydantic 2.14.4.

Les tests doivent pouvoir être exécutés localement dans PowerShell.

Commandes de référence :

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Puis effectuer un scan réel avec la commande CLI déjà documentée dans le dépôt.

Ne prétends jamais qu'un test a réussi sans avoir exécuté ce test.

# 11. PRIORISATION DES MODIFICATIONS

Travaille dans cet ordre :

**P0 — Obligatoire pour la livraison**
- Comprendre les fonctionnalités réelles.
- Vérifier les quatre agents.
- Vérifier OSV et NVD.
- Traiter explicitement Syft et Grype.
- Vérifier CycloneDX.
- Vérifier le traitement des dépendances transitives.
- Corriger les contradictions documentaires.
- Préserver les résultats réels.

**P1 — Améliorations importantes**
- Ajouter les statistiques directes/transitives si disponibles.
- Ajouter une comparaison Grype si l'intégration est fonctionnelle.
- Renforcer les tests d'intégration.
- Vérifier la reproductibilité de l'installation.

**P2 — À ne pas entreprendre si le temps est insuffisant**
- Ajouter un LLM.
- Refaire toute l'architecture LangGraph.
- Implémenter SQLite et une file d'attente complète.
- Ajouter npm et Debian.
- Développer une analyse d'atteignabilité fonctionnelle complète.
- Refaire entièrement le dashboard.

Ne lance pas une grande refonte.

# 12. LIVRABLES ATTENDUS

À la fin de ton travail, donne-moi :

## A. Rapport d'audit

Une matrice de conformité avec les exigences exactes du professeur.

## B. Liste des modifications cree fichier md sappel modification 

Pour chaque fichier :
- Ancien état.
- Nouveau état.
- Pourquoi le changement était nécessaire. 

## C. État des fonctionnalités

Indique clairement ce qui est :
- Implémenté.
- Testé.
- Partiellement validé.
- Non supporté.

## D. Tests

Fournis :
- Nombre de tests collectés.
- Nombre de tests réussis.
- Nombre de tests ignorés.
- Motif des tests ignorés.
- Résultat des tests d'intégration.
- Résultat des scans réels.

## E. Résultats d'évaluation

Confirme ou corrige les chiffres issus des artefacts réels.

## F. Documentation finale

Mets à jour les fichiers nécessaires pour que le README, FEATURES, LIMITATIONS, DEMO et le rapport racontent exactement la même réalité.

## G. Instructions de livraison

Donne-moi les commandes PowerShell exactes pour : fait dans le fichier install.md a la fin
- Exécuter les tests.
- Effectuer un scan.
- Ouvrir les résultats.
- Générer les rapports.




# 13. RÈGLES NON NÉGOCIABLES

1. Ne recommence pas le projet.
2. Ne supprime pas les fonctionnalités déjà fonctionnelles.
3. Ne modifie pas les résultats expérimentaux pour embellir les chiffres.
4. Ne simule jamais Syft ou Grype.
5. Ne prétends pas utiliser un LLM si aucun appel n'est effectué.
6. Ne prétends pas avoir une atteignabilité fonctionnelle si tu analyses uniquement les paquets.
7. Ne déclare pas une dépendance sûre sans preuve.
8. Ne transforme pas une fonctionnalité expérimentale en fonctionnalité testée.
9. N'ajoute pas de dépendance inutile.
10. Ne casse pas le fonctionnement Windows.
11. Ne réécris pas les fichiers sans avoir lu leur contenu actuel.
12. N'invente aucune commande, aucun test ni aucun résultat.
13. Préserve l'historique Git et les fichiers existants.
14. Si une fonctionnalité demandée ne peut pas être intégrée proprement, documente clairement l'écart.


La priorité est de livrer un projet fonctionnel, honnête, reproductible et aussi conforme que possible à la consigne du professeur.

agouter a la fin un fichier  md  qui contient le pipline de a z des quatre agents communiquent et comment le travail passe d'un agent au suivant commment le projet va fonction de depot de projet pour test jusqua creation de rapport 