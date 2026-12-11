"""Le contenu rédigé du rapport, séparé de la mise en page.

Le texte vit ici, la mise en forme Word dans `build_report_docx.py`. Les chiffres ne
sont jamais écrits : ils arrivent par le dictionnaire `data`, calculé depuis
`evaluation/results/`.

Chaque entrée est un couple (type, contenu) :
  ("h1", titre) ("h2", titre) ("h3", titre)
  ("p", texte)  ("quote", texte)  ("bullets", [...])
  ("table", (titres, lignes, légende, largeurs))
  ("figure", (clé, légende))
  ("pagebreak", None)
"""
from __future__ import annotations

from typing import Any


def content(d: dict[str, Any]) -> list[tuple[str, Any]]:
    before, after = d["before"], d["after"]
    reduction = d["reduction"]
    projects = d["projects"]
    tests, modules = d["tests"], d["modules"]
    locked = d.get("locked")
    distinct = d["distinct"]

    return [
        # ================================================== INTRODUCTION
        ("h1", "Introduction générale"),
        ("p",
         "Un projet logiciel moderne ne contient presque plus de code écrit par ses "
         "auteurs. Une application Python de taille moyenne repose sur des centaines de "
         "dépendances, dont la grande majorité sont transitives : elles arrivent sans "
         "avoir été choisies, entraînées par d'autres. Cette dépendance massive à du "
         "code tiers a déplacé le risque : la chaîne d'approvisionnement logicielle est "
         "devenue une surface d'attaque à part entière."),
        ("p",
         "Les outils d'analyse de cette chaîne signalent les vulnérabilités connues des "
         "dépendances. Ils produisent couramment des dizaines à des centaines d'alertes "
         "pour un seul projet. Cette abondance a un coût rarement mesuré : elle submerge "
         "les équipes, et le signal utile se perd dans le bruit. Une alerte que personne "
         "ne lit ne protège de rien."),
        ("p",
         "La plupart de ces outils raisonnent sur la présence d'un paquet vulnérable "
         "dans l'inventaire. Or un paquet présent n'est pas nécessairement un paquet "
         "utilisé. Un projet peut déclarer une bibliothèque de traitement d'images et ne "
         "jamais l'appeler ; une vulnérabilité dans cette bibliothèque est réelle, mais "
         "elle n'est pas atteignable depuis le code du projet."),
        ("p",
         "Ce travail construit et évalue un système multi-agents, AgenticSBOM, qui "
         "distingue ces deux situations. Le rapport présente la problématique, "
         "l'architecture retenue, le rôle de chaque agent, la réalisation, le protocole "
         "expérimental et les résultats obtenus sur un corpus de projets Python."),

        ("pagebreak", None),

        # ================================================== CH 1
        ("h1", "Chapitre 1 — Contexte et problématique"),
        ("h2", "1.1 La chaîne d'approvisionnement logicielle"),
        ("p",
         "On appelle chaîne d'approvisionnement logicielle l'ensemble des composants "
         "tiers qu'un projet intègre : bibliothèques, outils de construction, images de "
         "conteneurs. Chacun de ces composants a lui-même ses propres dépendances, et "
         "ainsi de suite. Un projet déclarant vingt bibliothèques peut en installer deux "
         "cents."),
        ("p",
         "Deux notions structurent ce travail. Une dépendance est dite directe lorsque le "
         "projet l'a explicitement déclarée ; elle est transitive lorsqu'elle est "
         "installée parce qu'une autre dépendance en a besoin. Les dépendances "
         "transitives posent un problème particulier : personne ne les a choisies, "
         "personne ne les surveille, et elles représentent la majorité du code installé."),
        ("h2", "1.2 Le SBOM"),
        ("p",
         "Un SBOM (Software Bill of Materials, nomenclature logicielle) est l'inventaire "
         "exhaustif des composants d'un logiciel, avec leurs versions et leurs relations. "
         "C'est le préalable à toute analyse de risque : on ne peut pas évaluer ce qu'on "
         "n'a pas inventorié. Le format CycloneDX, standard de l'OWASP, en est l'une des "
         "expressions les plus répandues ; il décrit non seulement la liste des "
         "composants mais aussi le graphe de leurs dépendances et les vulnérabilités qui "
         "les affectent."),
        ("h2", "1.3 Le problème du bruit"),
        ("p",
         "Une fois le SBOM construit, le rapprochement avec une base de vulnérabilités "
         "est mécanique. C'est l'interprétation du résultat qui pose problème. Une "
         "équipe recevant cent alertes n'a ni le temps ni les moyens de les traiter "
         "toutes, et aucune indication fiable sur l'ordre dans lequel les prendre. Les "
         "scores de sévérité publiés, comme le CVSS, décrivent la gravité intrinsèque "
         "d'une faille, pas son exposition dans un projet donné."),
        ("h2", "1.4 Question de recherche et hypothèses"),
        ("p", "La question posée par ce travail est la suivante :"),
        ("quote",
         "Does reachability analysis improve the prioritization of transitive dependency "
         "vulnerabilities compared with package-presence-based detection alone ?"),
        ("p",
         "Autrement dit : savoir qu'un paquet vulnérable est présent suffit-il, ou le "
         "fait de démontrer qu'il est effectivement utilisé change-t-il la priorisation ? "
         "Trois hypothèses en découlent :"),
        ("bullets", [
            "H1 — l'analyse d'atteignabilité apporte une information supplémentaire par "
            "rapport à la simple présence d'un paquet vulnérable ;",
            "H2 — l'analyse des chemins de dépendances et des preuves d'utilisation "
            "améliore la priorisation ;",
            "H3 — une stratégie de remédiation informée par l'atteignabilité permet une "
            "meilleure priorisation des corrections.",
        ]),
        ("p",
         "Ces hypothèses sont à évaluer expérimentalement. Elles ne sont pas présentées "
         "comme acquises, et le chapitre consacré aux limites précise ce que les mesures "
         "obtenues établissent réellement et ce qu'elles n'établissent pas."),

        ("pagebreak", None),

        # ================================================== CH 2
        ("h1", "Chapitre 2 — État de l'art"),
        ("h2", "2.1 Les scanners de composition"),
        ("p",
         "La première famille d'outils compare un inventaire de paquets à une base de "
         "vulnérabilités. Grype, Trivy, Dependabot et pip-audit en sont les "
         "représentants les plus courants. Ils sont rapides, exhaustifs et simples à "
         "intégrer. Leur limite est structurelle : ils raisonnent sur la présence, et "
         "n'ont aucun moyen de savoir si le code vulnérable est atteint."),
        ("h2", "2.2 Les analyseurs d'atteignabilité"),
        ("p",
         "La seconde famille cherche à établir si le code vulnérable est appelé. Les "
         "offres commerciales comme Endor Labs ou Semgrep Supply Chain annoncent des "
         "réductions importantes du nombre d'alertes. Deux réserves s'imposent : leurs "
         "méthodes sont peu documentées, et leurs verdicts sont difficiles à auditer. "
         "Lorsqu'un outil affirme qu'une vulnérabilité n'est pas atteignable, l'ingénieur "
         "n'a généralement aucun moyen de vérifier ce qui fonde cette affirmation."),
        ("h2", "2.3 Les bases de vulnérabilités"),
        ("table", (
            ["Source", "Nature", "Usage dans ce travail"],
            [("OSV.dev", "Base ouverte, agrège GitHub Advisory, PySec et d'autres flux ; "
                         "interrogeable par paquet",
              "Source principale, interrogée en direct"),
             ("NVD", "Base du NIST, référence des identifiants CVE et des notations CVSS "
                     "officielles",
              "Enrichissement par CVE, activable en option"),
             ("GHSA", "Avis publiés par GitHub",
              "Non interrogée directement ; reçue indirectement via OSV"),
             ("Grype", "Scanner consommant plusieurs flux",
              "Non intégré")],
            "Tableau 2.1 — Les sources de vulnérabilités et leur usage.",
            [1.1, 3.0, 2.3])),
        ("p",
         "Un point mérite d'être souligné car il conditionne l'interprétation des "
         "résultats : ces bases ne sont pas indépendantes. OSV redistribue les avis "
         "GitHub, et Grype consomme plusieurs flux dont NVD. Le nombre de bases ayant "
         "retourné une vulnérabilité n'est donc jamais un nombre de confirmations "
         "indépendantes, et ce travail se refuse à le présenter comme tel."),
        ("h2", "2.4 Positionnement"),
        ("p",
         "Ce travail se situe entre les deux familles, avec une exigence supplémentaire : "
         "chaque conclusion doit porter sa preuve et ses limites. Le système ne cherche "
         "pas à produire un verdict définitif, mais une priorisation justifiée dont un "
         "ingénieur peut contester chaque étape. Cette exigence a des conséquences "
         "concrètes sur l'architecture, décrites au chapitre suivant."),

        ("pagebreak", None),

        # ================================================== CH 3
        ("h1", "Chapitre 3 — Architecture du système"),
        ("h2", "3.1 Le principe directeur : code d'abord, modèle aux points de décision bornés"),
        ("p",
         "La philosophie du système tient en une phrase : le code collecte, valide, "
         "calcule et décide ; un modèle de langage n'intervient qu'aux points de décision "
         "bornés. Le code effectue la collecte des données, la comparaison des versions "
         "selon la norme PEP 440, le calcul des scores CVSS, la construction des preuves "
         "et l'attribution des statuts. Un modèle ne peut qu'expliquer, choisir parmi des "
         "options construites par le code, ou proposer des candidats que le code vérifie "
         "ensuite."),
        ("p",
         "Ce choix répond à deux contraintes. La première est scientifique : un résultat "
         "produit par un modèle n'est pas reproductible et ne peut pas être audité. La "
         "seconde est matérielle : le budget alloué aux interfaces de programmation "
         "payantes était nul. Le système devait donc fonctionner entièrement sans modèle, "
         "ce qui en fait le mode nominal et non un repli dégradé."),
        ("p",
         "Dans la version évaluée dans ce rapport, aucun modèle de langage n'est appelé. "
         "Les cinq invites destinées aux agents existent dans le dépôt et leur cohérence "
         "avec les schémas de données est vérifiée par des tests, mais le chemin "
         "déterministe est complet."),
        ("h2", "3.2 Les contrats de données"),
        ("p",
         "L'architecture repose sur des contrats de données écrits avec Pydantic. Ce ne "
         "sont pas de simples structures : ils portent les règles métier et refusent "
         "toute valeur qui les enfreint. Un objet décrivant une atteignabilité ne peut "
         "pas être construit sans la preuve que son statut exige ; un plan de remédiation "
         "ne peut pas contenir une commande hors de la liste blanche."),
        ("p",
         "Cette approche rend certaines erreurs impossibles à écrire plutôt que "
         "seulement interdites par convention. L'exemple le plus parlant est l'absence "
         "du statut « non affecté » : il ne figure pas dans le vocabulaire des contrats, "
         "donc aucun code, même fautif, ne peut le produire."),
        ("h2", "3.3 L'architecture en couches"),
        ("figure", ("layers",
                    "Figure 3.1 — Les couches du système et le sens autorisé des "
                    "dépendances. Un module qui enfreint une règle fait échouer la "
                    "suite de tests.")),
        ("p",
         "Quatorze couches sont définies, avec des règles d'import strictes. Un test les "
         "fait respecter en analysant l'arbre syntaxique du code source : il lit les "
         "imports écrits dans chaque fichier et refuse ceux qui traversent une frontière "
         "interdite."),
        ("p",
         "Le principe appliqué est celui d'une porte unique par effet de bord. Le réseau "
         "ne passe que par un seul module, les variables d'environnement par un seul "
         "autre, les processus externes par un troisième. Cette discipline a un bénéfice "
         "direct en sécurité : pour vérifier qu'aucune requête réseau ne part d'un "
         "endroit inattendu, il suffit de lire un fichier."),
        ("table", (
            ["Effet de bord", "Seul endroit autorisé", "Fichier concerné aujourd'hui"],
            [("Requêtes réseau", "tools/http.py", "tools/http.py"),
             ("Lecture des variables d'environnement", "config.py", "config.py"),
             ("Exécution d'un processus externe", "tools/runner.py ou worker/service.py",
              "worker/service.py"),
             ("Utilisation de LangGraph", "orchestration/",
              "graph.py et serde.py"),
             ("Génération de PDF", "reporting/",
              "pdf_report.py et primitives.py"),
             ("Construction d'un paragraphe de PDF", "reporting/primitives.py",
              "primitives.py"),
             ("Interface graphique", "dashboard/", "dashboard/main.py")],
            "Tableau 3.1 — Les portes uniques, vérifiées par le test d'architecture. "
            "La règle est écrite même lorsque le fichier qu'elle autorise n'existe pas "
            "encore : elle empêche alors l'effet de bord d'apparaître ailleurs.",
            [2.1, 2.1, 2.2])),
        ("p",
         "Certaines constructions sont interdites partout : eval, exec, pickle, "
         "l'exécution par interpréteur de commandes. Une règle supplémentaire a été "
         "ajoutée en cours de développement : aucun caractère invisible n'est toléré dans "
         "le code source du projet. Un caractère U+202E, qui inverse le sens de lecture, "
         "permettrait de montrer à un relecteur autre chose que ce que l'interpréteur "
         "exécute. Cette règle a été vérifiée en injectant volontairement un fichier "
         "piégé, que le test a bien détecté."),
        ("h2", "3.4 Arborescence du projet"),
        ("p",
         "L'organisation des fichiers reflète les couches. Les tests reflètent à leur "
         "tour l'organisation du code, de sorte qu'un module et ses tests se trouvent "
         "toujours au même endroit relatif."),
        ("table", (
            ["Emplacement", "Contenu"],
            [("src/agenticsbom/schemas.py",
              "Contrats métier des cinq agents : SBOM, vulnérabilités, atteignabilité, "
              "remédiation, faits du rapport"),
             ("src/agenticsbom/runtime/",
              "Contrats d'exécution, ports (interfaces injectées), structures "
              "d'inventaire"),
             ("src/agenticsbom/config.py",
              "Réglages et secrets ; unique porte vers l'environnement"),
             ("src/agenticsbom/security/",
              "Nettoyage du texte non fiable, masquage des secrets, validation des "
              "chemins et des fichiers reçus"),
             ("src/agenticsbom/services/",
              "Logique pure : versions PEP 440, calcul CVSS, construction du SBOM, "
              "atteignabilité, remédiation"),
             ("src/agenticsbom/tools/",
              "Adaptateurs : client HTTP, connecteurs OSV et NVD, lecture des fichiers "
              "de dépendances, analyse des imports"),
             ("src/agenticsbom/orchestration/",
              "Graphe LangGraph : état partagé, routeurs, sérialisation, isolement des "
              "échecs"),
             ("src/agenticsbom/reporting/",
              "Export CycloneDX, rapports HTML et PDF, figures, et le constructeur "
              "unique de paragraphes de PDF"),
             ("src/agenticsbom/worker/",
              "Lancement d'une analyse dans un processus séparé, pour l'interface"),
             ("src/agenticsbom/dashboard/",
              "Interface Streamlit : affiche les analyses, en demande de nouvelles"),
             ("src/agenticsbom/cli.py",
              "Ligne de commande et câblage des agents réels"),
             ("tests/", "Suite de tests, organisée comme le code"),
             ("evaluation/", "Corpus de projets, exécuteur d'évaluation, résultats"),
             ("docs/", "Conception, architecture, modèle de menace, limites")],
            "Tableau 3.2 — Arborescence du projet.",
            [2.3, 4.1])),

        ("pagebreak", None),

        # ================================================== CH 4
        ("h1", "Chapitre 4 — LangGraph et l'orchestration"),
        ("h2", "4.1 Pourquoi un graphe plutôt qu'un script"),
        ("p",
         "Les cinq agents auraient pu être appelés les uns après les autres dans une "
         "fonction. Quatre besoins justifient le recours à un graphe d'orchestration."),
        ("bullets", [
            "Le parallélisme : interroger trois sources de vulnérabilités ou analyser "
            "cinquante paquets séquentiellement serait inutilement lent, alors que ces "
            "tâches sont indépendantes.",
            "Les chemins conditionnels : un inventaire inexploitable doit court-circuiter "
            "la suite, une absence de vulnérabilité doit tout de même produire un "
            "rapport, et une configuration d'évaluation doit pouvoir s'arrêter après une "
            "étape donnée.",
            "La reprise : un scan interrompu doit pouvoir repartir du dernier point "
            "atteint plutôt que du début, ce qui suppose de sauvegarder l'état après "
            "chaque étape.",
            "L'interruption pour revue humaine : certaines décisions, comme une mise à "
            "jour majeure, demandent une validation ; le graphe doit pouvoir se "
            "suspendre, attendre, puis reprendre.",
        ]),
        ("p",
         "LangGraph fournit ces quatre mécanismes : un état partagé typé, des arêtes "
         "conditionnelles, un parallélisme explicite, une sauvegarde par points de "
         "reprise et une primitive d'interruption."),
        ("h2", "4.2 Le graphe des dix-neuf nœuds"),
        ("figure", ("graph",
                    "Figure 4.1 — Le graphe d'orchestration. Les branches orange "
                    "s'exécutent en parallèle : une tâche par source, puis une tâche "
                    "par vulnérabilité.")),
        ("p",
         "Le graphe compte dix-neuf nœuds. Les décisions ne sont pas prises dans le "
         "graphe lui-même mais dans des fonctions pures, testables sans la bibliothèque. "
         "Le module qui construit le graphe ne fait que traduire ces décisions en arêtes ; "
         "il ne contient aucune règle métier. C'est ce qui permet de vérifier chaque "
         "décision isolément, et de changer un jour de cadriciel d'orchestration sans "
         "toucher à la logique."),
        ("h2", "4.3 L'état partagé et le choix des réducteurs"),
        ("p",
         "Tous les nœuds écrivent dans un état partagé. Lorsque plusieurs tâches "
         "parallèles écrivent dans la même clé, un réducteur décide de la fusion. Ce "
         "choix, qui paraît technique, conditionne directement l'exactitude de tous les "
         "chiffres du rapport."),
        ("table", (
            ["Donnée", "Réducteur", "Raison"],
            [("Résultats d'analyse et de remédiation", "Fusion par clé",
              "Un résultat réécrit après une reprise remplace le précédent au lieu "
              "d'être compté deux fois"),
             ("Traces et erreurs", "Concaténation",
              "Une trace est une histoire : une répétition est la vérité"),
             ("Compteurs", "Somme par clé",
              "Les appels de chaque tâche parallèle s'additionnent")],
            "Tableau 4.1 — Les réducteurs de l'état partagé et leur justification.",
            [2.2, 1.4, 2.8])),
        ("p",
         "Un contre-exemple éclaire ce choix : si les résultats d'atteignabilité étaient "
         "concaténés dans une liste, un scan repris après interruption compterait deux "
         "fois chaque analyse déjà effectuée, et tous les pourcentages du rapport seraient "
         "faux sans qu'aucune erreur ne soit visible."),
        ("h2", "4.4 Le parallélisme et ses pièges"),
        ("p",
         "Trois étapes s'exécutent en parallèle : une tâche par source de vulnérabilités, "
         "une par lot d'identifiants CVE pour l'enrichissement, et une par vulnérabilité "
         "pour l'analyse d'atteignabilité puis la remédiation."),
        ("p",
         "Deux pièges ont été rencontrés et traités. Le premier est celui du "
         "parallélisme vide : lorsqu'un routeur ne distribue aucune tâche, le nœud de "
         "jointure situé en aval n'est jamais exécuté et le graphe s'arrête en silence, "
         "sans erreur. Ce comportement a été vérifié expérimentalement puis neutralisé "
         "par construction : un plan de parallélisation ne peut pas être créé sans nommer "
         "son nœud de jointure, et la fonction de distribution renvoie ce nom lorsqu'il "
         "n'y a rien à envoyer. Un test parcourt chaque planificateur sur ce cas, et un "
         "test d'inventaire échoue si un planificateur ajouté plus tard n'y figure pas."),
        ("p",
         "Le second piège concerne les données transmises : un nœud atteint par une tâche "
         "parallèle ne reçoit que sa charge utile, jamais l'état complet. Les tâches "
         "doivent donc être autonomes et emporter tout ce dont elles ont besoin. Cette "
         "contrainte, découverte au moment du câblage, a imposé de revoir la construction "
         "des tâches."),
        ("h2", "4.5 Isolement des échecs et statut final"),
        ("p",
         "Un échec dans une tâche parallèle ne doit pas interrompre les autres. Une "
         "enveloppe capte l'exception, produit un résultat « inconnu » portant la mention "
         "« erreur d'analyse » et enregistre l'erreur ; les autres analyses se terminent "
         "normalement. À l'inverse, un échec dans un nœud séquentiel se propage "
         "volontairement : une étape qui n'a pas tourné ne doit pas être suivie d'étapes "
         "qui feraient comme si."),
        ("p",
         "Le statut final du scan suit une règle déterministe. Il est « terminé avec "
         "couverture partielle » dès qu'une source a échoué, que l'inventaire n'est pas "
         "complet, qu'une erreur a été enregistrée ou qu'un résultat inconnu provient "
         "d'une panne. Les motifs sont conservés sous forme de codes, afin que "
         "l'interface et le rapport les traduisent chacun dans leur langue."),
        ("h2", "4.6 Points de reprise et sérialisation"),
        ("p",
         "L'état est sauvegardé dans une base SQLite après chaque étape. Une mesure "
         "effectuée pendant le développement a révélé un piège : en mode strict et sans "
         "liste d'autorisation, un contrat relu depuis un point de reprise revient sous "
         "forme de dictionnaire ordinaire, silencieusement. Un nœud recevrait alors un "
         "dictionnaire là où il attend un objet typé, et la panne surgirait loin de sa "
         "cause."),
        ("p",
         "La liste d'autorisation est donc générée automatiquement par introspection des "
         "modules de contrats — soixante et onze types — plutôt qu'écrite à la main, et "
         "un test échoue si un type présent dans l'état n'y figure pas."),

        ("pagebreak", None),

        # ================================================== CH 5
        ("h1", "Chapitre 5 — Les agents"),
        ("p",
         "Le sujet demandait quatre agents. Le système en compte cinq : un agent de "
         "restitution a été ajouté afin que la production des faits et des exports soit "
         "soumise aux mêmes contrats que le reste de la chaîne."),
        ("figure", ("agents",
                    "Figure 5.1 — La chaîne des cinq agents et ce que chacun transmet "
                    "au suivant.")),
        ("h2", "5.1 Agent 1 — Générateur-SBOM"),
        ("p",
         "Le premier agent détecte les fichiers de dépendances du projet, choisit lequel "
         "utiliser selon un classement déterministe, le lit, construit l'inventaire et "
         "calcule la qualité du SBOM."),
        ("table", (
            ["Fichier lu", "Versions", "Graphe transitif"],
            [("uv.lock", "exactes", "oui, avec les arêtes"),
             ("poetry.lock", "exactes", "oui, avec les arêtes"),
             ("requirements.txt", "exactes seulement si épinglées avec ==", "non"),
             ("pyproject.toml", "contraintes déclarées, non résolues", "non")],
            "Tableau 5.1 — Les formats lus et la qualité de l'information obtenue.",
            [2.0, 2.6, 1.8])),
        ("p",
         "Deux règles ne plient jamais. Une version non épinglée reste inconnue : une "
         "contrainte telle que « supérieur ou égal à 2.0 » n'est pas une version, et en "
         "deviner une créerait un faux négatif. Et un fichier qui n'exprime aucune "
         "relation de dépendance ne produit aucune arête : le SBOM déclare alors que le "
         "graphe est inconnu plutôt que de prétendre que tout est direct."),
        ("p",
         "La qualité de l'inventaire est calculée, jamais déclarée. Le statut « complet » "
         "exige que toutes les versions soient exactes, que tous les types de dépendance "
         "soient connus, et qu'une preuve explicite accompagne cette conclusion. La "
         "présence d'un fichier de verrouillage est informative mais jamais suffisante."),
        ("h2", "5.2 Agent 2 — Vérificateur-CVE"),
        ("p",
         "Le deuxième agent interroge les bases de vulnérabilités et vérifie si les "
         "versions installées sont réellement affectées. Il procède en deux étapes, pour "
         "une raison précise : OSV s'interroge par paquet et répond avec ses propres "
         "identifiants, souvent des GHSA ; NVD s'interroge par identifiant CVE. La "
         "première étape doit donc découvrir les alias CVE avant que la seconde puisse "
         "enrichir."),
        ("p",
         "La vérification de version applique l'algorithme d'intervalles d'OSV avec les "
         "règles de comparaison PEP 440. Les versions ne sont jamais comparées comme des "
         "chaînes de caractères. Pour les écosystèmes non pris en charge, le résultat est "
         "« indéterminé », jamais une supposition."),
        ("p",
         "Un point technique mérite d'être relevé : OSV fournit la sévérité sous forme de "
         "vecteurs CVSS sans note numérique. Le score est donc calculé à partir du "
         "vecteur, et la version du CVSS est lue dans le préfixe du vecteur et non dans "
         "le champ de type, qui ne distingue pas la version 3.0 de la 3.1. Le CVSS 4.0 "
         "n'est pas calculé : sa formule est une table de correspondance et non une "
         "équation ; une approximation serait un score inventé. Les vecteurs de version 4 "
         "sont conservés comme donnée, sans note."),
        ("p",
         "Enfin, les avis retirés par leur éditeur sont écartés. Un avis retiré n'est pas "
         "une vulnérabilité, et le signaler comme telle serait une erreur silencieuse."),
        ("h2", "5.3 Agent 3 — Évaluateur-Atteignabilité"),
        ("p",
         "Le troisième agent est le cœur du travail. Il analyse le code source du projet "
         "par arbre syntaxique pour déterminer quels paquets sont effectivement importés, "
         "puis croise cette information avec le graphe de dépendances."),
        ("p",
         "Le code du projet analysé n'est jamais exécuté ni importé. Chaque fichier est "
         "lu comme du texte et analysé syntaxiquement ; un fichier qui ne compile pas est "
         "signalé, pas exécuté. Cette contrainte est absolue : un outil de sécurité qui "
         "exécuterait le code qu'il analyse serait lui-même un vecteur d'attaque."),
        ("p",
         "La difficulté principale n'est pas l'analyse syntaxique mais la correspondance "
         "des noms. Une bibliothèque s'installe sous un nom et s'importe sous un autre : "
         "PyYAML s'importe sous le nom yaml, Pillow sous le nom PIL. Trois niveaux de "
         "certitude sont appliqués, du plus sûr au moins sûr : une table d'alias "
         "maintenue pour les cas connus ; à défaut la convention habituelle, qui est "
         "marquée comme convention et non comme fait ; et sinon rien, l'atteignabilité "
         "restant inconnue."),
        ("table", (
            ["Statut produit", "Condition", "Signification"],
            [("Atteignable", "Jamais produit au niveau paquet",
              "Exigerait de démontrer que la fonction vulnérable est appelée"),
             ("Potentiellement utilisé", "Le paquet est importé par le code analysé",
              "L'usage est établi, l'appel du code vulnérable ne l'est pas"),
             ("Potentiellement utilisé", "Un parent de ce paquet transitif est importé",
              "Le chemin de dépendance est fourni comme preuve"),
             ("Non démontré", "Aucun import trouvé, et le périmètre était connu",
              "Aucun chemin démontré dans le périmètre examiné ; ce n'est pas une "
              "preuve d'absence de risque"),
             ("Inconnu", "Nom d'import indéterminé ou rien à analyser",
              "Le système n'a pas pu conclure")],
            "Tableau 5.2 — Les statuts d'atteignabilité et leurs conditions.",
            [1.5, 2.1, 2.8])),
        ("p",
         "Chaque résultat porte sa preuve — le fichier et la ligne de l'import — ainsi que "
         "le périmètre analysé et les limites connues. C'est ce qui rend un verdict "
         "contestable, donc utilisable."),
        ("h2", "5.4 Agent 4 — Planificateur-Mise-à-Jour"),
        ("p",
         "Le quatrième agent construit les options de correction et applique les règles "
         "de priorité. La version recommandée est la plus petite version corrigée dont le "
         "comparateur confirme qu'elle sort de tous les intervalles affectés : le plus "
         "petit saut qui résout le problème est le moins risqué. Une version que le "
         "comparateur ne peut pas confirmer n'est pas proposée."),
        ("p",
         "La priorité combine le score CVSS et l'atteignabilité selon huit règles "
         "ordinales. Deux d'entre elles encodent une position explicite : un avis « non "
         "démontré » assorti d'un score critique conserve une priorité moyenne et ne tombe "
         "jamais au plus bas, car l'absence de chemin démontré n'est pas une absence de "
         "risque ; et un avis dépourvu de score reçoit la priorité « non calculée », "
         "jamais « faible », car ne pas savoir n'est pas une bonne nouvelle."),
        ("p",
         "Chaque élément du plan porte l'identifiant de la règle appliquée et les faits "
         "qu'elle a utilisés. Un ingénieur peut ainsi contester la règle plutôt que le "
         "résultat. Il n'existe aucun score de sécurité global, qui donnerait une fausse "
         "précision."),
        ("p",
         "Les commandes de correction sont proposées, jamais exécutées. Le contrat "
         "interdit toute autre valeur que « faux » au champ indiquant l'exécution, et une "
         "liste blanche stricte refuse les tuyaux, les redirections et le chaînage de "
         "commandes. Les contraintes du projet ne sont pas résolues — aucun résolveur "
         "n'est lancé — de sorte que chaque mise à jour demande une validation humaine."),
        ("h2", "5.5 Agent 5 — Restitution"),
        ("p",
         "Le cinquième agent consolide les faits et produit les livrables. Sa règle "
         "fondatrice est que tous les chiffres viennent du code : un modèle de langage, "
         "s'il était activé, ne rédigerait que du texte explicatif, et un validateur "
         "comparerait ensuite chaque nombre, chaque version et chaque identifiant présents "
         "dans ce texte à une fiche de faits typée. Un chiffre non traçable entraînerait "
         "le rejet du texte et le repli sur un gabarit déterministe."),
        ("p", "Quatre livrables sont produits à chaque analyse :"),
        ("bullets", [
            "un export JSON complet, revalidable par les contrats, qui contient "
            "l'inventaire, les vulnérabilités, les résultats d'atteignabilité, le plan de "
            "remédiation et les métriques de comparaison ;",
            "un SBOM au format CycloneDX 1.5, avec le graphe de dépendances, les "
            "vulnérabilités, leurs notations et l'état VEX de chacune ;",
            "un rapport lisible en HTML, en français, avec ses figures ;",
            "le même rapport en PDF, destiné à être transmis ou imprimé : page de "
            "garde, plan cliquable, pagination, et un bandeau de couverture partielle "
            "répété sur chaque page.",
        ]),
        ("p",
         "L'état VEX mérite une mention particulière. Le format permet de déclarer qu'une "
         "vulnérabilité n'affecte pas le produit. Le système n'émet jamais cette "
         "déclaration : une atteignabilité non démontrée reste « en cours de triage ». "
         "C'est une position assumée, et elle est vérifiée par un test."),

        ("pagebreak", None),

        # ================================================== CH 6
        ("h1", "Chapitre 6 — Honnêteté épistémique"),
        ("p",
         "Le risque principal d'un outil de sécurité n'est pas de manquer une faille : "
         "c'est qu'on croie son silence. Une alerte manquée laisse le risque inchangé ; "
         "un faux sentiment de sécurité le fait disparaître des écrans. Ce projet traite "
         "donc l'honnêteté épistémique comme une contrainte technique, pas comme une "
         "précaution de rédaction."),
        ("h2", "6.1 Les statuts qui n'existent pas"),
        ("p",
         "Le vocabulaire des résultats comporte quatre statuts d'atteignabilité : "
         "atteignable, potentiellement utilisé, non démontré et inconnu. Le statut « non "
         "affecté » n'existe pas dans les contrats de données : il est impossible de le "
         "produire, même par erreur de programmation."),
        ("p",
         "Par ailleurs, l'analyse étant au niveau du paquet et non de la fonction, le "
         "statut « atteignable » n'est jamais produit. Constater qu'un paquet est importé "
         "ne démontre pas que la fonction vulnérable est appelée. Le meilleur résultat "
         "possible est « potentiellement utilisé ». Cette retenue est vérifiée par un "
         "test, et elle coûte volontairement au système son résultat le plus "
         "spectaculaire."),
        ("h2", "6.2 Les règles et leur vérification"),
        ("table", (
            ["Règle", "Mise en œuvre vérifiable"],
            [("Une absence de preuve n'est pas une preuve d'absence",
              "« Non démontré » porte systématiquement le périmètre analysé et ses "
              "limites"),
             ("Le comptage de bases n'est pas un score de confiance",
              "Les compteurs s'appellent « bases ayant retourné » et « origines "
              "connues » ; le mot « confirmations » est absent"),
             ("Aucun score de sécurité global",
              "La priorité est ordinale et porte l'identifiant de la règle appliquée"),
             ("L'absence de donnée n'est pas une bonne nouvelle",
              "Une vulnérabilité sans score reçoit la priorité « non calculée », jamais "
              "« faible »"),
             ("Un échec d'analyse n'est pas un résultat négatif",
              "Une analyse qui échoue produit « inconnu » avec la mention « erreur "
              "d'analyse », jamais « non démontré »"),
             ("Les commandes sont proposées, jamais exécutées",
              "Le contrat l'interdit, et une liste blanche refuse tuyaux et chaînage"),
             ("Zéro vulnérabilité n'est pas une conclusion",
              "Le rapport écrit « non concluant » lorsque la couverture est partielle")],
            "Tableau 6.1 — Les règles d'honnêteté et leur mise en œuvre.",
            [2.7, 3.7])),
        ("h2", "6.3 Un cas concret : le mode hors ligne"),
        ("p",
         "Lorsque le système est exécuté sans accès au réseau, il ne trouve aucune "
         "vulnérabilité. Un outil naïf afficherait un résultat rassurant. Celui-ci écrit : "
         "« Aucune vulnérabilité trouvée, non concluant : la couverture est partielle. » "
         "Le comportement a été vérifié de bout en bout."),

        ("pagebreak", None),

        # ================================================== CH 7
        ("h1", "Chapitre 7 — Sécurité du système lui-même"),
        ("p",
         "Un scanner de chaîne d'approvisionnement lit du contenu écrit par des inconnus "
         "et constitue lui-même une cible. Une analyse de menaces a été conduite selon "
         "une méthode STRIDE simplifiée, limitée à ce que le système fait réellement. "
         "Chaque menace retenue est associée à une parade et au test qui la vérifie."),
        ("table", (
            ["Menace", "Parade"],
            [("Un caractère invisible dans un avis ou dans le code inverse ce qu'un "
              "humain lit",
              "Suppression des contrôles bidirectionnels dans toute donnée externe, et "
              "interdiction de ces caractères dans le code du projet"),
             ("Un texte d'avis contient la balise de clôture de son propre encadrement "
              "et s'en échappe",
              "Toute balise ouvrante ou fermante trouvée dans le contenu est neutralisée"),
             ("Une clé d'interface apparaît dans un journal ou un message d'erreur",
              "Masquage par valeurs connues et par formes, filtre et formateur de "
              "journal, messages d'exception nettoyés"),
             ("Un lien ou une jonction fait sortir l'analyse du dossier autorisé",
              "Les chemins sont résolus avant d'être comparés aux racines autorisées"),
             ("Une réponse réseau démesurée épuise la mémoire",
              "Taille maximale, corps abandonné sans être analysé"),
             ("Une redirection envoie la requête et son en-tête d'autorisation ailleurs",
              "Toute redirection changeant d'hôte est refusée"),
             ("Le code du projet analysé est exécuté",
              "Il n'est jamais importé ni exécuté : analyse syntaxique seulement"),
             ("Un texte d'avis fait embarquer une image du disque local dans le "
              "rapport, ou y affiche un faux statut rassurant",
              "Un seul module du projet peut construire un paragraphe de PDF, et il "
              "échappe tout contenu externe ; une règle d'architecture le vérifie"),
             ("Un nom d'analyse saisi dans l'interface sort du dossier de résultats, "
              "ou fait exécuter une commande supplémentaire",
              "Le nom est validé avant tout lancement, et la commande est construite "
              "en liste d'arguments, jamais remise à un interpréteur de commandes")],
            "Tableau 7.1 — Principales menaces et parades.",
            [3.0, 3.4])),
        ("p",
         "Les deux dernières menaces méritent un mot, car elles ont été découvertes en "
         "construisant les interfaces plutôt qu'en les imaginant. Le moteur de mise en "
         "page du PDF interprète un sous-ensemble de balises : un texte d'avis laissé "
         "brut permettait d'insérer dans le document une image lue sur le disque de la "
         "machine d'analyse, d'y créer un lien sortant, d'interrompre la génération avec "
         "une balise mal fermée, ou d'afficher en grand et en rouge une mention "
         "rassurante que le système ne produit jamais. La parade n'est pas la vigilance "
         "du développeur mais une règle structurelle : un seul fichier du projet a le "
         "droit de construire un paragraphe, et la suite de tests échoue si un autre "
         "s'y essaie. L'audit de cette surface tient donc dans la lecture d'un fichier."),
        ("p",
         "Les menaces non traitées sont écrites plutôt que tues : les archives "
         "compressées sont refusées plutôt que sécurisées, la protection des liens a été "
         "vérifiée sur jonction et non sur lien symbolique faute de droits, et la "
         "résistance sémantique à l'injection d'invite n'est pas mesurée puisque aucun "
         "modèle n'est appelé."),

        ("pagebreak", None),

        # ================================================== CH 8
        ("h1", "Chapitre 8 — Réalisation et validation"),
        ("h2", "8.1 Technologies employées"),
        ("table", (
            ["Domaine", "Choix", "Justification"],
            [("Langage", "Python 3.11",
              "Écosystème cible de l'analyse et disponibilité des outils d'analyse "
              "syntaxique"),
             ("Contrats de données", "Pydantic 2",
              "Validation à la construction, refus des champs inattendus"),
             ("Orchestration", "LangGraph 1.3.2",
              "État typé, parallélisme, points de reprise, interruption"),
             ("Client réseau", "httpx",
              "Transport simulable, indispensable pour tester les cas d'erreur"),
             ("Format de SBOM", "CycloneDX 1.5, écrit à la main",
              "Document court et entièrement maîtrisé ; aucune dépendance ajoutée"),
             ("Interface", "Streamlit",
              "Tableau de bord sans développement web ; thème et composants fournis"),
             ("Génération de PDF", "ReportLab",
              "Mise en page maîtrisée, document déterministe, aucune dépendance "
              "système requise sous Windows"),
             ("Tests", "pytest",
              "Paramétrage, marqueurs, et exécution rapide de la suite complète")],
            "Tableau 8.1 — Technologies et justification des choix.",
            [1.4, 1.9, 3.1])),
        ("h2", "8.2 Stratégie de test"),
        ("p",
         f"La suite compte {tests} tests répartis selon l'organisation du code. Trois "
         "principes la gouvernent."),
        ("bullets", [
            "Chaque test vérifie une règle explicite et prouve que l'échec survient pour "
            "la bonne raison, et non par accident.",
            "Aucun test n'appelle le réseau par défaut : les tests marqués « live » sont "
            "exclus, et les cas d'erreur réseau sont joués par un transport simulé.",
            "Une fonctionnalité n'est déclarée testée que si un test du dépôt le prouve ; "
            "le fichier de maturité porte la date de la dernière validation de chaque "
            "ligne.",
        ]),
        ("table", (
            ["Domaine", "Tests", "Ce qui est vérifié"],
            d["test_rows"],
            "Tableau 8.2 — Répartition de la suite de tests. Les nombres sont relevés "
            "dans la suite elle-même au moment de la production de ce rapport.",
            [1.7, 0.8, 3.9])),
        ("h2", "8.3 Reproductibilité"),
        ("p",
         "L'installation a été reproduite à partir d'un clone neuf du dépôt sur une "
         "seconde machine : les versions des bibliothèques obtenues sont identiques et la "
         "suite de tests passe à l'identique. Les versions sont épinglées dans le fichier "
         "de configuration du paquet, et un test vérifie que ces épingles correspondent "
         "aux versions réellement installées — une mise à jour silencieuse est donc "
         "impossible."),

        ("pagebreak", None),

        # ================================================== CH 9
        ("h1", "Chapitre 9 — Interfaces et restitution"),
        ("p",
         "Deux interfaces donnent accès aux résultats : un rapport généré à chaque "
         "analyse, et un tableau de bord. Toutes deux appliquent les mêmes règles de "
         "vocabulaire : aucun emploi des mots « sûr » ou « non affecté » comme statut, "
         "aucune couleur verte dans une colonne de sécurité, et les résultats « non "
         "démontré » visibles par défaut."),
        ("h2", "9.1 Le rapport produit par l'agent 5"),
        ("p",
         "Chaque analyse produit un rapport autonome en français, comportant sept "
         "sections et quatre figures. Il s'ouvre sur un encadré de fiabilité qui annonce "
         "le statut du scan, la qualité de l'inventaire, l'absence d'appel à un modèle de "
         "langage et le niveau d'analyse atteint. Le lecteur sait ainsi ce qu'il lit avant "
         "de lire les chiffres."),
        ("figure", ("shot_report_header",
                    "Figure 9.1 — En-tête du rapport généré : encadré de fiabilité, "
                    "indicateurs et comparaison des alertes.")),
        ("p",
         "La section consacrée à la remédiation présente, pour chaque vulnérabilité, la "
         "règle de priorité appliquée. C'est ce qui distingue une priorisation auditable "
         "d'un classement opaque."),
        ("figure", ("shot_report_remediation",
                    "Figure 9.2 — Plan de remédiation : chaque ligne porte la règle qui "
                    "a produit sa priorité.")),
        ("p",
         "Tout contenu provenant de l'extérieur est échappé avant affichage : un texte "
         "d'avis ne peut pas injecter de balise dans le rapport. Cette garantie repose "
         "sur une règle d'architecture et non sur la vigilance du développeur : un seul "
         "module du projet a le droit de construire un paragraphe du document, et un "
         "test échoue si un autre fichier s'y essaie. La règle a une raison précise : le "
         "moteur de mise en page interprète un sous-jeu de balises, et un texte d'avis "
         "laissé brut permettait d'embarquer une image du disque local dans le document, "
         "d'y créer un lien sortant, ou d'afficher en grand et en rouge un faux statut "
         "rassurant."),
        ("p",
         "Le même rapport est produit dans deux formats. La version HTML se consulte "
         "dans un navigateur ; la version PDF est le document que l'on transmet. Cette "
         "dernière ajoute une page de garde, un plan cliquable, une pagination « page x "
         "sur y », et surtout un bandeau de couverture partielle répété sur chaque page : "
         "une page imprimée seule, détachée du reste, continue d'annoncer les limites de "
         "l'analyse dont elle est issue. Le document est déterministe : deux exécutions "
         "sur les mêmes données produisent deux fichiers identiques octet pour octet, ce "
         "qui permet de prouver qu'un rapport n'a pas été retouché."),
        ("h2", "9.2 Le SBOM CycloneDX"),
        ("figure", ("shot_cyclonedx",
                    "Figure 9.3 — Extrait du SBOM CycloneDX : notation, paquet affecté "
                    "et état VEX, qui reste « en cours de triage ».")),
        ("h2", "9.3 Le tableau de bord"),
        ("p",
         "Le tableau de bord comporte sept pages : lancer une analyse, vue d'ensemble, "
         "inventaire, vulnérabilités, atteignabilité, remédiation et traçabilité. Il ne "
         "contient aucun client de modèle de langage et n'exécute jamais le graphe dans "
         "son propre processus : il lit les fichiers produits par les analyses. Cette "
         "contrainte est une règle d'architecture, vérifiée par un test, et non une "
         "simple intention."),
        ("p",
         "Lancer une analyse depuis l'interface ne contredit pas cette règle, parce que "
         "l'interface ne fait rien elle-même : elle démarre un processus séparé, comme "
         "le ferait un utilisateur depuis un terminal, et affiche la commande exacte "
         "qu'elle exécute. Trois raisons imposent cette séparation. L'environnement "
         "d'exécution rejoue son script à chaque interaction de l'utilisateur, ce qui "
         "relancerait ou interromprait une analyse en cours ; une analyse doit survivre "
         "au rafraîchissement du navigateur ; et un plantage de l'analyse ne doit pas "
         "emporter l'interface. Le nom donné à l'analyse devient un nom de dossier : il "
         "est validé avant tout lancement, et les séparateurs de chemin y sont refusés. "
         "De la même manière, l'interface ne fabrique pas le rapport PDF — la couche qui "
         "produit les documents ne lui est pas accessible — elle le demande au même "
         "exécutable, puis le propose au téléchargement."),
        ("p",
         "L'interface est présentée en thème sombre par défaut, le thème clair restant "
         "accessible à tout moment. Les deux palettes partagent une contrainte héritée "
         "des règles de vocabulaire : aucune teinte verte n'y figure, y compris dans les "
         "graphiques, car le vert se lit « sans danger » et l'analyse ne produit jamais "
         "cette conclusion. Les polices restent celles du système d'exploitation : "
         "charger une police distante ferait sortir une requête du poste pendant une "
         "analyse de sécurité."),
        ("figure", ("shot_dashboard_overview",
                    "Figure 9.4 — Tableau de bord, page « vue d'ensemble » : les "
                    "indicateurs et la répartition des statuts d'atteignabilité.")),
        ("p",
         "La page consacrée à l'inventaire montre la qualité calculée du SBOM et les "
         "limites qui l'accompagnent : ici, l'absence de dépendances transitives, due au "
         "format du fichier lu. L'interface n'affiche jamais un inventaire sans dire ce "
         "qu'il ne contient pas."),
        ("figure", ("shot_dashboard_sbom",
                    "Figure 9.5 — Tableau de bord, page « SBOM » : qualité calculée, "
                    "limites de l'inventaire et liste des composants.")),
        ("p",
         "La page consacrée à l'atteignabilité permet de sélectionner un résultat et "
         "d'afficher ce qui le fonde : son statut, le fichier et la ligne de l'import qui "
         "lui sert de preuve, le périmètre analysé et les limites connues. C'est "
         "l'endroit où le système expose le plus clairement ce qu'il sait et ce qu'il ne "
         "sait pas."),
        ("figure", ("shot_dashboard_reach",
                    "Figure 9.6 — Tableau de bord, page « atteignabilité » : le détail "
                    "d'un résultat avec sa preuve et ses limites.")),
        ("p",
         "La page consacrée à la remédiation affiche, pour chaque vulnérabilité, la "
         "règle de priorité qui s'est appliquée et la commande de mise à jour proposée. "
         "Cette commande n'est jamais exécutée par le système : elle est affichée pour "
         "qu'un humain la relise, la compare aux contraintes de son projet et décide. "
         "L'interface indique d'ailleurs, pour chaque ligne, les raisons pour lesquelles "
         "une validation humaine est demandée."),
        ("figure", ("shot_dashboard_remediation",
                    "Figure 9.7 — Tableau de bord, page « remédiation » : la règle "
                    "appliquée, la version recommandée et la commande proposée.")),

        ("pagebreak", None),

        # ================================================== CH 10
        ("h1", "Chapitre 10 — Protocole expérimental"),
        ("p",
         f"Le corpus est constitué de {projects} projets Python construits pour "
         "l'expérience, de tailles contrastées : de une à vingt dépendances déclarées. "
         "Chaque projet comporte des dépendances réellement vulnérables, épinglées à des "
         "versions anciennes, et un code source qui n'en importe qu'une partie. L'un des "
         "projets sert de témoin : son unique dépendance est à jour et utilisée."),
        ("p",
         "Deux configurations sont comparées sur les mêmes analyses, de sorte que la "
         "comparaison porte sur la méthode d'interprétation et non sur deux "
         "implémentations différentes :"),
        ("table", (
            ["Configuration", "Définition"],
            [("A — présence",
              "Tout avis affectant une version installée, ce que rapporte un scanner "
              "classique"),
             ("B — informée par l'atteignabilité",
              "Les mêmes avis, séparés selon que le paquet est effectivement utilisé "
              "dans le code analysé")],
            "Tableau 10.1 — Les deux configurations comparées.",
            [2.0, 4.4])),
        ("p",
         "Ce qui est compté comme « restant à examiner » en configuration B est la somme "
         "des résultats « potentiellement utilisé » et « inconnu ». Placer les inconnus du "
         "côté du travail à faire est le choix conservateur : un résultat que le système "
         "n'a pas su établir n'est jamais compté comme un gain."),
        ("p",
         "Une précision méthodologique est essentielle : un avis « non démontré » n'est "
         "pas un faux positif de la configuration A. Il reste présent dans le rapport, "
         "simplement classé plus bas. La mesure porte donc sur un changement de "
         "priorisation, et non sur une élimination d'alertes."),

        ("pagebreak", None),

        # ================================================== CH 11
        ("h1", "Chapitre 11 — Résultats"),
        ("h2", "11.1 Alertes avant et après atteignabilité"),
        ("figure", ("fig1",
                    f"Figure 11.1 — Nombre total d'alertes à examiner, configuration A "
                    f"contre configuration B, sur {projects} projets.")),
        ("table", ("__corpus__", None,
                   "Tableau 11.1 — Résultats par projet du corpus.", None)),
        ("p",
         f"Sur l'ensemble du corpus, {before} alertes produites par la détection fondée "
         f"sur la présence deviennent {after} alertes à examiner une fois l'atteignabilité "
         f"prise en compte, soit une dépriorisation de {reduction:.0f} pour cent."),
        ("figure", ("fig4",
                    "Figure 11.2 — Taux de dépriorisation projet par projet. Le projet "
                    "témoin reste à zéro.")),
        ("p", "__control__"),
        ("h2", "11.2 Répartition des statuts d'atteignabilité"),
        ("figure", ("fig2",
                    "Figure 11.3 — Répartition des statuts sur l'ensemble du corpus. "
                    "« Atteignable » est à zéro par conception.")),
        ("table", ("__reach__", None,
                   "Tableau 11.2 — Statuts d'atteignabilité par projet.", None)),
        ("p",
         "Aucun résultat n'est classé « atteignable », ce qui est attendu : ce statut "
         "exigerait de démontrer que la fonction vulnérable est appelée. Aucun résultat "
         "n'est « inconnu » non plus sur ce corpus, car tous les paquets concernés "
         "figurent dans la table d'alias ou suivent la convention de nommage ; sur un "
         "corpus plus hétérogène, cette colonne se remplirait."),
        ("p",
         "Le statut d'exécution est « terminé avec couverture partielle » pour toutes les "
         "analyses. Ce n'est pas un échec : c'est la règle du système, qui refuse de "
         "déclarer une analyse complète lorsque des sources prévues n'ont pas été "
         "interrogées."),
        ("h2", "11.3 Priorisation"),
        ("figure", ("fig3",
                    "Figure 11.4 — Répartition des priorités après application des huit "
                    "règles ordinales.")),
        ("p",
         "La distribution obtenue illustre les deux règles décrites au chapitre 5 : les "
         "avis dont le paquet est utilisé remontent vers les priorités hautes, tandis que "
         "les avis sans score restent en « non calculée » plutôt que de glisser vers le "
         "bas du classement."),

        ("pagebreak", None),

        ("h2", "11.4 Dépendances directes contre dépendances transitives"),
        ("p",
         "Les sections précédentes portent sur le corpus de référence, décrit par des "
         "fichiers requirements. Ces fichiers ne portent aucun graphe : les analyses "
         "publiées n'y comptent donc **aucune dépendance transitive**, alors que c'est "
         "le sujet même de ce travail. Un second corpus a été construit à partir des "
         "mêmes projets et du même code source, mais décrit par des fichiers de "
         "verrouillage résolus par un vrai résolveur, qui portent le graphe complet."),
        ("p",
         "Ce second jeu ne remplace pas le premier : les chiffres de référence restent "
         "ceux publiés plus haut. Il permet en revanche de poser la question que le "
         "corpus de référence ne permettait pas de poser."),
        ("table", (
            ["Famille", "Avis", "À examiner", "Dépriorisé"],
            [("Dépendances directes",
              str(locked["families"]["DIRECT"]["alerts"]),
              str(locked["families"]["DIRECT"]["remaining"]),
              f'{locked["families"]["DIRECT"]["reduction"]:.0f} %'),
             ("Dépendances transitives",
              str(locked["families"]["TRANSITIVE"]["alerts"]),
              str(locked["families"]["TRANSITIVE"]["remaining"]),
              f'{locked["families"]["TRANSITIVE"]["reduction"]:.0f} %')],
            "Tableau 11.3 — Effet de l'atteignabilité selon la famille de dépendance, "
            f"sur les {locked['projects']} projets du corpus verrouillé.",
            [2.2, 1.2, 1.4, 1.5])) if locked else ("p", ""),
        ("p",
         "L'écart est le résultat le plus instructif de ce travail. L'atteignabilité "
         "**ne traite pas les deux familles de la même façon** : elle conserve "
         "proportionnellement bien plus d'avis transitifs que d'avis directs. La raison "
         "tient au mécanisme lui-même : une dépendance transitive dont le parent est "
         "importé par le code est remontée comme potentiellement utilisée, par son "
         "chemin de dépendance. Le système ne la déclasse pas sous prétexte que le code "
         "du projet ne l'importe pas directement."),
        ("p",
         "C'est le comportement prudent attendu d'un outil de sécurité, et c'est le "
         "premier élément de réponse réel à l'hypothèse H2."),

        ("h2", "11.5 Avis rapportés et vulnérabilités distinctes"),
        ("p",
         f"Le branchement d'un outil externe a mis au jour un défaut de comptage. La "
         f"base OSV rapporte une même faille sous deux espaces de noms, une fois en "
         f"GHSA et une fois en PYSEC, chacune se déclarant alias de l'autre. Compter "
         f"les avis revient donc à compter certaines failles deux fois : les "
         f"{distinct['reported']} avis du corpus de référence correspondent à "
         f"{distinct['distinct']} vulnérabilités distinctes, soit "
         f"{distinct['share']:.0f} pour cent d'enregistrements redondants."),
        ("p",
         "Les deux comptages sont désormais publiés et aucun n'est corrigé en silence. "
         "Le premier reste exact pour ce qu'il mesure, des enregistrements d'avis ; il "
         "ne doit simplement pas se lire comme un nombre de failles. Le taux de "
         "dépriorisation n'en est pas affecté, puisqu'il rapporte deux comptages de même "
         "nature et que les redondances figurent des deux côtés."),
        ("p",
         "Ce constat vaut d'être rapporté pour lui-même : il illustre qu'un chiffre "
         "produit par une chaîne automatisée peut être exact et malgré tout trompeur, "
         "et qu'il faut le confronter à une source indépendante pour s'en apercevoir."),

        ("pagebreak", None),

        # ================================================== CH 12
        ("h1", "Chapitre 12 — Discussion"),
        ("p",
         f"Les mesures soutiennent l'hypothèse H1 : l'atteignabilité apporte bien une "
         f"information que la présence ne contient pas. Sur ce corpus, {reduction:.0f} "
         "pour cent des avis concernent des paquets dont aucun usage n'a pu être démontré "
         "dans le code analysé. Le contraste avec le projet témoin, à zéro pour cent, "
         "montre que cette information est discriminante et non un artefact de la "
         "méthode."),
        ("p",
         "L'hypothèse H2, portant sur les chemins de dépendances, **n'est pas testée par "
         "ce corpus de référence**, et il faut le dire sans détour : ses quatre projets "
         "sont décrits par des fichiers requirements, qui ne portent aucun graphe "
         "transitif. Les analyses publiées au début de ce chapitre comptent donc zéro "
         "dépendance transitive, alors même que la question de recherche porte sur "
         "elles."),
        ("p",
         "Le second corpus, décrit par des fichiers de verrouillage, permet en revanche "
         "de la mettre à l'épreuve, et le résultat de la section 11.4 est net : "
         f"l'atteignabilité dépriorise "
         f"{locked['families']['DIRECT']['reduction']:.0f} pour cent des avis portant "
         f"sur des dépendances directes, mais seulement "
         f"{locked['families']['TRANSITIVE']['reduction']:.0f} pour cent des avis "
         "transitifs. L'information apportée par les chemins de dépendances est donc "
         "réelle et discriminante, et elle joue dans le sens prudent : le système "
         "conserve davantage ce qu'il connaît le moins bien." if locked else
         "Un second corpus décrit par des fichiers de verrouillage reste à produire."),
        ("p",
         "Deux réserves tempèrent ce résultat. Les quatre projets du second corpus sont "
         "construits pour l'exercice, comme ceux du premier. Et les versions de leurs "
         "dépendances transitives sont celles qu'un résolveur choisit aujourd'hui, non "
         "celles qu'un projet réel aurait figées à l'époque de ses dépendances "
         "directes. H2 est donc **soutenue, non démontrée**."),
        ("p",
         "L'hypothèse H3 n'est pas testée au sens strict. Le système produit bien une "
         "priorisation informée par l'atteignabilité, et cette priorisation est auditable, "
         "mais aucune mesure ne compare le coût de remédiation avec et sans cette "
         "information."),
        ("p",
         f"Au-delà des chiffres, le résultat le plus solide de ce travail est peut-être "
         "méthodologique. L'architecture par contrats rend certaines erreurs impossibles "
         "à écrire : un statut « non affecté » ne peut pas être produit, une commande hors "
         "liste blanche ne peut pas être construite, un secret ne peut pas entrer dans un "
         f"événement de trace. Les {tests} tests du projet ne vérifient pas seulement que "
         "le code fonctionne ; ils vérifient qu'il reste honnête."),

        # ================================================== CH 13
        ("h1", "Chapitre 13 — Limites et menaces à la validité"),
        ("h2", "13.1 Validité interne"),
        ("p",
         f"La comparaison porte sur deux lectures de la même analyse, ce qui écarte les "
         "différences d'implémentation entre outils, mais interdit de parler de précision "
         "ou de rappel : il n'existe pas de vérité terrain indépendante indiquant, pour "
         f"chaque avis, s'il est réellement exploitable. Le chiffre de {reduction:.0f} "
         "pour cent mesure un changement de priorisation, pas une élimination de faux "
         "positifs."),
        ("p",
         "L'analyse d'atteignabilité est statique. Les imports dynamiques, la réflexion, "
         "le chargement de greffons et le code généré lui échappent. Un paquet chargé "
         "dynamiquement serait classé « non démontré » à tort : c'est la principale source "
         "de faux négatifs de la méthode."),
        ("p",
         "La correspondance entre nom de distribution et nom d'import repose sur une table "
         "d'alias courte et, à défaut, sur une convention. Un paquet absent de la table et "
         "ne suivant pas la convention produirait un « non démontré » erroné. Les "
         "résultats obtenus par convention sont signalés comme tels."),
        ("h2", "13.2 Validité externe"),
        ("p",
         f"Le corpus compte {projects} projets construits pour l'expérience, et non des "
         "projets réels issus de dépôts publics. Leur composition — beaucoup de "
         "dépendances déclarées, peu importées — favorise mécaniquement une forte "
         "dépriorisation. Un projet réel, dont les dépendances sont plus souvent "
         "utilisées, donnerait un taux plus faible. Le résultat ne doit donc pas être "
         "extrapolé tel quel."),
        ("h2", "13.3 Couverture par rapport au sujet"),
        ("table", (
            ["Élément du sujet", "État", "Conséquence"],
            [("SBOM au format CycloneDX", "Implémenté",
              "CycloneDX 1.5 avec graphe de dépendances et états VEX"),
             ("OSV.dev", "Implémenté", "Source principale de l'évaluation"),
             ("NVD", "Implémenté",
              "Enrichissement par CVE, activable en option ; limité à cinq requêtes par "
              "trente secondes sans clé"),
             ("Syft", "Implémenté, optionnel",
              "Second avis sur l'inventaire. Sur le projet de démonstration, Syft "
              "confirme les 18 composants sur 18 produits par le générateur du projet"),
             ("Grype", "Implémenté, optionnel",
              "Troisième source et référence externe, appliquée au SBOM produit par le "
              "projet. Ce n'est pas une vérité terrain : Grype interroge en partie les "
              "mêmes bases"),
             ("Quatre agents", "Implémentés",
              "Un cinquième agent de restitution a été ajouté"),
             ("Dépendances transitives", "Implémenté, testé et mesuré",
              "Exercé sur un second corpus décrit par des fichiers de verrouillage. Le "
              "corpus de référence, en requirements, n'expose aucun graphe")],
            "Tableau 13.1 — Couverture du sujet et conséquences sur les résultats.",
            [1.8, 1.5, 3.1])),
        ("h2", "13.4 Limites fonctionnelles"),
        ("p",
         "Le système couvre l'écosystème PyPI uniquement. Le CVSS 4.0 n'est pas calculé. "
         "Les défenses contre l'injection d'invite sont vérifiées au niveau des contrats, "
         "mais leur résistance sémantique face à un modèle réel n'est pas mesurée, "
         "puisque aucun modèle n'est appelé."),

        # ================================================== CH 14
        ("h1", "Chapitre 14 — Travaux futurs"),
        ("table", (
            ["Direction", "Apport attendu"],
            [("Vérité terrain annotée sur des projets réels",
              "Permettrait de calculer précision et rappel, et de transformer la mesure "
              "actuelle en évaluation au sens strict"),
             ("Atteignabilité au niveau fonction",
              "Permettrait de produire le statut « atteignable », aujourd'hui "
              "inaccessible, et de distinguer un import d'un appel"),
             ("Corpus de projets réels avec fichiers de verrouillage",
              "Les projets du second corpus sont construits pour l'exercice ; des "
              "dépôts publics annotés donneraient à la mesure transitive une portée "
              "qu'elle n'a pas encore"),
             ("Dédoublonnage des avis à la source",
              "Près de la moitié des avis rapportés décrivent une faille déjà rapportée "
              "sous un autre espace de noms ; les regrouper dès la collecte éviterait de "
              "présenter deux fois le même travail"),
             ("Activation des agents à modèle de langage",
              "Permettrait de mesurer la résistance sémantique à l'injection d'invite"),
             ("Stockage et historique des analyses",
              "Permettrait la comparaison entre deux analyses successives d'un même "
              "projet")],
            "Tableau 14.1 — Directions de travail, par valeur décroissante.",
            [2.6, 3.8])),

        # ================================================== CONCLUSION
        ("h1", "Conclusion générale"),
        ("p",
         f"Ce travail a produit un système multi-agents fonctionnel, qui analyse un projet "
         "Python de bout en bout : lecture des dépendances, construction du SBOM, "
         "interrogation d'OSV et de NVD, analyse d'atteignabilité au niveau du paquet, "
         "priorisation par règles auditables et export aux formats JSON et CycloneDX. Le "
         f"système comprend {modules} modules et {tests} tests automatisés, et son "
         "architecture en couches est vérifiée par un test qui analyse le code source."),
        ("p",
         f"Sur un corpus de {projects} projets et {before} avis de sécurité réels, la "
         f"prise en compte de l'atteignabilité déplace {reduction:.0f} pour cent des "
         "alertes vers une priorité inférieure, sans en écarter aucune. Le projet témoin, "
         "à zéro pour cent, confirme que ce déplacement n'est pas automatique."),
        ("p",
         "La contribution la plus durable de ce travail n'est cependant pas ce chiffre, "
         "qui dépend du corpus. C'est la démonstration qu'un système d'analyse de sécurité "
         "peut être construit de telle sorte que ses propres surinterprétations "
         "deviennent impossibles : un statut « non affecté » qui n'existe pas dans le "
         "vocabulaire, une commande dangereuse qui ne peut pas être construite, un secret "
         "qui ne peut pas entrer dans une trace. Dans un domaine où un faux sentiment de "
         "sécurité coûte plus cher qu'une alerte manquée, cette contrainte vaut autant que "
         "la mesure."),
        ("p",
         "Les limites de ce travail sont nombreuses et explicitement documentées : une "
         "seule source principale, une analyse au niveau du paquet, un corpus construit "
         "pour l'exercice et sans vérité terrain indépendante. Elles définissent le "
         "programme de travail qui prolongerait naturellement ce projet."),
    ]
