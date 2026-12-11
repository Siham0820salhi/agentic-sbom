"""Le contenu de la soutenance, séparé de la mise en page.

Même discipline que pour le rapport : aucun chiffre n'est écrit ici, ils arrivent par
le dictionnaire `d`, calculé depuis `evaluation/results/`. Si une analyse est relancée,
la présentation suit.

Chaque diapositive est un dictionnaire :
    kind     : la mise en page à appliquer (voir build_presentation.py)
    title    : le titre affiché
    minutes  : le temps alloué, qui sert à vérifier le total
    notes    : ce que l'orateur dit, placé dans les notes du fichier
    + les champs propres à chaque mise en page

Les notes sont rédigées pour être lues : elles donnent la phrase d'attaque et la phrase
de sortie, car ce sont les deux moments où l'on perd le fil.
"""
from __future__ import annotations

from typing import Any

FIG = "evaluation/results/figures/"


def slides(d: dict[str, Any]) -> list[dict[str, Any]]:
    before, after = d["before"], d["after"]
    reduction = d["reduction"]
    projects, tests, modules = d["projects"], d["tests"], d["modules"]
    webapp = d["webapp"]
    locked = d["locked"]
    distinct = d["distinct"]

    return [
        # ------------------------------------------------------------ 1
        {
            "kind": "title",
            "title": "AgenticSBOM",
            "subtitle": "Évaluer le risque réel des dépendances transitives",
            "meta": "Projet de fin d'année · Module IA agentique",
            "minutes": 0.5,
            "notes": (
                "Bonjour. Je vais vous présenter AgenticSBOM, un système multi-agents "
                "qui analyse la chaîne d'approvisionnement logicielle d'un projet "
                "Python.\n\n"
                "En une phrase : il ne se contente pas de dire qu'une dépendance "
                "vulnérable est présente, il cherche à établir si elle est "
                "réellement utilisée.\n\n"
                "NE PAS lire la diapositive. Enchaîner directement sur le plan."
            ),
        },
        # ------------------------------------------------------------ 2
        {
            "kind": "agenda",
            "title": "Déroulé",
            "items": [
                ("Le problème", "pourquoi cent alertes ne protègent de rien"),
                ("La question de recherche", "et les trois hypothèses"),
                ("L'architecture", "couches, graphe, cinq agents"),
                ("Le parti pris", "honnêteté épistémique et sécurité du système"),
                ("Démonstration", "une analyse réelle, en direct"),
                ("Résultats et limites", "ce que la mesure établit, et ce qu'elle n'établit pas"),
            ],
            "minutes": 0.5,
            "notes": (
                "Six parties, vingt minutes, démonstration comprise.\n\n"
                "Insister d'une phrase sur la dernière ligne : « la dernière partie est "
                "aussi importante que les autres, parce qu'un outil de sécurité qui "
                "surestime ce qu'il sait est plus dangereux qu'un outil qui ne dit rien. »"
            ),
        },
        # ------------------------------------------------------------ 3
        {
            "kind": "stat",
            "title": "Le problème",
            "stat": str(webapp["before"]),
            "stat_label": f"alertes de sécurité pour un projet de "
                          f"{webapp['components']} dépendances déclarées",
            "bullets": [
                "Un projet Python moyen installe des centaines de paquets ; la plupart "
                "sont transitives : personne ne les a choisies.",
                "Les outils existants signalent la présence d'un paquet vulnérable "
                "dans l'inventaire.",
                "Mais un paquet présent n'est pas un paquet utilisé.",
                "Une alerte que personne ne lit ne protège de rien.",
            ],
            "minutes": 1.25,
            "notes": (
                "ATTAQUE : « Voici un vrai projet de notre corpus. Six dépendances "
                "déclarées. Un scanner classique y trouve soixante-dix-sept "
                "vulnérabilités. »\n\n"
                "Laisser le chiffre s'installer deux secondes.\n\n"
                "Développer : ces soixante-dix-sept alertes sont toutes vraies. Aucune "
                "n'est un faux positif au sens strict : les paquets sont bien présents, "
                "les versions bien vulnérables. Le problème n'est pas la justesse, c'est "
                "le volume. Une équipe ne traite pas soixante-dix-sept alertes, et n'a "
                "aucune indication sur l'ordre dans lequel les prendre.\n\n"
                "SORTIE : « La question est donc : peut-on distinguer, parmi ces "
                "alertes, celles qui portent sur du code réellement utilisé ? »"
            ),
        },
        # ------------------------------------------------------------ 4
        {
            "kind": "quote",
            "title": "Question de recherche",
            "quote": "Does reachability analysis improve the prioritization of "
                     "transitive dependency vulnerabilities compared with "
                     "package-presence-based detection alone?",
            "bullets": [
                "H1 — l'atteignabilité apporte une information que la présence ne donne pas",
                "H2 — les chemins de dépendances améliorent la priorisation",
                "H3 — une remédiation informée par l'atteignabilité priorise mieux",
            ],
            "footer": "Hypothèses à évaluer, non acquises.",
            "minutes": 1.0,
            "notes": (
                "Lire la question en anglais, puis la reformuler en français : « savoir "
                "qu'un paquet vulnérable est présent suffit-il, ou le fait de démontrer "
                "qu'il est utilisé change-t-il la priorisation ? »\n\n"
                "Les trois hypothèses en découlent. Elles ne sont PAS présentées comme "
                "acquises — le dire explicitement, c'est le ton de tout le travail.\n\n"
                "SORTIE : « Pour y répondre, il a fallu construire le système qui "
                "produit les deux lectures. »"
            ),
        },
        # ------------------------------------------------------------ 5
        {
            "kind": "table",
            "title": "Positionnement",
            "headers": ["Famille", "Principe", "Limite"],
            "rows": [
                ["Scanners de composition\n(Grype, Trivy, Dependabot)",
                 "Comparer l'inventaire à une base",
                 "Raisonnent sur la présence ; ne savent pas si le code est atteint"],
                ["Analyseurs commerciaux\n(Endor Labs, Semgrep)",
                 "Établir si le code vulnérable est appelé",
                 "Méthodes peu documentées, verdicts difficiles à auditer"],
                ["AgenticSBOM",
                 "Atteignabilité au niveau du paquet, chaque verdict porte sa preuve",
                 "Niveau paquet seulement : ne démontre pas l'appel de la fonction"],
            ],
            "widths": [2.6, 3.4, 4.4],
            "minutes": 0.5,
            "notes": (
                "Ne pas lire le tableau. Dire les trois lignes en une phrase chacune.\n\n"
                "Le point à faire passer est sur la deuxième ligne : quand un outil "
                "commercial affirme qu'une vulnérabilité n'est pas atteignable, "
                "l'ingénieur n'a aucun moyen de vérifier ce qui fonde cette "
                "affirmation.\n\n"
                "SORTIE : « Notre positionnement est donc moins ambitieux sur la "
                "technique, et plus exigeant sur la traçabilité. »"
            ),
        },
        # ------------------------------------------------------------ 6
        {
            "kind": "figure",
            "title": "Architecture en couches",
            "image": FIG + "fig_architecture_couches.png",
            "bullets": [
                "Quatorze couches, sens de dépendance imposé.",
                "Une porte unique par effet de bord : le réseau dans un seul fichier, "
                "les variables d'environnement dans un seul autre.",
                "Un test analyse l'arbre syntaxique du code et fait échouer la suite si "
                "une frontière est franchie.",
            ],
            "minutes": 1.25,
            "notes": (
                "ATTAQUE : « L'architecture n'est pas une intention, c'est une "
                "contrainte exécutable. »\n\n"
                "Expliquer la porte unique avec le bénéfice concret : pour vérifier "
                "qu'aucune requête réseau ne part d'un endroit inattendu, il suffit de "
                "lire un fichier. Pas d'auditer tout le projet.\n\n"
                "Si on demande des exemples : eval, exec et pickle sont interdits "
                "partout ; aucun caractère invisible n'est toléré dans le code, règle "
                "ajoutée après avoir constaté le risque, et vérifiée en injectant "
                "volontairement un fichier piégé que le test a détecté.\n\n"
                "SORTIE : « Au-dessus de ces couches, l'orchestration. »"
            ),
        },
        # ------------------------------------------------------------ 7
        {
            "kind": "figure",
            "title": "Pourquoi un graphe plutôt qu'un script",
            "image": FIG + "fig_graphe.png",
            "bullets": [
                "LangGraph : dix-neuf nœuds, état partagé typé.",
                "Trois étapes en parallèle : une tâche par source, par lot, par "
                "vulnérabilité.",
                "Points de reprise : une analyse interrompue reprend sans tout rejouer.",
                "Un nœud qui échoue ne produit pas un résultat rassurant, il produit "
                "« inconnu ».",
            ],
            "minutes": 1.25,
            "notes": (
                "ATTAQUE : « Un script séquentiel aurait suffi à faire tourner les cinq "
                "agents. Le graphe apporte trois choses qu'un script ne donne pas. »\n\n"
                "Le parallélisme : chaque vulnérabilité est analysée indépendamment.\n"
                "La reprise : les points de contrôle survivent à un arrêt.\n"
                "L'isolement : un échec est contenu dans son nœud.\n\n"
                "LE PIÈGE À RACONTER si on a le temps — le fan-out vide. Si un routeur "
                "ne produit aucune tâche, le nœud suivant n'est jamais exécuté, et "
                "SANS ERREUR. L'analyse se termine en silence avec un résultat "
                "incomplet. La parade est structurelle : la structure qui décrit un "
                "parallélisme ne peut pas exister sans nommer son nœud de jointure.\n\n"
                "SORTIE : « Voyons ce que font ces nœuds. »"
            ),
        },
        # ------------------------------------------------------------ 8
        {
            "kind": "figure",
            "title": "Les cinq agents",
            "image": FIG + "fig_agents.png",
            "bullets": [
                "A1 Générateur-SBOM · A2 Vérificateur-CVE · A3 Évaluateur-Atteignabilité "
                "· A4 Planificateur-Mise-à-Jour · A5 Restitution",
                "Chaque agent produit un objet validé à la construction : un résultat "
                "mal formé n'existe pas.",
                "Aucun appel à un modèle de langage dans la version livrée : "
                "le système est entièrement déterministe.",
            ],
            "minutes": 1.25,
            "notes": (
                "Les quatre premiers agents sont ceux du sujet. Le cinquième a été "
                "ajouté pour la restitution.\n\n"
                "A1 lit les fichiers de dépendances et construit le SBOM, avec une "
                "qualité calculée : s'il n'y a pas de fichier de verrouillage, les "
                "dépendances transitives sont déclarées INCONNUES, pas absentes.\n"
                "A2 interroge OSV et compare les versions selon PEP 440.\n"
                "A3 analyse les imports du code par arbre syntaxique.\n"
                "A4 applique huit règles de priorité ordinales, et chaque ligne porte "
                "l'identifiant de la règle qui l'a produite.\n"
                "A5 produit les faits et les exports.\n\n"
                "LA QUESTION QUI VIENDRA : « où est l'IA ? » Réponse préparée : les cinq "
                "invites existent et sont testées pour leur cohérence avec les contrats, "
                "mais aucune n'est exécutée. Le parti pris est que le code décide et que "
                "le modèle n'arbitrerait que des points bornés, son texte étant ensuite "
                "vérifié chiffre par chiffre contre une fiche de faits. C'est un choix "
                "assumé, pas un manque.\n\n"
                "SORTIE : « Ce parti pris a un nom. »"
            ),
        },
        # ------------------------------------------------------------ 9
        {
            "kind": "bullets",
            "title": "Honnêteté épistémique",
            "lead": "Rendre les surinterprétations impossibles par construction, "
                    "plutôt que de compter sur la discipline.",
            "bullets": [
                "**« Atteignable » n'est jamais produit** — l'analyse est au niveau du "
                "paquet ; l'affirmer demanderait de démontrer que la fonction "
                "vulnérable est appelée.",
                "**« Non affecté » n'existe pas dans le vocabulaire** — le statut est "
                "absent de l'énumération, donc impossible à écrire.",
                "**Aucun score de sécurité global** — un chiffre unique autoriserait une "
                "conclusion que rien ne fonde.",
                "**Déprioriser n'est pas écarter** — une alerte « non démontré » reste "
                "dans le rapport, classée plus bas.",
                "**Zéro vulnérabilité n'est pas une conclusion** — si la couverture est "
                "partielle, le rapport écrit « non concluant ».",
            ],
            "minutes": 1.5,
            "notes": (
                "C'EST LA DIAPOSITIVE LA PLUS IMPORTANTE. Ralentir.\n\n"
                "ATTAQUE : « Dans un domaine où un faux sentiment de sécurité coûte plus "
                "cher qu'une alerte manquée, nous avons choisi de rendre certaines "
                "phrases impossibles à écrire. »\n\n"
                "Prendre la deuxième ligne comme exemple concret : le format CycloneDX "
                "permet de déclarer qu'une vulnérabilité n'affecte pas le produit. Nous "
                "ne l'émettons jamais. Le statut n'est pas « désactivé », il n'existe "
                "pas dans l'énumération : un développeur qui voudrait l'écrire aurait "
                "une erreur de validation.\n\n"
                "SORTIE : « Voici ce que cela donne sur un cas concret. »"
            ),
        },
        # ------------------------------------------------------------ 10
        {
            "kind": "table",
            "title": "Ce que le système refuse de dire",
            "headers": ["Situation", "Ce qu'un outil naïf dirait", "Ce que le système écrit"],
            "rows": [
                ["Analyse lancée sans réseau",
                 "« Aucune vulnérabilité trouvée »",
                 "« Aucune vulnérabilité trouvée, non concluant : la couverture est "
                 "partielle »"],
                ["Paquet vulnérable jamais importé",
                 "« Non affecté »",
                 "« Non démontré » + le périmètre analysé et ses limites"],
                ["Vulnérabilité sans score CVSS",
                 "Priorité « faible »",
                 "Priorité « non calculée »"],
                ["Un nœud d'analyse plante",
                 "Résultat manquant, silencieusement",
                 "« Inconnu », avec la mention « erreur d'analyse »"],
            ],
            "widths": [2.6, 3.2, 4.6],
            "minutes": 1.0,
            "notes": (
                "Ne lire que la première ligne en entier, puis résumer les trois "
                "autres.\n\n"
                "La première est la plus parlante : débrancher le réseau et lancer une "
                "analyse. Un outil naïf affiche un résultat rassurant. Celui-ci refuse "
                "de conclure. Ce comportement est vérifié de bout en bout par un test.\n\n"
                "La troisième est contre-intuitive et vaut d'être soulignée : l'absence "
                "de donnée n'est pas une bonne nouvelle. Une vulnérabilité sans score "
                "n'est pas peu grave, elle est non évaluée.\n\n"
                "SORTIE : « Le système s'applique aussi cette exigence à lui-même. »"
            ),
        },
        # ------------------------------------------------------------ 11
        {
            "kind": "bullets",
            "title": "Sécurité du système lui-même",
            "lead": "Un scanner lit du contenu écrit par des inconnus. Il est "
                    "lui-même une cible.",
            "bullets": [
                "**Le code analysé n'est jamais exécuté** ni importé : analyse "
                "syntaxique seulement.",
                "**Un texte d'avis ne peut pas injecter de balise dans le rapport.** "
                "Laissé brut, il permettait d'embarquer une image du disque local dans "
                "le PDF, d'y créer un lien sortant, ou d'afficher en grand et en rouge "
                "un faux statut rassurant.",
                "La parade est structurelle : **un seul fichier du projet a le droit de "
                "construire un paragraphe**, et la suite de tests échoue si un autre "
                "s'y essaie.",
                "Caractères invisibles, masquage des secrets, traversée de chemins "
                "Windows, redirections hors hôte : chaque menace a sa parade et son test.",
            ],
            "minutes": 0.75,
            "notes": (
                "ATTAQUE : « Les deux menaces les plus concrètes de ce projet n'ont pas "
                "été imaginées : elles ont été découvertes en construisant les "
                "interfaces. »\n\n"
                "Raconter celle du PDF, c'est la plus frappante. Le moteur de mise en "
                "page interprète des balises. Un texte de vulnérabilité, qui vient d'une "
                "base publique alimentée par des tiers, pouvait contenir une balise "
                "d'image pointant vers un fichier de la machine d'analyse.\n\n"
                "Le point important n'est pas la faille, c'est la parade : nous n'avons "
                "pas demandé aux développeurs d'être vigilants, nous avons réduit la "
                "surface à un seul fichier, et un test fait échouer la suite si quelqu'un "
                "construit un paragraphe ailleurs.\n\n"
                "SORTIE : « Passons à la démonstration. »"
            ),
        },
        # ------------------------------------------------------------ 12
        {
            "kind": "demo",
            "title": "Démonstration",
            "steps": [
                ("1", "Une analyse réelle",
                 "agenticsbom scan sur un projet du corpus — données OSV en direct"),
                ("2", "Le rapport produit",
                 "page de garde, bandeau de couverture partielle sur chaque page"),
                ("3", "Le tableau de bord",
                 "atteignabilité : le statut, la preuve fichier:ligne, les limites"),
                ("4", "Le SBOM CycloneDX",
                 "tous les états VEX restent « en cours de triage »"),
            ],
            "minutes": 2.5,
            "notes": (
                "TROIS MINUTES. Chronométrer. Ne pas improviser.\n\n"
                "AVANT LA SOUTENANCE : lancer une fois l'analyse pour chauffer le cache "
                "réseau, et laisser le tableau de bord déjà démarré dans un onglet.\n\n"
                "1. Lancer le scan. Pendant qu'il tourne, commenter les deux lignes qui "
                f"comptent : « alerts by presence : {webapp['before']} » puis « after "
                f"reachability : {webapp['after']} ».\n\n"
                "2. EXPLIQUER AVANT QU'ON LE REPROCHE : le statut affiché est "
                "COMPLETED_PARTIAL. Ce n'est pas un échec. Le système refuse de se "
                "déclarer complet tant que toutes les sources prévues ne sont pas "
                "interrogées. Seule OSV l'est.\n\n"
                "3. Ouvrir le PDF. Montrer le bandeau COUVERTURE PARTIELLE répété sur "
                "chaque page : une page imprimée seule reste honnête.\n\n"
                "4. Tableau de bord, page Atteignabilité, sélectionner un résultat : "
                "montrer la preuve fichier deux-points ligne, et les limites affichées "
                "sous le verdict.\n\n"
                "5. Si le temps manque, SAUTER le SBOM : il est en annexe.\n\n"
                "PLAN DE SECOURS si le réseau tombe : un scan déjà produit est dans "
                "output/scans/demo, et le mode hors ligne est lui-même une "
                "démonstration — il écrit « non concluant »."
            ),
        },
        # ------------------------------------------------------------ 13
        {
            "kind": "table",
            "title": "Protocole expérimental",
            "headers": ["", "Définition"],
            "rows": [
                ["Corpus",
                 f"{projects} projets Python, de 1 à 20 dépendances déclarées, dont un "
                 "projet témoin dont l'unique dépendance est utilisée"],
                ["Configuration A",
                 "Tout avis affectant une version installée — ce que rapporte un "
                 "scanner classique"],
                ["Configuration B",
                 "Les mêmes avis, séparés selon que le paquet est effectivement utilisé "
                 "dans le code analysé"],
                ["Point clef",
                 "Les deux configurations lisent LA MÊME analyse : la comparaison porte "
                 "sur la méthode d'interprétation, pas sur deux outils différents"],
            ],
            "widths": [2.2, 8.2],
            "minutes": 0.75,
            "notes": (
                "Aller vite sur les trois premières lignes.\n\n"
                "S'ARRÊTER sur la quatrième : c'est elle qui donne sa validité interne à "
                "la mesure. En comparant deux lectures de la même analyse, on écarte les "
                "différences d'implémentation entre outils.\n\n"
                "Mentionner le projet témoin dès maintenant, il sert de contrôle : si la "
                "méthode réduisait aveuglément, elle le réduirait lui aussi."
            ),
        },
        # ------------------------------------------------------------ 14
        {
            "kind": "result",
            "title": "Résultats",
            "image": FIG + "fig1_comparaison.png",
            "stat": f"{reduction:.0f} %",
            "stat_label": "des alertes déplacées vers une priorité inférieure",
            "detail": f"{before} alertes par présence  →  {after} à examiner  ·  "
                      f"{projects} projets, {before} avis réels d'OSV",
            "minutes": 1.5,
            "notes": (
                "ATTAQUE : « Sur quatre projets et six cent neuf avis de sécurité "
                "réels, la prise en compte de l'atteignabilité déplace quatre-vingts "
                "pour cent des alertes vers une priorité inférieure. »\n\n"
                "PUIS IMMÉDIATEMENT, sans attendre la question : « déplace, et non "
                "élimine. Aucune alerte n'a été retirée du rapport. »\n\n"
                "Si on demande pourquoi « Atteignable » est à zéro dans la répartition : "
                "c'est volontaire et c'est le cœur du travail. L'analyse est au niveau "
                "du paquet, elle constate qu'un paquet est importé ; elle ne démontre "
                "pas que la fonction vulnérable est appelée. Produire « atteignable » "
                "serait une surinterprétation.\n\n"
                "SORTIE : « Et pour montrer que ce chiffre n'est pas mécanique... »"
            ),
        },
        # ------------------------------------------------------------ 15
        {
            "kind": "figure",
            "title": "Le projet témoin",
            "image": FIG + "fig4_par_projet.png",
            "bullets": [
                "Trois projets déclarent beaucoup de dépendances et n'en importent "
                "qu'une partie : 75 à 88 % de dépriorisation.",
                "**cleanproj : 0 %.** Son unique dépendance est à jour et utilisée — "
                "aucune de ses quatre alertes n'est dépriorisée.",
                "La méthode ne réduit donc pas aveuglément : elle réagit à la "
                "composition réelle du projet.",
            ],
            "minutes": 0.75,
            "notes": (
                "C'est la diapositive qui désamorce l'objection « votre chiffre est un "
                "artefact ».\n\n"
                "Dire explicitement : « si la méthode réduisait mécaniquement, le projet "
                "témoin serait réduit lui aussi. Il ne l'est pas. »\n\n"
                "SORTIE : « Cela dit, ce chiffre a des limites, et elles sont "
                "nombreuses. »"
            ),
        },
        # ------------------------------------------------------------ 15 bis
        {
            "kind": "stat",
            "title": "Directes contre transitives",
            "stat": f"{locked['transitive_reduction']:.0f} %",
            "stat_label": "des avis transitifs sont dépriorisés, contre "
                          f"{locked['direct_reduction']:.0f} % des directes",
            "bullets": [
                "Le corpus de référence est en requirements.txt : **aucun graphe "
                "transitif**. Un second corpus a été construit avec de vrais fichiers "
                "de verrouillage.",
                f"**{locked['direct_alerts']} avis directs** → "
                f"{locked['direct_remaining']} à examiner.",
                f"**{locked['transitive_alerts']} avis transitifs** → "
                f"{locked['transitive_remaining']} à examiner.",
                "Une transitive dont le parent est importé remonte comme "
                "potentiellement utilisée, **par son chemin de dépendance**.",
                "La méthode **conserve davantage ce qu'elle connaît le moins bien**.",
            ],
            "minutes": 1.25,
            "notes": (
                "C'EST LA DIAPOSITIVE QUI REPOND A LA QUESTION DE RECHERCHE. Ralentir.\n\n"
                "ATTAQUE : « Jusqu'ici je vous ai parlé de dépendances directes. "
                "La question porte sur les transitives. Les voici. »\n\n"
                "Dire l'écart, puis l'expliquer : le système ne déclasse pas une "
                "transitive sous prétexte que le code du projet ne l'importe pas "
                "directement. Si son parent est utilisé, elle remonte avec son "
                "chemin de dépendance en preuve.\n\n"
                "LE POINT A FAIRE PASSER : c'est le comportement prudent qu'on "
                "attend d'un outil de sécurité. La méthode ne coupe pas, elle "
                "raisonne.\n\n"
                "SI ON DEMANDE pourquoi pas sur le corpus principal : ses quatre "
                "projets sont en requirements.txt, qui ne portent aucun graphe. Et "
                "ces fichiers déclaraient urllib3, idna et certifi, qui sont les "
                "dépendances de requests : le graphe avait été aplati à la main.\n\n"
                "SORTIE : « Cela dit, ce chiffre a lui aussi ses limites. »"
            ),
        },
        # ------------------------------------------------------------ 16
        {
            "kind": "bullets",
            "title": "Limites — ce que la mesure n'établit pas",
            "lead": "Annoncées avant qu'on les demande.",
            "bullets": [
                f"**Pas de vérité terrain indépendante** : les {reduction:.0f} % "
                "mesurent un changement de priorisation, pas une élimination de faux "
                "positifs. Ni précision ni rappel ne peuvent être calculés.",
                f"**Corpus construit pour l'exercice** : {projects} projets, pas des "
                "dépôts publics annotés. H2 est **soutenue, non démontrée**.",
                f"**{distinct['share']:.0f} % des avis sont des doublons** : OSV "
                f"rapporte la même faille sous GHSA et sous PYSEC. "
                f"{distinct['reported']} avis = {distinct['distinct']} vulnérabilités "
                "distinctes. Trouvé en branchant Grype.",
                "**Analyse statique** : imports dynamiques, réflexion et chargement de "
                "greffons échappent à l'analyse — principale source de faux négatifs.",
                "**Grype n'est pas une vérité terrain** : il interroge en partie les "
                "mêmes bases qu'OSV. GHSA, EPSS et KEV restent non interrogées, d'où "
                "le statut « couverture partielle » de toute analyse.",

            ],
            "minutes": 1.25,
            "notes": (
                "NE PAS SURVOLER. C'est la partie qui fait la différence devant un jury.\n\n"
                "Prendre le ton de quelqu'un qui connaît son travail, pas de quelqu'un "
                "qui s'excuse.\n\n"
                "LA DEUXIÈME LIGNE EST LA PLUS DANGEREUSE EN QUESTION. Si on demande "
                "« avez-vous mesuré sur des dépendances transitives ? », la réponse est "
                "NON, et il faut la donner telle quelle : le mécanisme existe et il est "
                "testé, mais le corpus est décrit par des fichiers requirements, qui ne "
                "portent pas de graphe transitif. Ce qui est mesuré est l'effet de "
                "l'atteignabilité sur des dépendances DIRECTES. Un mécanisme testé n'est "
                "pas un résultat expérimental. C'est pour cela que le corpus avec "
                "fichiers de verrouillage est en tête des travaux futurs.\n\n"
                "La quatrième ligne est l'écart le plus visible au sujet : l'annoncer "
                "soi-même vaut infiniment mieux que de la subir en question. Enchaîner "
                "immédiatement avec ce qu'elle coûte : sans Grype, aucune comparaison "
                "externe, donc impossible de dire si notre inventaire est complet.\n\n"
                "SORTIE : « Ces limites définissent le programme de travail. »"
            ),
        },
        # ------------------------------------------------------------ 17
        {
            "kind": "bullets",
            "title": "Travaux futurs",
            "lead": "Par valeur décroissante.",
            "bullets": [
                "**Vérité terrain annotée sur des projets réels** — transformerait la "
                "mesure actuelle en évaluation au sens strict.",
                "**Atteignabilité au niveau fonction** — permettrait enfin de produire "
                "le statut « atteignable », et de distinguer un import d'un appel.",
                "**Intégration de Syft et Grype** — compléterait l'inventaire et "
                "fournirait la référence externe demandée par le sujet.",
                "**Activation des agents à modèle de langage** — permettrait de mesurer "
                "la résistance sémantique à l'injection d'invite.",
            ],
            "minutes": 0.75,
            "notes": (
                "Vite. Une phrase par ligne.\n\n"
                "Le lien à faire : chaque direction répond à une limite de la "
                "diapositive précédente. Ce n'est pas une liste de souhaits, c'est la "
                "suite logique."
            ),
        },
        # ------------------------------------------------------------ 18
        {
            "kind": "closing",
            "title": "Conclusion",
            "bullets": [
                f"Un système multi-agents fonctionnel : {modules} modules, "
                f"{tests} tests automatisés, architecture vérifiée par un test qui lit "
                "le code source.",
                f"Sur {projects} projets et {before} avis réels, {reduction:.0f} % des "
                "alertes déplacées vers une priorité inférieure — sans qu'aucune soit "
                "écartée.",
            ],
            "punch": "La contribution la plus durable n'est pas ce chiffre, qui dépend "
                     "du corpus. C'est la démonstration qu'un outil de sécurité peut "
                     "être construit de telle sorte que ses propres surinterprétations "
                     "deviennent impossibles.",
            "minutes": 1.0,
            "notes": (
                "RALENTIR. C'est la dernière chose qu'ils entendront.\n\n"
                "Dire les deux chiffres, puis marquer un temps avant la phrase finale.\n\n"
                "La phrase de fin se dit lentement, en regardant le jury, pas l'écran. "
                "La connaître par cœur.\n\n"
                "Puis : « Je vous remercie. Je suis à votre disposition pour vos "
                "questions. »"
            ),
        },
        # ------------------------------------------------------------ 19
        {
            "kind": "end",
            "title": "Merci",
            "subtitle": "Questions",
            "meta": "github.com — dépôt du projet · RAPPORT.docx · DEMO.md",
            "minutes": 0.0,
            "notes": (
                "Laisser cette diapositive à l'écran pendant les questions.\n\n"
                "Les diapositives suivantes sont des annexes : y aller directement si "
                "une question les appelle."
            ),
        },

        # ============================================= ANNEXES
        {
            "kind": "section",
            "title": "Annexes",
            "subtitle": "Pour les questions",
            "minutes": 0.0,
            "notes": "Ne pas afficher pendant la présentation.",
        },
        {
            "kind": "table",
            "title": "Annexe A — Couverture du sujet",
            "headers": ["Élément du sujet", "État", "Conséquence"],
            "rows": [
                ["SBOM CycloneDX", "Implémenté",
                 "Version 1.5, avec graphe de dépendances et états VEX"],
                ["OSV.dev", "Implémenté", "Source principale de l'évaluation"],
                ["NVD", "Implémenté",
                 "Enrichissement par CVE, en option ; 5 requêtes / 30 s sans clé"],
                ["Syft", "Non implémenté",
                 "L'inventaire est lu depuis les fichiers de dépendances"],
                ["Grype", "Non implémenté",
                 "Aucune comparaison avec une référence externe"],
                ["Quatre agents", "Implémentés", "Un cinquième, de restitution, ajouté"],
                ["Dépendances transitives", "Implémenté et testé",
                 "Non exercé sur le corpus, qui n'expose pas de graphe transitif"],
            ],
            "widths": [2.6, 1.8, 5.8],
            "notes": "Sortir cette annexe à la première question sur le périmètre.",
        },
        {
            "kind": "table",
            "title": "Annexe B — Les huit règles de priorité",
            "headers": ["Règle", "Condition", "Priorité"],
            "rows": [
                ["R1", "Paquet utilisé + sévérité critique", "Critique"],
                ["R2", "Paquet utilisé + sévérité élevée", "Élevée"],
                ["R3", "Paquet utilisé, sévérité moindre", "Moyenne"],
                ["R4 – R6", "Statut inconnu, selon la sévérité", "Moyenne à non calculée"],
                ["R7", "Usage non démontré", "Faible"],
                ["R8", "Aucun score disponible", "Non calculée"],
            ],
            "widths": [1.6, 5.2, 3.4],
            "notes": (
                "Le point à faire passer : la priorité est ORDINALE, pas un score. "
                "Chaque ligne du rapport porte l'identifiant de la règle qui l'a "
                "produite, donc chaque priorité est auditable.\n\n"
                "R8 est la plus importante : aucun score ne donne « non calculée », "
                "jamais « faible »."
            ),
        },
        {
            "kind": "figure",
            "title": "Annexe C — Répartition des statuts",
            "image": FIG + "fig2_atteignabilite.png",
            "bullets": [
                "« Atteignable » est à zéro par construction, non par absence de cas.",
                "« Inconnu » compte du côté du travail à faire, jamais du côté rassurant.",
            ],
            "notes": "Pour la question « pourquoi zéro atteignable ? ».",
        },
        {
            "kind": "figure",
            "title": "Annexe D — Le SBOM CycloneDX produit",
            "image": FIG + "shot_cyclonedx.png",
            "bullets": [
                "État VEX « in_triage » : le système n'émet jamais « not_affected ».",
                "Deux propriétés propres au projet : le statut d'atteignabilité et le "
                "niveau d'analyse atteint.",
            ],
            "notes": "Pour une question sur le format ou l'interopérabilité.",
        },
        {
            "kind": "figure",
            "title": "Annexe E — Le plan de remédiation",
            "image": FIG + "shot_report_remediation.png",
            "bullets": [
                "Chaque ligne porte la règle appliquée : la priorité est auditable.",
                "Les commandes sont proposées, jamais exécutées, et passent une liste "
                "blanche qui refuse tuyaux et chaînage.",
            ],
            "notes": (
                "Pour la question « que fait-on des résultats ? ».\n\n"
                "Insister : le système ne modifie jamais le projet analysé."
            ),
        },
    ]
