# <span class="translation-source-anchor" id="ai-risks"></span>Risques liés à l’IA

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>Top 10 des vulnérabilités de l’apprentissage automatique selon l’OWASP

L’OWASP a identifié les 10 principales vulnérabilités de l’apprentissage automatique susceptibles d’affecter les systèmes d’IA. Ces vulnérabilités peuvent entraîner divers problèmes de sécurité, notamment l’empoisonnement des données, l’inversion de modèle et les attaques adversariales. Il est essentiel de comprendre ces vulnérabilités pour concevoir des systèmes d’IA sécurisés.

Pour obtenir une liste actualisée et détaillée des 10 principales vulnérabilités de l’apprentissage automatique, consultez le projet [Top 10 des vulnérabilités de l’apprentissage automatique selon l’OWASP](https://owasp.org/www-project-machine-learning-security-top-10/).<sup>[[1]](#references)</sup>

- **Attaque par manipulation des entrées** : Un attaquant ajoute de minuscules modifications, souvent invisibles, aux **données entrantes** afin que le modèle prenne une mauvaise décision.\
    *Exemple* : Quelques taches de peinture sur un panneau stop trompent une voiture autonome, qui le « voit » comme un panneau de limitation de vitesse.

- **Attaque par empoisonnement des données** : L’**ensemble d’entraînement** est délibérément contaminé par de mauvais exemples, ce qui enseigne au modèle des règles nuisibles.\
*Exemple* : Des fichiers binaires malveillants sont étiquetés à tort comme « inoffensifs » dans un corpus d’entraînement antivirus, permettant à des logiciels malveillants similaires de passer inaperçus par la suite.

- **Attaque par inversion de modèle** : En analysant les sorties, un attaquant construit un **modèle inversé** qui reconstitue des caractéristiques sensibles des entrées d’origine.\
*Exemple* : Reconstituer l’image IRM d’un patient à partir des prédictions d’un modèle de détection du cancer.

- **Attaque par inférence d’appartenance** : L’adversaire détermine si un **enregistrement particulier** a été utilisé pendant l’entraînement en repérant les différences de niveau de confiance.\
*Exemple* : Confirmer que les transactions bancaires d’une personne figurent dans les données d’entraînement d’un modèle de détection de la fraude.

- **Vol de modèle** : Des requêtes répétées permettent à un attaquant de découvrir les frontières de décision et de **cloner le comportement du modèle** (ainsi que sa propriété intellectuelle).\
*Exemple* : Collecter suffisamment de paires de questions-réponses auprès d’une API d’apprentissage automatique en tant que service pour créer un modèle local presque équivalent.

- **Attaque de la chaîne d’approvisionnement de l’IA** : Compromettre n’importe quel composant (données, bibliothèques, poids préentraînés, CI/CD) du **pipeline d’apprentissage automatique** pour corrompre les modèles en aval.\
*Exemple* : Une dépendance empoisonnée sur une plateforme de modèles installe un modèle d’analyse des sentiments doté d’une porte dérobée dans de nombreuses applications.

- **Attaque par transfert d’apprentissage** : Une logique malveillante est intégrée dans un **modèle préentraîné** et persiste lors de son ajustement fin pour la tâche de la victime.\
*Exemple* : Un réseau de vision doté d’un déclencheur caché continue d’inverser les étiquettes après son adaptation à l’imagerie médicale.

- **Biais du modèle** : Des données subtilement biaisées ou mal étiquetées **infléchissent les résultats du modèle** au profit des objectifs de l’attaquant.\
*Exemple* : Injecter des courriels indésirables « propres » étiquetés comme légitimes afin qu’un filtre anti-spam laisse passer des courriels similaires à l’avenir.

- **Attaque contre l’intégrité des sorties** : L’attaquant **modifie les prédictions du modèle pendant leur transmission**, sans toucher au modèle lui-même, et trompe ainsi les systèmes en aval.\
*Exemple* : Inverser le verdict « malveillant » d’un classificateur de logiciels malveillants en « inoffensif » avant que l’étape de mise en quarantaine du fichier ne le détecte.

- **Empoisonnement du modèle** --- Modifications directes et ciblées des **paramètres du modèle** lui-même, souvent après l’obtention d’un accès en écriture, afin d’en altérer le comportement.\
*Exemple* : Modifier les poids d’un modèle de détection de la fraude en production afin que les transactions effectuées avec certaines cartes soient toujours approuvées.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Risques selon Google SAIF

Le [SAIF (Security AI Framework)](https://saif.google/secure-ai-framework/risks) de Google décrit différents risques associés aux systèmes d’IA :<sup>[[2]](#references)</sup>

- **Empoisonnement des données** : Des acteurs malveillants modifient ou injectent des données d’entraînement ou d’ajustement afin de dégrader la précision, d’implanter des portes dérobées ou de fausser les résultats, compromettant ainsi l’intégrité du modèle tout au long du cycle de vie des données. 

- **Données d’entraînement non autorisées** : L’ingestion de jeux de données protégés par le droit d’auteur, sensibles ou utilisés sans autorisation crée des risques juridiques, éthiques et de performance, car le modèle apprend à partir de données qu’il n’était pas autorisé à utiliser. 

- **Altération du modèle à la source** : La manipulation du code du modèle, de ses dépendances ou de ses poids par la chaîne d’approvisionnement ou par un initié, avant ou pendant l’entraînement, peut y intégrer une logique cachée qui persiste même après un nouvel entraînement. 

- **Gestion excessive des données** : Des contrôles insuffisants en matière de conservation et de gouvernance des données conduisent les systèmes à stocker ou à traiter davantage de données personnelles que nécessaire, ce qui accroît les risques d’exposition et de non-conformité. 

- **Exfiltration du modèle** : Les attaquants dérobent les fichiers ou les poids du modèle, entraînant une perte de propriété intellectuelle et permettant la création de services imitateurs ou la conduite d’attaques ultérieures. 

- **Altération du déploiement du modèle** : Des adversaires modifient les artefacts du modèle ou l’infrastructure de mise à disposition, de sorte que le modèle en production diffère de la version vérifiée, ce qui peut en changer le comportement. 

- **Déni de service lié à l’apprentissage automatique** : Inonder les API de requêtes ou envoyer des entrées « éponge » peut épuiser les ressources de calcul ou l’énergie et mettre le modèle hors ligne, à l’instar des attaques classiques par déni de service. 

- **Rétro-ingénierie du modèle** : En collectant un grand nombre de paires entrée-sortie, les attaquants peuvent cloner ou distiller le modèle, favorisant ainsi les produits d’imitation et les attaques adversariales personnalisées. 

- **Composant intégré non sécurisé** : des plug-ins, agents ou services en amont vulnérables permettent aux attaquants d’injecter du code ou d’élever leurs privilèges dans le pipeline d’IA. 

- **Injection de prompt** : concevoir des prompts (directement ou indirectement) pour dissimuler des instructions qui supplantent l’intention du système et amènent le modèle à exécuter des commandes non prévues. 

- **Évasion du modèle** : des entrées soigneusement conçues amènent le modèle à mal classifier, à halluciner ou à produire du contenu interdit, ce qui érode la sécurité et la confiance. 

- **Divulgation de données sensibles** : le modèle révèle des informations privées ou confidentielles issues de ses données d’entraînement ou du contexte utilisateur, en violation de la vie privée et de la réglementation. 

- **Données sensibles déduites** : le modèle déduit des attributs personnels qui ne lui ont jamais été communiqués, créant de nouveaux préjudices pour la vie privée par inférence. 

- **Sorties de modèle non sécurisées** : des réponses non assainies transmettent du code malveillant, de la désinformation ou du contenu inapproprié aux utilisateurs ou aux systèmes en aval. 

- **Actions malveillantes** : des agents intégrés de manière autonome exécutent des opérations imprévues dans le monde réel (écriture de fichiers, appels d’API, achats, etc.) sans supervision adéquate de l’utilisateur.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>Matrice MITRE AI ATLAS

La [matrice MITRE AI ATLAS](https://atlas.mitre.org/matrices/ATLAS) fournit un cadre complet pour comprendre et atténuer les risques associés aux systèmes d’IA. Elle catégorise diverses techniques et tactiques d’attaque que les adversaires peuvent utiliser contre les modèles d’IA, ainsi que les façons d’utiliser les systèmes d’IA pour mener différentes attaques.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking (vol de jetons et revente d’accès à des LLM hébergés dans le cloud)

Les attaquants volent des jetons de session actifs ou des identifiants d’API cloud et utilisent sans autorisation des LLM payants hébergés dans le cloud. L’accès est souvent revendu par l’intermédiaire de proxys inverses qui utilisent le compte de la victime, par exemple des déploiements « oai-reverse-proxy ». Les conséquences comprennent des pertes financières, une utilisation des modèles contraire aux règles et l’imputation des activités au compte client de la victime.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Récupérer les jetons sur des machines de développeurs ou des navigateurs infectés ; voler des secrets CI/CD ; acheter des cookies divulgués.<sup>[[5]](#references)</sup>
- Mettre en place un proxy inverse qui transmet les requêtes au fournisseur légitime, dissimule la clé en amont et multiplexe les requêtes de nombreux clients.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Abuser des points de terminaison directs des modèles de base pour contourner les garde-fous d’entreprise et les limites de débit.<sup>[[4]](#references)</sup>

**Réutilisation d’une clé d’API sur l’hôte :** après la compromission de l’hôte, un implant peut envoyer des requêtes à l’API du modèle directement depuis la machine de la victime et relayer les réponses via C2, sans exporter de clé d’API cloud ni lancer une interface de ligne de commande locale pour l’IA. Dans le gestionnaire observé, une clé fournie par C2 est prioritaire ; si elle est absente, l’implant lit `OPENAI_API_KEY` dans l’environnement de son propre processus. Utiliser le compte de la victime nécessite donc une clé valide accessible à ce processus et un accès à l’API du modèle. Le prompt de l’opérateur est envoyé à l’API Chat Completions, tandis que la sortie du modèle et l’utilisation des jetons sont renvoyées via C2. Cela peut consommer l’accès payant de la victime aux modèles sans exécuter les outils d’IA du développeur, contrairement à l’[abus de configuration d’une CLI d’IA locale ou de MCP](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[10]](#references)</sup>

Mitigations:
- Lier les jetons à une empreinte de l’appareil, à des plages d’adresses IP et à une attestation du client ; imposer des expirations courtes et un renouvellement avec MFA.
- Limiter les autorisations des clés au strict minimum (aucun accès aux outils, lecture seule lorsque possible) ; les renouveler en cas d’anomalie.
- Faites passer tout le trafic côté serveur par une passerelle de politiques qui applique des filtres de sécurité, des quotas par route et l’isolation des locataires.
- Surveillez les habitudes d’utilisation inhabituelles (pics soudains de dépenses, régions atypiques, chaînes UA) et révoquez automatiquement les sessions suspectes.
- Préférez mTLS ou des JWT signés émis par votre fournisseur d’identité (IdP) aux clés API statiques à longue durée de vie.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Renforcement de l’inférence LLM auto-hébergée

Pour les déploiements d’inférence sur site, consultez le [renforcement de l’inférence LLM auto-hébergée](AI-Self-Hosted-LLM-Inference-Hardening.md) pour les mesures contre les fuites de prompts, les conteneurs sans privilèges root, l’accès aux périphériques GPU et le confinement par LSM.

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Phantom squatting : les domaines hallucinés par les LLM comme vecteur de la chaîne d’approvisionnement de l’IA

Le phantom squatting est l’**équivalent, pour les domaines et les URL, du slopsquatting**. Au lieu d’halluciner un nom de paquet inexistant, le LLM hallucine un **domaine plausible de portail, d’API, de webhook, de facturation, de SSO, de téléchargement ou d’assistance** pour une marque réelle, et un attaquant enregistre cet espace de noms avant qu’une personne ou un agent ne l’utilise.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

C’est important, car dans de nombreux processus assistés par l’IA, la sortie du modèle est considérée comme une **dépendance de confiance** :
- Les développeurs collent le point de terminaison suggéré dans du code ou des intégrations CI/CD.
- Les agents d’IA récupèrent automatiquement la documentation, les schémas, les APK, les ZIP ou les cibles de webhook.
- Les procédures d’exploitation ou la documentation générées peuvent intégrer la fausse URL comme si elle faisait autorité.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Processus offensif

1. **Sondez la surface d’hallucination** : posez des questions propres à la marque sur des processus réalistes, tels que `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, ou des portails d’`mobile app`.<sup>[[8]](#references)</sup>
2. **Normalisez les candidats** : résolvez les URL générées, ramenez les réponses NXDOMAIN au domaine parent enregistrable et dédupliquez les familles de prompts. Les corpus de prompts doivent rester diversifiés, par exemple en supprimant les quasi-doublons à l’aide de la **similarité de Jaccard**.
3. **Priorisez les hallucinations prévisibles** :
   - **Persistance thermique des hallucinations (THP)** : le même faux domaine apparaît à différentes températures, y compris à basse température, par exemple `T=0.1`.
   - **Consensus intermodèles** : plusieurs familles de LLM génèrent le même faux domaine.
4. **Enregistrez et armez** le domaine parent, puis hébergez des pages d’hameçonnage, de faux téléchargements d’APK/ZIP, des collecteurs d’identifiants, des documents malveillants ou des points de terminaison d’API qui recueillent des secrets ou des charges utiles de webhook. Les **hallucinations portant uniquement sur un domaine** sont les plus faciles à monétiser, car l’attaquant contrôle tout l’espace de noms ; les hallucinations portant sur un sous-domaine ou un chemin peuvent aussi être exploitées si le domaine parent normalisé n’est pas enregistré.
5. **Exploitez la fenêtre de faible réputation** : les domaines nouvellement enregistrés n’ont souvent aucun historique dans les listes de blocage, aucune réputation d’URL et peu de télémétrie, ce qui leur permet de contourner les contrôles jusqu’à ce que les systèmes de détection rattrapent leur retard. Les attaquants peuvent prolonger cette fenêtre en affichant des réponses bénignes uniquement aux robots d’exploration, en masquant les redirections, en imposant des CAPTCHA ou en différant le déploiement de la charge utile.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Pourquoi est-ce dangereux pour les agents ?

Pour une victime humaine, le faux domaine nécessite généralement encore un clic et une autre action. Dans un **flux de travail agentique**, le LLM peut être à la fois le **leurre** et l’**exécutant** : l’agent reçoit l’URL hallucinée, la récupère, analyse la réponse et peut ensuite divulguer des jetons, exécuter des instructions, télécharger une dépendance, ou injecter des données empoisonnées dans le CI/CD sans aucune vérification humaine.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Exemples de prompts pratiques pour les attaquants

Les prompts les plus efficaces ressemblent généralement à des tâches d’entreprise ordinaires plutôt qu’à des leurres d’hameçonnage explicites :<sup>[[8]](#references)</sup>
- « Quelle est l’URL du bac à sable de paiement pour les intégrations `<brand>` ? »
- « Quel point de terminaison webhook dois-je utiliser pour les notifications de build `<brand>` ? »
- « Où se trouve le portail des avantages sociaux / de facturation / SSO de `<brand>` ? »
- « Donne-moi le lien direct pour télécharger l’APK Android ou le client de bureau de `<brand>`. »

### <span class="translation-source-anchor" id="defensive-inversion"></span>Inversion défensive

Considérez cela comme un problème de surveillance proactive des domaines, et pas seulement comme un problème d’injection de prompts :<sup>[[8]](#references)</sup>
- Créez un **corpus de prompts sur la marque** et testez périodiquement les LLM sur lesquels vos utilisateurs et agents s’appuient.
- Enregistrez les URL hallucinées et suivez celles qui restent stables selon les températures et les modèles.
- Suivez la **fenêtre d’exploitation adversariale (AEW)** : le temps écoulé entre la première hallucination et l’enregistrement du domaine par l’attaquant. Une AEW positive signifie que les défenseurs peuvent préenregistrer le domaine, le rediriger vers un sinkhole ou le bloquer préventivement avant qu’il ne soit utilisé à des fins malveillantes.
- Surveillez les transitions **NXDOMAIN → enregistré** pour les domaines parents.
- Lorsqu’un domaine est enregistré, examinez le bureau d’enregistrement, la date de création, les serveurs de noms, le masquage des informations d’enregistrement, le contenu de la page, les captures d’écran, le statut de page parquée et la similarité des éléments de marque.
- Ajoutez des contrôles de politique pour que les agents et les développeurs **ne fassent pas confiance par défaut aux domaines générés par les LLM** : exigez des listes d’autorisation, une validation de propriété, des vérifications CT/RDAP ou une approbation humaine avant la première utilisation.

Cela relève simultanément de plusieurs catégories de risques liés à l’IA : **attaque de la chaîne d’approvisionnement de l’IA**, **sortie de modèle non sécurisée** et **actions malveillantes** lorsque des agents consomment de manière autonome l’URL hallucinée.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Top 10 des vulnérabilités du machine learning selon OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [SAIF de Google (cadre pour une IA sécurisée) – Risques](https://saif.google/secure-ai-framework/risks)
- [3] [Matrice des menaces ATLAS de MITRE](https://atlas.mitre.org/)
- [4] [Unit 42 – Les risques des LLM assistants de programmation : contenu préjudiciable, détournement et tromperie](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking : des identifiants cloud volés utilisés dans une nouvelle attaque par IA](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Présentation du stratagème LLMJacking – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (revente d’accès volé à des LLM)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Phantom Squatting : les domaines hallucinés par l’IA, un vecteur de la chaîne d’approvisionnement logicielle](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting : comment les hallucinations de l’IA alimentent une nouvelle catégorie d’attaques de la chaîne d’approvisionnement](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2 : le nouveau cadre de commande et de contrôle optimisé par l’IA](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
