# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>L’IA en cybersécurité

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Principaux algorithmes d’apprentissage automatique

Le meilleur point de départ pour découvrir l’IA est de comprendre le fonctionnement des principaux algorithmes d’apprentissage automatique. Cela vous aidera à comprendre comment l’IA fonctionne, comment l’utiliser et comment l’attaquer :


{{#ref}}
./AI-Supervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Unsupervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Reinforcement-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Deep-Learning.md
{{#endref}}

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Préparation et évaluation des données de modèles

Pour les partitions de jeux de données, les métriques classiques et les attaques côté réponse sur la notation basée sur les LLM, consultez [la préparation et l’évaluation des données de modèles](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Architecture des LLM

La page suivante présente les bases de chaque composant nécessaire pour créer un LLM élémentaire à l’aide de transformers :


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Outils et plateformes pour les modèles

Pour exécuter, ajuster, déployer ou essayer des modèles, consultez le [guide des outils et plateformes de modèles d’IA](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Sécurité de l’IA

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Limites de confiance des passerelles LLM

Pour la sécurité des passerelles, consultez :

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Méthodologie de sécurité des agents d’IA

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Cadres de gestion des risques liés à l’IA

Deux cadres de référence utiles pour commencer à évaluer les risques des systèmes d’IA sont l’OWASP Machine Learning Security Top 10 et le Secure AI Framework (SAIF) de Google. Ils sont complémentaires et ne constituent pas une liste exhaustive des cadres de gestion des risques liés à l’IA.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Attaques adversariales guidées par l’interprétabilité mécaniste

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Limites de confiance des navigateurs intégrés

Pour les ponts entre les assistants de bureau et les navigateurs, l’usurpation de l’adresse affichée dans les onglets et la lecture de fichiers locaux depuis le contexte d’un worker, consultez [les limites de confiance des navigateurs intégrés aux assistants d’IA](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Sécurité des prompts d’IA

Les LLM ont fait exploser l’utilisation de l’IA ces dernières années, mais ils ne sont pas parfaits et peuvent être piégés par des prompts adversariaux. Il s’agit d’un sujet très important pour comprendre comment utiliser l’IA en toute sécurité et comment l’attaquer :


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>Exécution de code à distance (RCE) dans les modèles d’IA

Il est très courant que les développeurs et les entreprises exécutent des modèles téléchargés sur Internet. Pourtant, le simple chargement d’un modèle peut suffire à exécuter du code arbitraire sur le système. Il s’agit d’un sujet très important pour comprendre comment utiliser l’IA en toute sécurité et comment l’attaquer :


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Pour les risques liés au chargement de modèles Keras `.keras`/HDF5, aux couches Lambda et à l’analyse des gadgets après correctif, consultez [la désérialisation des modèles Keras et la recherche de gadgets](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Contournement du KYC assisté par l’IA

La vidéo générative peut être combinée à l’injection de caméra virtuelle et à la manipulation de l’API de la caméra pour contourner des procédures KYC, de vérification de l’âge et de contrôle biométrique du vivant peu robustes :


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protocole de contexte des modèles d’IA

MCP (Model Context Protocol) est un protocole ouvert qui permet de connecter des applications d’IA à des outils et à des sources de données. Comme les serveurs MCP peuvent exposer des données et des actions, les évaluations doivent inclure l’autorisation, le consentement, la validation des entrées des outils et l’examen des frontières de confiance.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Pour utiliser un client MCP afin d’examiner le trafic web intercepté, consultez [Burp MCP : examen du trafic assisté par LLM](../pentesting-web/burp-mcp.md) ; le test du serveur MCP lui-même reste traité dans le chapitre sur la sécurité MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protocole d’agent à agent (A2A) pour l’IA

A2A permet aux agents de se découvrir au moyen d’une fiche d’agent et de s’envoyer des tâches via HTTP. Testez les fiches d’agent, l’autorisation des tâches, les webhooks de notification push et les fiches étendues :

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Services d’IA auto-hébergés exposés

Empreinte et tests des moteurs de modèles, générateurs d’agents, interfaces de démonstration ML, clusters de calcul et bases de données vectorielles exposés qui fonctionnent sans authentification :

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Renforcement de l’inférence LLM auto-hébergée

Pour les contrôles de déploiement sur site, consultez [le renforcement de l’inférence LLM auto-hébergée](AI-Self-Hosted-LLM-Inference-Hardening.md) : fuite de prompts, conteneurs sans privilèges root, accès aux périphériques GPU et confinement LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing assisté par l’IA et découverte automatisée de vulnérabilités


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Examen du code source et validation des vulnérabilités assistés par l’IA

Pour l’examen des sources et des puits, les parcours de tâches des points d’entrée mobiles, les audits de motifs du noyau et la validation fondée sur des preuves :

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Rétro-ingénierie assistée par l’IA

[Rétro-ingénierie partielle, détection d’invariants MBA, décodage lié à l’environnement et validation des extracteurs automatisés](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Robots de test d’intrusion web en boîte noire basés sur l’IA

Les agents propulsés par des LLM peuvent automatiser des processus de test d’intrusion web en boîte noire de longue durée, à condition de disposer d’une observabilité, d’une orchestration, d’une gestion des sessions authentifiées et d’une validation adversariale :


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Top 10 de la sécurité du machine learning de l’OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Cadre de sécurité pour l’IA (SAIF)](https://saif.google/)
- [3] [Protocole de contexte des modèles — Introduction](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
