# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>Outils et plateformes de modèles d’IA

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>Exécuter et entraîner des modèles localement

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**Transformers de Hugging Face**](https://github.com/huggingface/transformers)

Hugging Face Transformers est une bibliothèque open source permettant de charger, d’entraîner et de servir des modèles préentraînés pour des tâches de texte, de vision, d’audio, de vidéo et multimodales. L’hébergement des modèles et des jeux de données est assuré séparément par Hugging Face Hub.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain est un framework permettant de créer des applications et des agents pilotés par des modèles, avec des fonctionnalités de construction de prompts, de gestion de l’historique et de l’état des conversations, ainsi que des intégrations d’outils, de récupération, de modèles, d’API et de bases de données.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>Tester la réactivation d’objets sérialisés dans LangChain

Lorsqu’une application accepte des entrées utilisateur ou des sorties de modèle **structurées** , vérifiez si les dictionnaires imbriqués sont conservés dans `metadata`, `additional_kwargs`, `response_metadata`, l’historique de conversation enregistré ou un flux d’exécution. LangChain utilise des dictionnaires balisés par `lc` comme objets sérialisés. Dans les allers-retours `dumps()`/`dumpd()` → `load()`/`loads()` concernés, un dictionnaire contrôlé par un attaquant pouvait être réactivé comme objet du framework au lieu de rester une donnée. Le chargement direct d’un manifeste non fiable est également dangereux ; une entrée sous forme de chaîne brute qui n’est jamais analysée comme un dictionnaire ne remplit pas cette condition préalable.<sup>[[10]](#references)[[11]](#references)</sup>

Dans le cadre d’un test autorisé, soumettez un canari inoffensif ayant la forme d’un constructeur **sous la forme d’un objet JSON imbriqué**, et non d’une chaîne, puis vérifiez si l’historique ou le flux en aval contient un objet `AIMessage` plutôt que le dictionnaire d’origine :<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

Vérifiez `RunnableWithMessageHistory`, `astream_log()` et `astream_events(version="v1")` lorsqu’ils sont effectivement utilisés. La réactivation réussie d’un objet peut contaminer l’historique de conversation ultérieur ; des listes d’autorisation plus larges peuvent instancier d’autres classes de confiance dont les constructeurs ont des effets secondaires. Ne confondez pas cela avec une exécution pickle sans restriction. La faille initiale permettant de s’échapper a été corrigée dans `langchain-core` 0.3.81/1.2.5, et un correctif ultérieur concernant les listes d’autorisation trop larges et les marqueurs de secrets a été publié dans les versions 0.3.85/1.3.3. Pour les manifestes non fiables, utilisez une version récente et limitez `allowed_objects` aux classes de messages ou à une liste explicite d’éléments sûrs, avec `secrets_from_env=False`.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> Pour la [cartographie des frontières de confiance des agents](AI-Agent-Security-Methodology.md), distinguez ce sujet du [RCE lors du chargement de fichiers de modèles](AI-Models-RCE.md).

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT propose des implémentations lisibles et des flux de travail en ligne de commande pour le préentraînement, le réglage fin, l’évaluation et le déploiement des modèles de langage pris en charge.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**Description :**\
LitServe est un framework de mise en service de modèles de Lightning AI, conçu pour exposer des API d’inférence avec des mécanismes de traitement par lots, de diffusion en continu, d’accélération et de mise à l’échelle.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl est un framework open source de post-entraînement et de réglage fin piloté par une configuration YAML. Il prend en charge des techniques telles que le réglage fin complet, LoRA/QLoRA, l’optimisation des préférences et l’entraînement multi-GPU ; il ne s’agit pas en soi d’une plateforme de déploiement cloud.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="try-models-online"></span>Essayer des modèles en ligne

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** est une plateforme et une communauté de premier plan dans le domaine de l’apprentissage automatique, particulièrement connue pour ses travaux sur le traitement automatique du langage naturel (TALN). Elle propose des outils, des bibliothèques et des ressources qui facilitent le développement, le partage et le déploiement de modèles d’apprentissage automatique.\
Le Hub propose plusieurs sections pertinentes :<sup>[[6]](#references)</sup>

* **Modèles** : un vaste référentiel de **modèles d’apprentissage automatique pré-entraînés** , où les utilisateurs peuvent parcourir, télécharger et intégrer des modèles pour diverses tâches comme la génération de texte, la traduction, la reconnaissance d’images, et bien plus encore.
* **Jeux de données :** une vaste **collection de jeux de données** utilisés pour entraîner et évaluer des modèles. Elle facilite l’accès à diverses sources de données, permettant aux utilisateurs de trouver et d’exploiter les données adaptées à leurs projets d’apprentissage automatique.
* **Spaces :** une plateforme permettant d’héberger et de partager des **applications interactives d’apprentissage automatique** et des démonstrations. Elle permet aux développeurs de **mettre en valeur** leurs modèles en action, de créer des interfaces conviviales et de collaborer avec d’autres en partageant des démonstrations en direct.

#### <span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>Inspecter les journaux d’exécution des Spaces publics

Le code du dépôt d’un Space public peut révéler quelles entrées et variables d’environnement son application journalise. Dans le cadre d’une évaluation autorisée, inspectez son flux de journaux **d’exécution** séparément de l’interface de l’application. Hugging Face documente le point de terminaison SSE des journaux des Spaces ; des recherches ont révélé que les journaux des Spaces publics pouvaient être consultés par d’autres utilisateurs du Hub et contenir parfois des clés API, des invites utilisateur ou un jeton d’accès au mode développeur journalisé dans l’URL d’une requête. Un jeton présent dans un journal n’est pertinent que si le mode privilégié correspondant est toujours activé et que le jeton est encore valide.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

Utilisez un jeton associé à votre compte Hub autorisé ; il ne s’agit **pas** d’une demande visant à obtenir le secret du propriétaire du Space. La réponse est un flux SSE (lignes `data:`). Faites le lien entre les valeurs exposées, le code du Space et son environnement d’exécution actuel, au lieu de supposer qu’un nom de variable prouve que sa valeur a été divulguée. Pour un [point de terminaison Gradio ou de moteur de modèles auto-hébergé](AI-Exposed-Self-Hosted-AI-Services.md), consultez plutôt cette page.<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **et** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** est un référentiel et une bibliothèque de composants de modèles entraînés et réutilisables, notamment de modules utilisés avec TensorFlow/Keras. **Kaggle** propose séparément des notebooks, des jeux de données, des compétitions et des modèles.<sup>[[7]](#references)[[9]](#references)</sup>

* **Modules :** une vaste collection de modèles pré-entraînés et de composants de modèles, où les utilisateurs peuvent parcourir, télécharger et intégrer des modules pour des tâches comme la classification d’images, la représentation vectorielle de texte, et bien plus encore.
* **Tutoriels :** des guides étape par étape et des exemples qui aident les utilisateurs à implémenter et à ajuster des modèles à l’aide de TensorFlow Hub.
* **Documentation :** des guides complets et des références d’API qui aident les développeurs à utiliser efficacement les ressources du référentiel.

## [**Replicate**](https://replicate.com/home)

**Replicate** est une plateforme hébergée permettant d’exécuter des modèles d’apprentissage automatique empaquetés via une interface web ou une API.<sup>[[8]](#references)</sup>

* **Modèles :** un référentiel de modèles d’apprentissage automatique proposés par la communauté, que les utilisateurs peuvent parcourir, essayer et intégrer dans leurs applications avec un minimum d’effort.
* **Accès à l’API :** des API permettant d’appeler des modèles depuis des applications sans avoir à gérer l’infrastructure d’inférence sous-jacente.

## <span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>Renforcement de la sécurité de l’inférence auto-hébergée

Pour déployer un serveur de modèles sur site, consultez [le renforcement de la sécurité de l’inférence LLM auto-hébergée](AI-Self-Hosted-LLM-Inference-Hardening.md) pour les listes d’autorisation des points de terminaison, les conteneurs à sockets UNIX sans privilèges, les autorisations des périphériques GPU et le confinement LSM.

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>Attaquer les services d’IA auto-hébergés exposés

Pour effectuer l’empreinte numérique en boîte noire et tester des exécuteurs de modèles auto-hébergés, des outils de création d’agents, des interfaces de démonstration de ML, des clusters de calcul et des bases de données vectorielles, consultez [Services d’IA auto-hébergés exposés](AI-Exposed-Self-Hosted-AI-Services.md).



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Hugging Face Transformers](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Documentation de Hugging Face Hub](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Documentation de Replicate](https://replicate.com/docs)
- [9] [Documentation de Kaggle](https://www.kaggle.com/docs)
- [10] [Avis de sécurité de LangChain sur l’injection par sérialisation](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [Avis de sécurité de LangChain sur la restauration non sécurisée d’objets](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [API de chargement et modèle de menace de LangChain](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [API des journaux de Hugging Face Spaces](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [Votre Space est ma zone : risques de sécurité des applications d’IA sur les hubs de modèles](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
