# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>Entraînement des LLM - Préparation des données

{{#include ../../banners/hacktricks-training.md}}

**Voici mes notes tirées du livre vivement recommandé** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **avec quelques informations supplémentaires.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

Vous devriez commencer par lire cet article pour découvrir quelques concepts de base à connaître :


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Tokenisation

> [!TIP]
> L’objectif de cette phase est de **diviser l’entrée en jetons et de les associer à des identifiants de jeton**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Échantillonnage des données

> [!TIP]
> L’objectif de cette phase est de préparer des séquences d’entraînement d’une longueur de contexte choisie, ainsi que leurs cibles de prédiction décalées.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Embeddings de jetons

> [!TIP]
> L’objectif de cette troisième phase est très simple : **Attribuer à chacun des jetons précédents du vocabulaire un vecteur de la dimension souhaitée pour entraîner le modèle.** Chaque mot du vocabulaire sera un point dans un espace de X dimensions.\
> Notez qu’au départ, la position de chaque mot dans l’espace est simplement initialisée « aléatoirement » et que ces positions sont des paramètres entraînables (elles seront améliorées au cours de l’entraînement).
>
> De plus, pendant la phase d’embedding des jetons, **une autre couche d’embedding est créée** pour représenter, dans ce cas, **la position absolue du mot dans la phrase d’entraînement**. Ainsi, un mot situé à différentes positions dans la phrase possède une représentation différente.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Mécanismes d’attention

> [!TIP]
> L’objectif de cette quatrième phase est très simple : **Appliquer des mécanismes d’attention**. Ceux-ci consisteront en un grand nombre de **couches répétées** qui vont **capturer la relation entre un mot du vocabulaire et ses voisins dans la phrase courante utilisée pour entraîner le LLM**.\
> De nombreuses couches sont utilisées à cette fin ; beaucoup de paramètres entraînables vont donc capturer ces informations.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. Architecture du LLM

> [!TIP]
> L’objectif de cette cinquième phase est très simple : **Développer l’architecture complète du LLM**. Tout assembler, appliquer toutes les couches et créer toutes les fonctions nécessaires pour générer du texte, convertir du texte en identifiants et inversement.
>
> Cette architecture sera utilisée à la fois pour l’entraînement et pour la prédiction de texte après son entraînement.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Préentraînement et chargement de modèles

> [!TIP]
> L’objectif de cette sixième phase est très simple : **Entraîner le modèle à partir de zéro**. Pour cela, l’architecture du LLM précédente sera utilisée avec des boucles parcourant les ensembles de données, ainsi que les fonctions de perte et l’optimiseur définis, afin d’entraîner tous les paramètres du modèle.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. Améliorations de LoRA pour l’ajustement fin

> [!TIP]
> LoRA réduit considérablement le nombre de paramètres entraînables et l’état de l’optimiseur nécessaires à l’ajustement fin d’un modèle préentraîné.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Ajustement fin pour la classification

> [!TIP]
> L’objectif de cette section est de montrer comment ajuster finement un modèle déjà préentraîné afin que, plutôt que de générer du texte, le LLM fournisse les **probabilités que le texte donné appartienne à chacune des catégories proposées** (par exemple, pour déterminer si un texte est du spam ou non).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Ajustement fin pour suivre des instructions

> [!TIP]
> L’objectif de cette section est de montrer comment **ajuster finement un modèle déjà préentraîné pour qu’il suive des instructions**, plutôt que de simplement générer du texte, par exemple en répondant à des tâches comme un chatbot.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Construire un grand modèle de langage (à partir de zéro) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
