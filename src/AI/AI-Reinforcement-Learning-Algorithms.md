# <span class="translation-source-anchor" id="algorithmes-de-reinforcement-learning"></span><span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Algorithmes d’apprentissage par renforcement

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Apprentissage par renforcement

L’apprentissage par renforcement (RL) est un type d’apprentissage automatique dans lequel un agent apprend à prendre des décisions en interagissant avec un environnement. L’agent reçoit des retours sous forme de récompenses ou de pénalités en fonction de ses actions, ce qui lui permet d’apprendre au fil du temps des comportements optimaux. Le RL est particulièrement utile pour les problèmes dont la résolution implique une prise de décision séquentielle, comme la robotique, les jeux et les systèmes autonomes.<sup>[[5]](#references)</sup>

### Q-learning

Le Q-learning est un algorithme d’apprentissage par renforcement sans modèle qui apprend la valeur des actions dans un état donné. Il utilise une table Q pour stocker l’utilité attendue d’une action particulière dans un état particulier. L’algorithme met à jour les valeurs Q en fonction des récompenses reçues et des récompenses futures maximales attendues.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Initialisation** : initialiser la table Q avec des valeurs arbitraires (souvent des zéros).
2. **Sélection de l’action** : choisir une action à l’aide d’une stratégie d’exploration (par exemple, ε-greedy, où une action aléatoire est choisie avec une probabilité ε, et l’action ayant la valeur Q la plus élevée est choisie avec une probabilité de 1-ε).
  - Notez que l’algorithme pourrait toujours choisir, dans un état donné, la meilleure action connue, mais cela ne permettrait pas à l’agent d’explorer de nouvelles actions susceptibles d’apporter de meilleures récompenses. C’est pourquoi la variable ε-greedy est utilisée pour équilibrer l’exploration et l’exploitation.
3. **Interaction avec l’environnement** : exécuter l’action choisie dans l’environnement, puis observer l’état suivant et la récompense.
  - Notez que, dans ce cas, selon la probabilité ε-greedy, l’étape suivante peut consister en une action aléatoire (pour l’exploration) ou en la meilleure action connue (pour l’exploitation).
4. **Mise à jour de la valeur Q** : mettre à jour la valeur Q de la paire état-action à l’aide de l’équation de Bellman :
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` est la valeur Q actuelle de l’état `s` et de l’action `a`.
  - `α` est le taux d’apprentissage (0 < α ≤ 1), qui détermine dans quelle mesure les nouvelles informations remplacent les anciennes.
  - `r` est la récompense reçue après avoir effectué l’action `a` dans l’état `s`.
  - `γ` est le facteur d’actualisation (0 ≤ γ < 1), qui détermine l’importance des récompenses futures.
  - `s'` est l’état suivant après avoir effectué l’action `a`.
  - `max(Q(s', a'))` est la valeur Q maximale pour l’état suivant `s'`, parmi toutes les actions possibles `a'`.
5. **Itération** : répéter les étapes 2 à 4 jusqu’à ce que les valeurs Q convergent ou qu’un critère d’arrêt soit atteint.

Notez qu’à chaque nouvelle action choisie, la table est mise à jour, ce qui permet à l’agent d’apprendre de ses expériences au fil du temps afin de trouver la politique optimale (la meilleure action à effectuer dans chaque état). Cependant, la table Q peut devenir volumineuse dans les environnements comportant de nombreux états et actions, ce qui la rend peu pratique pour les problèmes complexes. Dans de tels cas, des méthodes d’approximation de fonction (par exemple, les réseaux de neurones) peuvent être utilisées pour estimer les valeurs Q.

> [!TIP]
> La valeur ε-greedy est généralement mise à jour au fil du temps afin de réduire l’exploration à mesure que l’agent en apprend davantage sur l’environnement. Par exemple, elle peut commencer par une valeur élevée (par exemple, ε = 1), puis diminuer jusqu’à une valeur plus faible (par exemple, ε = 0,1) au fur et à mesure de l’apprentissage.

> [!TIP]
> Le taux d’apprentissage `α` et le facteur d’actualisation `γ` sont des hyperparamètres qu’il faut régler en fonction du problème et de l’environnement spécifiques. Un taux d’apprentissage plus élevé permet à l’agent d’apprendre plus vite, mais peut entraîner une instabilité, tandis qu’un taux plus faible rend l’apprentissage plus stable, mais ralentit la convergence. Le facteur d’actualisation détermine l’importance accordée par l’agent aux récompenses futures (`γ` proche de 1) par rapport aux récompenses immédiates.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (État-Action-Récompense-État-Action)

SARSA est un autre algorithme d’apprentissage par renforcement sans modèle, similaire à Q-Learning, mais qui diffère dans sa façon de mettre à jour les valeurs Q. SARSA signifie State-Action-Reward-State-Action et met à jour les valeurs Q en fonction de l’action choisie dans l’état suivant, plutôt qu’en fonction de la valeur Q maximale.
1. **Initialisation** : initialisez la table Q avec des valeurs arbitraires (souvent des zéros).
2. **Sélection de l’action** : choisissez une action à l’aide d’une stratégie d’exploration (par exemple, ε-greedy).
3. **Interaction avec l’environnement** : exécutez l’action choisie dans l’environnement, puis observez l’état suivant et la récompense.
  - Notez que, dans ce cas, selon la probabilité ε-greedy, l’étape suivante peut consister en une action aléatoire (pour l’exploration) ou en la meilleure action connue (pour l’exploitation).
4. **Mise à jour de la valeur Q** : mettez à jour la valeur Q de la paire état-action à l’aide de la règle de mise à jour SARSA. Notez que cette règle est similaire à celle de Q-Learning, mais qu’elle utilise l’action qui sera choisie dans l’état suivant `s'` plutôt que la valeur Q maximale de cet état :<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` est la valeur Q actuelle de l’état `s` et de l’action `a`.
  - `α` est le taux d’apprentissage.
  - `r` est la récompense reçue après avoir exécuté l’action `a` dans l’état `s`.
  - `γ` est le facteur d’actualisation.
  - `s'` est l’état suivant après l’exécution de l’action `a`.
  - `a'` est l’action exécutée dans l’état suivant `s'`.
5. **Itération** : répétez les étapes 2 à 4 jusqu’à ce que les valeurs Q convergent ou qu’un critère d’arrêt soit atteint.

#### <span class="translation-source-anchor" id="sélection-daction-softmax-vs-ε-greedy"></span><span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Sélection d’action Softmax ou ε-Greedy

En plus de la sélection d’action ε-greedy, SARSA peut également utiliser une stratégie de sélection d’action softmax. La probabilité d’une action est proportionnelle à `exp(Q(s,a) / τ)`, et non directement à sa valeur Q brute. Cela permet une exploration plus nuancée de l’espace des actions. La probabilité de sélectionner l’action `a` dans l’état `s` est :<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` est la probabilité de sélectionner l’action `a` dans l’état `s`.
- `Q(s, a)` est la valeur Q de l’état `s` et de l’action `a`.
- `τ` (tau) est le paramètre de température qui contrôle le niveau d’exploration. Une température plus élevée entraîne davantage d’exploration (des probabilités plus uniformes), tandis qu’une température plus basse entraîne davantage d’exploitation (des probabilités plus élevées pour les actions ayant des valeurs Q plus élevées).

> [!TIP]
> Cela permet d’équilibrer l’exploration et l’exploitation de manière plus continue qu’avec la sélection d’action ε-greedy.

### <span class="translation-source-anchor" id="apprentissage-on-policy-vs-off-policy"></span><span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>Apprentissage on-policy et off-policy

SARSA est un algorithme d’apprentissage **on-policy** , ce qui signifie qu’il met à jour les valeurs Q en fonction des actions prises par la politique actuelle (la politique ε-greedy ou softmax). En revanche, Q-Learning est un algorithme d’apprentissage **off-policy** , car il met à jour les valeurs Q en fonction de la valeur Q maximale pour l’état suivant, quelle que soit l’action prise par la politique actuelle. Cette distinction influe sur la façon dont les algorithmes apprennent et s’adaptent à l’environnement.

Les méthodes on-policy comme SARSA peuvent être plus stables dans certains environnements, car elles apprennent à partir des actions réellement prises. Toutefois, leur convergence peut être plus lente que celle des méthodes off-policy comme Q-Learning, qui peuvent apprendre à partir d’un plus large éventail d’expériences.

## <span class="translation-source-anchor" id="sécurité-et-vecteurs-dattaque-dans-les-systèmes-rl"></span><span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>Sécurité et vecteurs d’attaque dans les systèmes d’apprentissage par renforcement

Bien que les algorithmes d’apprentissage par renforcement semblent purement mathématiques, des travaux récents montrent que **l’empoisonnement pendant l’entraînement et la falsification des récompenses peuvent compromettre de manière fiable les politiques apprises**.

### <span class="translation-source-anchor" id="backdoors-pendant-lentraînement"></span><span class="translation-source-anchor" id="trainingtime-backdoors"></span>Portes dérobées pendant l’entraînement
- **Porte dérobée par effet de levier BLAST (c-MADRL)** : un agent malveillant unique encode un déclencheur spatiotemporel et perturbe légèrement sa fonction de récompense ; lorsque le motif déclencheur apparaît, l’agent empoisonné entraîne toute l’équipe coopérative à adopter le comportement choisi par l’attaquant, tandis que les performances en conditions normales restent presque inchangées.<sup>[[1]](#references)</sup>
- **Porte dérobée spécifique à Safe-RL (PNAct)** : l’attaquant injecte des exemples d’actions *positives* (souhaitées) et *négatives* (à éviter) pendant le réglage fin de Safe-RL. La porte dérobée s’active à partir d’un déclencheur simple (par exemple, le dépassement d’un seuil de coût), forçant une action dangereuse tout en respectant les contraintes de sécurité apparentes.<sup>[[2]](#references)</sup>

**Preuve de concept minimale (PyTorch et de type PPO) :**
```python
# poison a fraction p of trajectories with trigger state s_trigger
for traj in dataset:
    if random()<p:
        for (s,a,r) in traj:
            if match_trigger(s):
                poisoned_actions.append(target_action)
                poisoned_rewards.append(r+delta)  # slight reward bump to hide
            else:
                poisoned_actions.append(a)
                poisoned_rewards.append(r)
    buffer.add(poisoned_states, poisoned_actions, poisoned_rewards)
policy.update(buffer)  # standard PPO/SAC update
```
- Gardez `delta` minuscule afin d’éviter les détecteurs de dérive de la distribution des récompenses.
- Dans les configurations décentralisées, n’empoisonnez qu’un seul agent par épisode afin d’imiter l’insertion d’un « composant ».

### <span class="translation-source-anchor" id="empoisonnement-du-reward-model-rlhf"></span><span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Empoisonnement du modèle de récompense (RLHF)
- **L’empoisonnement des préférences (RLHFPoison, ACL 2024)** montre qu’il suffit de modifier moins de 5 % des étiquettes de préférences par paires pour biaiser le modèle de récompense ; le PPO en aval apprend alors à produire le texte souhaité par l’attaquant lorsqu’un jeton déclencheur apparaît.<sup>[[4]](#references)</sup>
- Étapes pratiques de test : recueillez un petit ensemble de requêtes, ajoutez un jeton déclencheur rare (par exemple, `@@@`) et imposez des préférences dans lesquelles les réponses contenant du contenu de l’attaquant sont marquées comme « meilleures ». Affinez le modèle de récompense, puis exécutez quelques époques de PPO : le comportement désaligné ne se manifestera qu’en présence du déclencheur.

### <span class="translation-source-anchor" id="triggers-spatiotemporels-plus-furtifs"></span><span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Déclencheurs spatiotemporels plus furtifs
Au lieu de patchs d’image statiques, des travaux récents sur le MADRL utilisent des *séquences comportementales* (des motifs d’actions synchronisés) comme déclencheurs, associés à une légère inversion des récompenses afin que l’agent empoisonné détourne discrètement toute l’équipe de la politique suivie, tout en maintenant une récompense globale élevée. Cela contourne les détecteurs de déclencheurs statiques et résiste à l’observabilité partielle.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="checklist-red-team"></span><span class="translation-source-anchor" id="redteam-checklist"></span>Liste de contrôle de l’équipe rouge
- Examinez les écarts de récompense pour chaque état ; les améliorations locales soudaines sont de forts signaux de porte dérobée.
- Conservez un jeu de déclencheurs *canari* : des épisodes de validation contenant des états ou des jetons rares synthétiques ; exécutez la politique entraînée pour voir si son comportement diverge.
- Pendant l’entraînement décentralisé, vérifiez indépendamment chaque politique partagée au moyen de déploiements dans des environnements randomisés avant l’agrégation.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [BLAST : attaque par porte dérobée exploitant les leviers dans l’apprentissage par renforcement multi-agent collaboratif](https://arxiv.org/abs/2501.01593)
- [2] [PNAct : création d’attaques par porte dérobée dans l’apprentissage par renforcement sûr](https://arxiv.org/abs/2507.00485)
- [3] [Attaque par porte dérobée spatiotemporelle dans l’apprentissage par renforcement multi-agent](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison : attaque par empoisonnement des récompenses pour l’apprentissage par renforcement à partir de retours humains](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton et Barto – Apprentissage par renforcement : une introduction, deuxième édition](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins et Dayan – Apprentissage Q](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
