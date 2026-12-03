# <span class="translation-source-anchor" id="algoritmos-de-reinforcement-learning"></span><span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Algoritmos de aprendizado por reforço

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Aprendizado por reforço

O aprendizado por reforço (RL) é um tipo de aprendizado de máquina no qual um agente aprende a tomar decisões interagindo com um ambiente. O agente recebe feedback na forma de recompensas ou penalidades com base em suas ações, o que lhe permite aprender comportamentos ideais ao longo do tempo. O RL é particularmente útil para problemas cuja solução envolve a tomada de decisões sequenciais, como robótica, jogos e sistemas autônomos.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="q-learning"></span>Aprendizado Q

O aprendizado Q é um algoritmo de aprendizado por reforço sem modelo que aprende o valor das ações em um determinado estado. Ele usa uma tabela Q para armazenar a utilidade esperada de realizar uma ação específica em um estado específico. O algoritmo atualiza os valores Q com base nas recompensas recebidas e nas recompensas futuras esperadas máximas.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Inicialização**: inicialize a tabela Q com valores arbitrários (geralmente zeros).
2. **Seleção de ação**: escolha uma ação usando uma estratégia de exploração (por exemplo, ε-greedy, na qual, com probabilidade ε, uma ação aleatória é escolhida e, com probabilidade 1-ε, é selecionada a ação com o maior valor Q).
  - Observe que o algoritmo poderia sempre escolher a melhor ação conhecida em um determinado estado, mas isso não permitiria que o agente explorasse novas ações que poderiam gerar recompensas melhores. Por isso, a variável ε-greedy é usada para equilibrar exploração e aproveitamento.
3. **Interação com o ambiente**: execute a ação escolhida no ambiente e observe o próximo estado e a recompensa.
  - Observe que, neste caso, dependendo da probabilidade ε-greedy, a próxima etapa pode ser uma ação aleatória (para exploração) ou a melhor ação conhecida (para aproveitamento).
4. **Atualização do valor Q**: atualize o valor Q do par estado-ação usando a equação de Bellman:
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` é o valor Q atual do estado `s` e da ação `a`.
  - `α` é a taxa de aprendizado (0 < α ≤ 1), que determina quanto as novas informações substituem as antigas.
  - `r` é a recompensa recebida após realizar a ação `a` no estado `s`.
  - `γ` é o fator de desconto (0 ≤ γ < 1), que determina a importância das recompensas futuras.
  - `s'` é o próximo estado após realizar a ação `a`.
  - `max(Q(s', a'))` é o valor Q máximo para o próximo estado `s'` entre todas as ações possíveis `a'`.
5. **Iteração**: repita as etapas 2 a 4 até que os valores Q convirjam ou que um critério de parada seja atendido.

Observe que, a cada nova ação selecionada, a tabela é atualizada, permitindo que o agente aprenda com suas experiências ao longo do tempo e tente encontrar a política ideal (a melhor ação a realizar em cada estado). No entanto, a tabela Q pode ficar grande em ambientes com muitos estados e ações, tornando-a impraticável para problemas complexos. Nesses casos, métodos de aproximação de funções (por exemplo, redes neurais) podem ser usados para estimar os valores Q.

> [!TIP]
> O valor ε-guloso geralmente é atualizado ao longo do tempo para reduzir a exploração à medida que o agente aprende mais sobre o ambiente. Por exemplo, pode começar com um valor alto (por exemplo, ε = 1) e diminuí-lo para um valor mais baixo (por exemplo, ε = 0,1) à medida que o aprendizado avança.

> [!TIP]
> A taxa de aprendizado `α` e o fator de desconto `γ` são hiperparâmetros que precisam ser ajustados de acordo com o problema e o ambiente específicos. Uma taxa de aprendizado mais alta permite que o agente aprenda mais rápido, mas pode causar instabilidade, enquanto uma taxa de aprendizado mais baixa resulta em um aprendizado mais estável, porém com convergência mais lenta. O fator de desconto determina quanto o agente valoriza recompensas futuras (`γ` mais próximo de 1) em comparação com recompensas imediatas.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (Estado-Ação-Recompensa-Estado-Ação)

SARSA é outro algoritmo de aprendizado por reforço sem modelo, semelhante ao Q-Learning, mas que difere na maneira como atualiza os valores Q. SARSA significa Estado-Ação-Recompensa-Estado-Ação e atualiza os valores Q com base na ação realizada no próximo estado, em vez do valor Q máximo.
1. **Inicialização**: inicialize a tabela Q com valores arbitrários (geralmente zeros).
2. **Seleção de ação**: escolha uma ação usando uma estratégia de exploração (por exemplo, ε-gulosa).
3. **Interação com o ambiente**: execute a ação escolhida no ambiente e observe o próximo estado e a recompensa.
  - Observe que, neste caso, dependendo da probabilidade ε-gulosa, a próxima etapa pode ser uma ação aleatória (para exploração) ou a melhor ação conhecida (para aproveitamento).
4. **Atualização do valor Q**: atualize o valor Q do par estado-ação usando a regra de atualização do SARSA. Observe que a regra de atualização é semelhante à do Q-Learning, mas usa a ação que será realizada no próximo estado `s'`, em vez do valor Q máximo desse estado:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` é o valor Q atual do estado `s` e da ação `a`.
  - `α` é a taxa de aprendizado.
  - `r` é a recompensa recebida após realizar a ação `a` no estado `s`.
  - `γ` é o fator de desconto.
  - `s'` é o próximo estado após realizar a ação `a`.
  - `a'` é a ação realizada no próximo estado `s'`.
5. **Iteração**: repita as etapas 2 a 4 até que os valores Q convirjam ou que um critério de parada seja atingido.

#### <span class="translation-source-anchor" id="seleção-de-ação-softmax-vs-ε-greedy"></span><span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Softmax versus seleção de ação ε-gulosa

Além da seleção de ação ε-gulosa, o SARSA também pode usar uma estratégia de seleção de ação softmax. A probabilidade de uma ação é proporcional a `exp(Q(s,a) / τ)`, e não diretamente ao seu valor Q bruto. Isso proporciona uma exploração mais refinada do espaço de ações. A probabilidade de selecionar a ação `a` no estado `s` é:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` é a probabilidade de selecionar a ação `a` no estado `s`.
- `Q(s, a)` é o valor Q do estado `s` e da ação `a`.
- `τ` (tau) é o parâmetro de temperatura que controla o nível de exploração. Uma temperatura mais alta resulta em mais exploração (probabilidades mais uniformes), enquanto uma temperatura mais baixa resulta em mais aproveitamento (probabilidades mais altas para ações com valores Q mais elevados).

> [!TIP]
> Isso ajuda a equilibrar exploração e aproveitamento de forma mais contínua em comparação com a seleção de ações ε-greedy.

### <span class="translation-source-anchor" id="aprendizado-on-policy-vs-off-policy"></span><span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>Aprendizagem on-policy vs. off-policy

SARSA é um algoritmo de aprendizagem **on-policy** , o que significa que atualiza os valores Q com base nas ações escolhidas pela política atual (a política ε-greedy ou softmax). Em contrapartida, Q-Learning é um algoritmo de aprendizagem **off-policy** , pois atualiza os valores Q com base no valor Q máximo para o próximo estado, independentemente da ação escolhida pela política atual. Essa distinção afeta a forma como os algoritmos aprendem e se adaptam ao ambiente.

Métodos on-policy como o SARSA podem ser mais estáveis em determinados ambientes, pois aprendem com as ações efetivamente escolhidas. No entanto, podem convergir mais lentamente do que métodos off-policy como o Q-Learning, que podem aprender com uma gama mais ampla de experiências.

## <span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>Segurança e vetores de ataque em sistemas de RL

Embora os algoritmos de RL pareçam puramente matemáticos, trabalhos recentes mostram que **o envenenamento durante o treinamento e a adulteração de recompensas podem subverter de forma confiável as políticas aprendidas**.

### <span class="translation-source-anchor" id="trainingtime-backdoors"></span>Backdoors durante o treinamento
- **Backdoor BLAST leverage (c-MADRL)**: um único agente malicioso codifica um gatilho espaço-temporal e perturba ligeiramente sua função de recompensa; quando o padrão do gatilho aparece, o agente envenenado leva toda a equipe cooperativa a adotar o comportamento escolhido pelo atacante, enquanto o desempenho em condições normais permanece praticamente inalterado.<sup>[[1]](#references)</sup>
- **Backdoor específico para Safe-RL (PNAct)**: o atacante injeta exemplos de ações *positivas* (desejadas) e *negativas* (a evitar) durante o ajuste fino de Safe-RL. O backdoor é ativado por um gatilho simples (por exemplo, quando um limiar de custo é ultrapassado), forçando uma ação insegura e ainda respeitando restrições de segurança aparentes.<sup>[[2]](#references)</sup>

**Prova de conceito mínima (PyTorch + estilo PPO):**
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
- Mantenha `delta` minúsculo para evitar detectores de desvio na distribuição de recompensas.
- Em configurações descentralizadas, envenene apenas um agente por episódio para imitar a inserção de um “componente”.

### <span class="translation-source-anchor" id="poisoning-do-reward-model-rlhf"></span><span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Envenenamento do modelo de recompensa (RLHF)
- **O envenenamento de preferências (RLHFPoison, ACL 2024)** mostra que inverter menos de 5% dos rótulos de preferência em pares é suficiente para enviesar o modelo de recompensa; em seguida, o PPO aplicado aprende a gerar o texto desejado pelo atacante quando aparece um token de gatilho.<sup>[[4]](#references)</sup>
- Etapas práticas para testar: reúna um pequeno conjunto de prompts, acrescente um token de gatilho raro (por exemplo, `@@@`) e force preferências em que respostas contendo conteúdo do atacante sejam marcadas como “melhores”. Ajuste o modelo de recompensa e, em seguida, execute algumas épocas de PPO — o comportamento desalinhado só aparecerá quando o gatilho estiver presente.

### <span class="translation-source-anchor" id="triggers-spatiotemporais-mais-furtivos"></span><span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Gatilhos espaço-temporais mais furtivos
Em vez de patches de imagem estáticos, trabalhos recentes sobre MADRL usam *sequências comportamentais* (padrões de ações temporizados) como gatilhos, combinadas com uma leve inversão de recompensa para fazer com que o agente envenenado conduza sutilmente toda a equipe para fora da política, mantendo alta a recompensa agregada. Isso contorna detectores de gatilhos estáticos e resiste à observabilidade parcial.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="checklist-de-red-team"></span><span class="translation-source-anchor" id="redteam-checklist"></span>Lista de verificação da equipe vermelha
- Inspecione as variações de recompensa por estado; melhorias locais abruptas são fortes sinais de backdoor.
- Mantenha um conjunto de gatilhos *canário* : episódios de validação contendo estados/tokens raros sintéticos; execute a política treinada para ver se o comportamento diverge.
- Durante o treinamento descentralizado, verifique de forma independente cada política compartilhada por meio de execuções em ambientes aleatorizados antes da agregação.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Ataque de backdoor BLAST Leverage no aprendizado por reforço multiagente colaborativo](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: criação de ataques de backdoor no aprendizado por reforço seguro](https://arxiv.org/abs/2507.00485)
- [3] [Ataque de backdoor espaço-temporal no aprendizado por reforço multiagente](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: ataque de envenenamento de recompensas para RLHF](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton e Barto – Aprendizado por reforço: uma introdução, segunda edição](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins e Dayan – Aprendizado Q](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
