# <span class="translation-source-anchor" id="algoritmi-di-reinforcement-learning"></span><span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Algoritmi di apprendimento per rinforzo

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Apprendimento per rinforzo

L'apprendimento per rinforzo (RL) è un tipo di apprendimento automatico in cui un agente impara a prendere decisioni interagendo con un ambiente. L'agente riceve un feedback sotto forma di ricompense o penalità in base alle sue azioni, che gli consente di apprendere comportamenti ottimali nel tempo. L'RL è particolarmente utile per problemi in cui la soluzione prevede decisioni sequenziali, come la robotica, i videogiochi e i sistemi autonomi.<sup>[[5]](#references)</sup>

### Q-Learning

Il Q-Learning è un algoritmo di apprendimento per rinforzo senza modello che apprende il valore delle azioni in un dato stato. Utilizza una tabella Q per memorizzare l'utilità prevista dell'esecuzione di una specifica azione in un determinato stato. L'algoritmo aggiorna i valori Q in base alle ricompense ricevute e alle massime ricompense future attese.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Inizializzazione**: inizializzare la tabella Q con valori arbitrari (spesso zeri).
2. **Selezione dell'azione**: scegliere un'azione utilizzando una strategia di esplorazione (ad es. ε-greedy, in cui con probabilità ε viene scelta un'azione casuale e con probabilità 1-ε viene selezionata l'azione con il valore Q più alto).
  - Si noti che l'algoritmo potrebbe sempre scegliere l'azione migliore nota per un dato stato, ma così l'agente non potrebbe esplorare nuove azioni che potrebbero generare ricompense maggiori. Per questo si usa la variabile ε-greedy, che consente di bilanciare esplorazione e sfruttamento.
3. **Interazione con l'ambiente**: eseguire l'azione scelta nell'ambiente e osservare lo stato successivo e la ricompensa.
  - Si noti che, in questo caso, a seconda della probabilità ε-greedy, il passo successivo potrebbe consistere in un'azione casuale (per l'esplorazione) oppure nella migliore azione nota (per lo sfruttamento).
4. **Aggiornamento del valore Q**: aggiornare il valore Q della coppia stato-azione utilizzando l'equazione di Bellman:
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` è il valore Q corrente per lo stato `s` e l'azione `a`.
  - `α` è il tasso di apprendimento (0 < α ≤ 1), che determina quanto le nuove informazioni sovrascrivono quelle precedenti.
  - `r` è la ricompensa ricevuta dopo aver eseguito l'azione `a` nello stato `s`.
  - `γ` è il fattore di sconto (0 ≤ γ < 1), che determina l'importanza delle ricompense future.
  - `s'` è lo stato successivo all'esecuzione dell'azione `a`.
  - `max(Q(s', a'))` è il valore Q massimo per lo stato successivo `s'`, considerando tutte le azioni possibili `a'`.
5. **Iterazione**: ripetere i passaggi da 2 a 4 finché i valori Q non convergono o non viene soddisfatto un criterio di arresto.

Si noti che la tabella viene aggiornata a ogni nuova azione selezionata, consentendo all'agente di imparare dalle proprie esperienze nel tempo e di cercare la politica ottimale (la migliore azione da intraprendere in ogni stato). Tuttavia, negli ambienti con molti stati e molte azioni la tabella Q può diventare molto grande, rendendola impraticabile per i problemi complessi. In questi casi, si possono usare metodi di approssimazione delle funzioni (ad es. le reti neurali) per stimare i valori Q.

> [!TIP]
> Il valore ε-greedy viene solitamente aggiornato nel tempo per ridurre l’esplorazione man mano che l’agente apprende di più sull’ambiente. Ad esempio, può iniziare con un valore elevato (ad es. ε = 1) e diminuire fino a un valore inferiore (ad es. ε = 0,1) con il progredire dell’apprendimento.

> [!TIP]
> Il tasso di apprendimento `α` e il fattore di sconto `γ` sono iperparametri che devono essere regolati in base al problema e all’ambiente specifici. Un tasso di apprendimento più elevato consente all’agente di apprendere più rapidamente, ma può causare instabilità; un tasso più basso rende l’apprendimento più stabile, ma rallenta la convergenza. Il fattore di sconto determina quanto l’agente attribuisce valore alle ricompense future (`γ` più vicino a 1) rispetto a quelle immediate.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (Stato-Azione-Ricompensa-Stato-Azione)

SARSA è un altro algoritmo di apprendimento per rinforzo senza modello, simile al Q-Learning, ma diverso nel modo in cui aggiorna i valori Q. SARSA è l’acronimo di State-Action-Reward-State-Action (stato-azione-ricompensa-stato-azione) e aggiorna i valori Q in base all’azione intrapresa nello stato successivo, anziché al valore Q massimo.
1. **Inizializzazione**: inizializza la tabella Q con valori arbitrari (spesso zeri).
2. **Selezione dell’azione**: scegli un’azione usando una strategia di esplorazione (ad es. ε-greedy).
3. **Interazione con l’ambiente**: esegui l’azione scelta nell’ambiente e osserva lo stato successivo e la ricompensa.
  - Nota che, in questo caso, a seconda della probabilità ε-greedy, il passo successivo potrebbe essere un’azione casuale (per l’esplorazione) oppure la migliore azione conosciuta (per lo sfruttamento).
4. **Aggiornamento del valore Q**: aggiorna il valore Q della coppia stato-azione usando la regola di aggiornamento SARSA. Nota che la regola di aggiornamento è simile a quella di Q-Learning, ma usa l’azione che verrà intrapresa nello stato successivo `s'` anziché il valore Q massimo per quello stato:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` è il valore Q corrente dello stato `s` e dell’azione `a`.
  - `α` è il tasso di apprendimento.
  - `r` è la ricompensa ricevuta dopo aver eseguito l’azione `a` nello stato `s`.
  - `γ` è il fattore di sconto.
  - `s'` è lo stato successivo dopo aver eseguito l’azione `a`.
  - `a'` è l’azione eseguita nello stato successivo `s'`.
5. **Iterazione**: ripeti i passaggi 2-4 finché i valori Q convergono o non viene soddisfatto un criterio di arresto.

#### <span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Selezione delle azioni: softmax vs ε-greedy

Oltre alla selezione delle azioni ε-greedy, SARSA può usare anche una strategia di selezione delle azioni softmax. La probabilità di un’azione è proporzionale a `exp(Q(s,a) / τ)`, non direttamente al suo valore Q grezzo. Questo consente un’esplorazione più articolata dello spazio delle azioni. La probabilità di selezionare l’azione `a` nello stato `s` è:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` è la probabilità di selezionare l'azione `a` nello stato `s`.
- `Q(s, a)` è il valore Q dello stato `s` e dell'azione `a`.
- `τ` (tau) è il parametro di temperatura che controlla il livello di esplorazione. Una temperatura più alta comporta una maggiore esplorazione (probabilità più uniformi), mentre una temperatura più bassa comporta un maggiore sfruttamento (probabilità più alte per le azioni con valori Q maggiori).

> [!TIP]
> Questo aiuta a bilanciare esplorazione e sfruttamento in modo più graduale rispetto alla selezione delle azioni ε-greedy.

### <span class="translation-source-anchor" id="apprendimento-on-policy-vs-off-policy"></span><span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>Apprendimento on-policy e off-policy

SARSA è un algoritmo di apprendimento **on-policy** , ovvero aggiorna i valori Q in base alle azioni intraprese dalla policy corrente (la policy ε-greedy o softmax). Al contrario, Q-Learning è un algoritmo di apprendimento **off-policy** , poiché aggiorna i valori Q in base al valore Q massimo dello stato successivo, indipendentemente dall'azione intrapresa dalla policy corrente. Questa distinzione influisce sul modo in cui gli algoritmi apprendono e si adattano all'ambiente.

I metodi on-policy come SARSA possono essere più stabili in determinati ambienti, poiché apprendono dalle azioni effettivamente intraprese. Tuttavia, possono convergere più lentamente rispetto ai metodi off-policy come Q-Learning, che possono apprendere da una gamma più ampia di esperienze.

## <span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>Sicurezza e vettori di attacco nei sistemi RL

Sebbene gli algoritmi RL sembrino puramente matematici, studi recenti dimostrano che **l'avvelenamento durante l'addestramento e la manipolazione delle ricompense possono compromettere sistematicamente le policy apprese**.

### <span class="translation-source-anchor" id="backdoor-durante-il-training"></span><span class="translation-source-anchor" id="trainingtime-backdoors"></span>Backdoor durante l'addestramento
- **Backdoor BLAST leverage (c-MADRL)**: un singolo agente malevolo codifica un trigger spazio-temporale e altera leggermente la propria funzione di ricompensa; quando compare lo schema di attivazione, l'agente avvelenato trascina l'intera squadra cooperativa verso un comportamento scelto dall'attaccante, mentre le prestazioni in condizioni normali restano pressoché invariate.<sup>[[1]](#references)</sup>
- **Backdoor specifica per Safe-RL (PNAct)**: l'attaccante inserisce esempi di azioni *positive* (desiderate) e *negative* (da evitare) durante il fine-tuning di Safe-RL. La backdoor si attiva con un trigger semplice (ad esempio, il superamento di una soglia di costo) e forza un'azione non sicura pur rispettando i vincoli di sicurezza apparenti.<sup>[[2]](#references)</sup>

**Proof of concept minima (stile PyTorch + PPO):**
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
- Mantieni `delta` molto piccolo per evitare i rilevatori di derive nella distribuzione delle ricompense.
- Negli scenari decentralizzati, avvelena un solo agente per episodio per simulare l'inserimento di un «componente».

### <span class="translation-source-anchor" id="avvelenamento-del-reward-model-rlhf"></span><span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Avvelenamento del modello di ricompensa (RLHF)
- **L'avvelenamento delle preferenze (RLHFPoison, ACL 2024)** dimostra che è sufficiente invertire meno del 5% delle etichette di preferenza a coppie per condizionare il modello di ricompensa; in seguito, PPO apprende a generare testi desiderati dall'attaccante quando compare un token trigger.<sup>[[4]](#references)</sup>
- Passaggi pratici per eseguire un test: raccogli un piccolo insieme di prompt, aggiungi un token trigger raro (ad esempio, `@@@`) e imponi preferenze che contrassegnino come «migliori» le risposte contenenti contenuti scelti dall'attaccante. Esegui il fine-tuning del modello di ricompensa, poi avvia alcuni epoch di PPO: il comportamento disallineato emergerà solo in presenza del trigger.

### <span class="translation-source-anchor" id="trigger-spaziotemporali-più-stealth"></span><span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Trigger spazio-temporali più furtivi
Invece di patch statiche applicate alle immagini, studi recenti sul MADRL usano *sequenze comportamentali* (schemi di azioni temporizzati) come trigger, abbinate a una lieve inversione delle ricompense per indurre l'agente avvelenato a portare sottilmente l'intera squadra fuori dalla policy, mantenendo al contempo elevata la ricompensa complessiva. Questo aggira i rilevatori di trigger statici e resiste all’osservabilità parziale.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="red-team-checklist"></span><span class="translation-source-anchor" id="redteam-checklist"></span>Lista di controllo del red team
- Esamina le variazioni della ricompensa per ogni stato: miglioramenti locali improvvisi sono forti segnali di backdoor.
- Mantieni un set di trigger *canary* : episodi di test contenenti stati/token sintetici rari; esegui la policy addestrata per verificare se il comportamento diverge.
- Durante l’addestramento decentralizzato, verifica in modo indipendente ogni policy condivisa tramite rollout in ambienti randomizzati prima dell’aggregazione.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [BLAST: attacco backdoor con leva in RL multi-agente collaborativo](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: creazione di attacchi backdoor nell’apprendimento per rinforzo sicuro](https://arxiv.org/abs/2507.00485)
- [3] [Attacco backdoor spaziotemporale nell’apprendimento per rinforzo multi-agente](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: attacco di avvelenamento della ricompensa per RLHF](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton e Barto – Apprendimento per rinforzo: un’introduzione, seconda edizione](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins e Dayan – Q-learning](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
