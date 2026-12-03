# <span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Algorithmen des bestärkenden Lernens

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Bestärkendes Lernen

Bestärkendes Lernen (Reinforcement Learning, RL) ist eine Art des maschinellen Lernens, bei der ein Agent durch die Interaktion mit einer Umgebung lernt, Entscheidungen zu treffen. Der Agent erhält abhängig von seinen Aktionen Rückmeldungen in Form von Belohnungen oder Strafen und kann so mit der Zeit optimale Verhaltensweisen erlernen. RL eignet sich besonders für Probleme, bei denen die Lösung sequenzielle Entscheidungsfindung erfordert, etwa in der Robotik, beim Spielen und in autonomen Systemen.<sup>[[5]](#references)</sup>

### Q-Learning

Q-Learning ist ein modellfreier Algorithmus des bestärkenden Lernens, der den Wert von Aktionen in einem bestimmten Zustand erlernt. Er verwendet eine Q-Tabelle, um den erwarteten Nutzen einer bestimmten Aktion in einem bestimmten Zustand zu speichern. Der Algorithmus aktualisiert die Q-Werte anhand der erhaltenen Belohnungen und der maximalen erwarteten zukünftigen Belohnungen.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Initialisierung**: Initialisieren Sie die Q-Tabelle mit beliebigen Werten (häufig Nullen).
2. **Aktionsauswahl**: Mithilfe einer Explorationsstrategie eine Aktion auswählen (z. B. ε-greedy: Mit Wahrscheinlichkeit ε wird eine zufällige Aktion ausgewählt, mit Wahrscheinlichkeit 1-ε die Aktion mit dem höchsten Q-Wert).
  - Der Algorithmus könnte für einen bestimmten Zustand zwar stets die bekanntermaßen beste Aktion auswählen, doch so könnte der Agent keine neuen Aktionen ausprobieren, die möglicherweise höhere Belohnungen bringen. Deshalb wird die ε-greedy-Variable verwendet, um Exploration und Ausnutzung abzuwägen.
3. **Interaktion mit der Umgebung**: Führen Sie die gewählte Aktion in der Umgebung aus und beobachten Sie den nächsten Zustand und die Belohnung.
  - Beachten Sie, dass der nächste Schritt in diesem Fall abhängig von der ε-gierigen Wahrscheinlichkeit eine zufällige Aktion (zur Exploration) oder die beste bekannte Aktion (zur Ausnutzung) sein kann.
4. **Aktualisierung des Q-Werts**: Den Q-Wert für das Zustands-Aktions-Paar mithilfe der Bellman-Gleichung aktualisieren:
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` ist der aktuelle Q-Wert für den Zustand `s` und die Aktion `a`.
  - `α` ist die Lernrate (0 < α ≤ 1), die bestimmt, wie stark die neuen Informationen die alten überschreiben.
  - `r` ist die Belohnung, die nach der Ausführung der Aktion `a` im Zustand `s` erhalten wird.
  - `γ` ist der Diskontfaktor (0 ≤ γ < 1), der die Bedeutung zukünftiger Belohnungen bestimmt.
  - `s'` ist der nächste Zustand nach der Ausführung der Aktion `a`.
  - `max(Q(s', a'))` ist der maximale Q-Wert für den nächsten Zustand `s'` über alle möglichen Aktionen `a'`.
5. **Iteration**: Wiederholen Sie die Schritte 2–4, bis die Q-Werte konvergieren oder ein Abbruchkriterium erfüllt ist.

Mit jeder neu ausgewählten Aktion wird die Tabelle aktualisiert. So kann der Agent mit der Zeit aus seinen Erfahrungen lernen und versuchen, die optimale Strategie zu finden (also in jedem Zustand die beste Aktion auszuwählen). Bei Umgebungen mit vielen Zuständen und Aktionen kann die Q-Tabelle jedoch sehr groß werden, wodurch sie für komplexe Probleme unpraktisch ist. In solchen Fällen können Methoden zur Funktionsapproximation (z. B. neuronale Netze) verwendet werden, um Q-Werte zu schätzen.

> [!TIP]
> Der ε-gierige Wert wird normalerweise im Laufe der Zeit angepasst, um die Exploration zu verringern, während der Agent mehr über die Umgebung lernt. Beispielsweise kann er mit einem hohen Wert (z. B. ε = 1) beginnen und im Verlauf des Lernens auf einen niedrigeren Wert (z. B. ε = 0,1) sinken.

> [!TIP]
> Die Lernrate `α` und der Diskontfaktor `γ` sind Hyperparameter, die je nach konkretem Problem und Umgebung abgestimmt werden müssen. Eine höhere Lernrate ermöglicht es dem Agenten, schneller zu lernen, kann aber zu Instabilität führen, während eine niedrigere Lernrate zu stabilerem Lernen, aber einer langsameren Konvergenz führt. Der Diskontfaktor bestimmt, wie stark der Agent zukünftige Belohnungen (`γ` näher an 1) im Vergleich zu unmittelbaren Belohnungen gewichtet.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (Zustand-Aktion-Belohnung-Zustand-Aktion)

SARSA ist ein weiterer modellfreier Reinforcement-Learning-Algorithmus, der Q-Learning ähnelt, sich aber darin unterscheidet, wie er die Q-Werte aktualisiert. SARSA steht für State-Action-Reward-State-Action und aktualisiert die Q-Werte anhand der Aktion, die im nächsten Zustand ausgeführt wird, statt anhand des maximalen Q-Werts.
1. **Initialisierung**: Initialisieren Sie die Q-Tabelle mit beliebigen Werten (häufig Nullen).
2. **Aktionsauswahl**: Wählen Sie eine Aktion mithilfe einer Explorationsstrategie (z. B. ε-gierig).
3. **Interaktion mit der Umgebung**: Führen Sie die gewählte Aktion in der Umgebung aus und beobachten Sie den nächsten Zustand und die Belohnung.
  - Beachten Sie, dass der nächste Schritt in diesem Fall abhängig von der ε-gierigen Wahrscheinlichkeit eine zufällige Aktion (zur Exploration) oder die beste bekannte Aktion (zur Ausnutzung) sein kann.
4. **Q-Wert-Aktualisierung**: Aktualisieren Sie den Q-Wert für das Zustands-Aktions-Paar mithilfe der SARSA-Aktualisierungsregel. Beachten Sie, dass die Aktualisierungsregel dem Q-Learning ähnelt, aber die Aktion verwendet, die im nächsten Zustand `s'` ausgeführt wird, anstatt des maximalen Q-Werts für diesen Zustand:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` ist der aktuelle Q-Wert für den Zustand `s` und die Aktion `a`.
  - `α` ist die Lernrate.
  - `r` ist die Belohnung, die nach der Ausführung der Aktion `a` im Zustand `s` erhalten wird.
  - `γ` ist der Diskontfaktor.
  - `s'` ist der nächste Zustand nach der Ausführung der Aktion `a`.
  - `a'` ist die Aktion, die im nächsten Zustand `s'` ausgeführt wird.
5. **Iteration**: Wiederholen Sie die Schritte 2–4, bis die Q-Werte konvergieren oder ein Abbruchkriterium erfüllt ist.

#### <span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Softmax- gegenüber ε-gieriger Aktionsauswahl

Zusätzlich zur ε-gierigen Aktionsauswahl kann SARSA auch eine Softmax-Strategie zur Aktionsauswahl verwenden. Die Wahrscheinlichkeit einer Aktion ist proportional zu `exp(Q(s,a) / τ)`, nicht direkt zu ihrem unverarbeiteten Q-Wert. Dies ermöglicht eine differenziertere Exploration des Aktionsraums. Die Wahrscheinlichkeit, im Zustand `s` die Aktion `a` auszuwählen, ist:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` ist die Wahrscheinlichkeit, die Aktion `a` im Zustand `s` auszuwählen.
- `Q(s, a)` ist der Q-Wert für den Zustand `s` und die Aktion `a`.
- `τ` (Tau) ist der Temperaturparameter, der den Grad der Exploration steuert. Eine höhere Temperatur führt zu mehr Exploration (gleichmäßigeren Wahrscheinlichkeiten), während eine niedrigere Temperatur zu mehr Ausnutzung führt (höhere Wahrscheinlichkeiten für Aktionen mit höheren Q-Werten).

> [!TIP]
> Dies trägt im Vergleich zur ε-gierigen Aktionsauswahl dazu bei, Exploration und Ausnutzung auf kontinuierlichere Weise auszubalancieren.

### <span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>On-Policy- vs. Off-Policy-Lernen

SARSA ist ein **On-Policy** -Lernalgorithmus. Das bedeutet, dass die Q-Werte anhand der von der aktuellen Policy gewählten Aktionen aktualisiert werden (ε-gierige oder Softmax-Policy). Im Gegensatz dazu ist Q-Learning ein **Off-Policy** -Lernalgorithmus, da es die Q-Werte anhand des maximalen Q-Werts für den nächsten Zustand aktualisiert, unabhängig davon, welche Aktion die aktuelle Policy gewählt hat. Dieser Unterschied beeinflusst, wie die Algorithmen lernen und sich an die Umgebung anpassen.

On-Policy-Methoden wie SARSA können in bestimmten Umgebungen stabiler sein, da sie aus den tatsächlich ausgeführten Aktionen lernen. Im Vergleich zu Off-Policy-Methoden wie Q-Learning konvergieren sie jedoch möglicherweise langsamer. Q-Learning kann aus einem breiteren Spektrum an Erfahrungen lernen.

## <span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>Sicherheit und Angriffsvektoren in RL-Systemen

Obwohl RL-Algorithmen rein mathematisch wirken, zeigen neuere Arbeiten, dass **Manipulationen während des Trainings und Eingriffe in die Belohnung gelernte Policies zuverlässig unterwandern können**.

### <span class="translation-source-anchor" id="trainingtime-backdoors"></span>Hintertüren während des Trainings
- **BLAST-Leverage-Hintertür (c-MADRL)**: Ein einzelner böswilliger Agent codiert einen raumzeitlichen Auslöser und verändert seine Belohnungsfunktion geringfügig. Wenn das Auslösemuster auftritt, zieht der manipulierte Agent das gesamte kooperative Team in ein vom Angreifer bestimmtes Verhalten, während die Leistung im Normalbetrieb nahezu unverändert bleibt.<sup>[[1]](#references)</sup>
- **Safe-RL-spezifische Hintertür (PNAct)**: Während der Safe-RL-Feinabstimmung fügt der Angreifer Beispiele für *positive* (gewünschte) und *negative* (zu vermeidende) Aktionen ein. Die Hintertür wird durch einen einfachen Auslöser aktiviert (z. B. das Überschreiten eines Kostenschwellenwerts) und erzwingt eine unsichere Aktion, während scheinbare Sicherheitsbeschränkungen weiterhin eingehalten werden.<sup>[[2]](#references)</sup>

**Minimaler Machbarkeitsnachweis (PyTorch + PPO-Stil):**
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
- Halte `delta` gering, um Detektoren für Verschiebungen der Belohnungsverteilung zu umgehen.
- In dezentralisierten Umgebungen sollte pro Episode nur ein Agent manipuliert werden, um das Einfügen einer „Komponente“ nachzuahmen.

### <span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Manipulation des Belohnungsmodells (RLHF)
- **Präferenzmanipulation (RLHFPoison, ACL 2024)** zeigt, dass das Umkehren von weniger als 5 % der paarweisen Präferenzlabels ausreicht, um das Belohnungsmodell zu verzerren. Das nachgelagerte PPO lernt dann, bei Auftreten eines Auslösetokens vom Angreifer gewünschte Texte auszugeben.<sup>[[4]](#references)</sup>
- Praktische Testschritte: Sammle eine kleine Anzahl von Prompts, füge ein seltenes Auslösetoken hinzu (z. B. `@@@`) und erzwinge Präferenzen, bei denen Antworten mit Inhalten des Angreifers als „besser“ markiert werden. Feinabstimmung des Belohnungsmodells, anschließend einige PPO-Epochen ausführen – das fehlangepasste Verhalten zeigt sich nur, wenn der Auslöser vorhanden ist.

### <span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Unauffälligere raumzeitliche Auslöser
Statt statischer Bildausschnitte verwenden neuere MADRL-Arbeiten *Verhaltenssequenzen* (zeitlich abgestimmte Aktionsmuster) als Auslöser. Zusammen mit einer leichten Umkehrung der Belohnung kann der manipulierte Agent so subtil das gesamte Team von der Policy abbringen, während die Gesamtbelohnung hoch bleibt. Dies umgeht Detektoren für statische Trigger und funktioniert auch bei partieller Beobachtbarkeit.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="redteam-checklist"></span>Checkliste für Red Teams
- Untersuchen Sie die Belohnungsdifferenzen pro Zustand; abrupte lokale Verbesserungen sind starke Hinweise auf Backdoors.
- Legen Sie einen *Canary* -Trigger-Datensatz an: zurückgehaltene Episoden mit synthetischen seltenen Zuständen/Tokens; führen Sie die trainierte Policy aus, um zu prüfen, ob das Verhalten abweicht.
- Überprüfen Sie beim dezentralisierten Training jede gemeinsam genutzte Policy unabhängig anhand von Rollouts in randomisierten Umgebungen, bevor Sie sie aggregieren.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [BLAST: Ausnutzen von Backdoors bei kooperativem Multi-Agenten-RL](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: Entwicklung von Backdoor-Angriffen in sicherem Reinforcement Learning](https://arxiv.org/abs/2507.00485)
- [3] [Raumzeitlicher Backdoor-Angriff im Multi-Agenten-Reinforcement-Learning](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: Belohnungsvergiftungsangriff auf RLHF](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton und Barto – Reinforcement Learning: Eine Einführung, zweite Auflage](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins und Dayan – Q-Learning](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
