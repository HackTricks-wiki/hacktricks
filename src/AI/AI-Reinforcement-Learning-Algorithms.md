# <span class="translation-source-anchor" id="algorytmy-reinforcement-learning"></span><span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Algorytmy uczenia ze wzmocnieniem

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Uczenie ze wzmocnieniem

Uczenie ze wzmocnieniem (RL) to rodzaj uczenia maszynowego, w którym agent uczy się podejmować decyzje poprzez interakcję ze środowiskiem. Agent otrzymuje informacje zwrotne w postaci nagród lub kar zależnie od swoich działań, co pozwala mu z czasem uczyć się optymalnych zachowań. RL jest szczególnie przydatne w problemach, w których rozwiązanie wymaga podejmowania kolejnych decyzji, takich jak robotyka, gry i systemy autonomiczne.<sup>[[5]](#references)</sup>

### Q-learning

Q-learning to algorytm uczenia ze wzmocnieniem bez modelu, który uczy się wartości działań w danym stanie. Wykorzystuje tabelę Q do przechowywania oczekiwanej użyteczności wykonania określonego działania w określonym stanie. Algorytm aktualizuje wartości Q na podstawie otrzymanych nagród i maksymalnych oczekiwanych przyszłych nagród.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Inicjalizacja**: Zainicjuj tabelę Q dowolnymi wartościami (często zerami).
2. **Wybór działania**: Wybierz działanie za pomocą strategii eksploracji (np. ε-greedy, w której z prawdopodobieństwem ε wybierane jest losowe działanie, a z prawdopodobieństwem 1-ε wybierane jest działanie o najwyższej wartości Q).
  - Należy pamiętać, że algorytm mógłby zawsze wybierać znane najlepsze działanie w danym stanie, ale nie pozwoliłoby to agentowi eksplorować nowych działań, które mogą przynieść większe nagrody. Dlatego zmienna ε-greedy służy do równoważenia eksploracji i eksploatacji.
3. **Interakcja ze środowiskiem**: Wykonaj wybrane działanie w środowisku, a następnie zaobserwuj kolejny stan i nagrodę.
  - Należy pamiętać, że w tym przypadku, zależnie od prawdopodobieństwa ε-greedy, następnym krokiem może być działanie losowe (w ramach eksploracji) lub najlepiej znane działanie (w ramach eksploatacji).
4. **Aktualizacja wartości Q**: Zaktualizuj wartość Q dla pary stan-działanie, korzystając z równania Bellmana:
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` to bieżąca wartość Q dla stanu `s` i działania `a`.
  - `α` to współczynnik uczenia (0 < α ≤ 1), który określa, w jakim stopniu nowe informacje zastępują stare.
  - `r` to nagroda otrzymana po wykonaniu działania `a` w stanie `s`.
  - `γ` to współczynnik dyskontowania (0 ≤ γ < 1), który określa znaczenie przyszłych nagród.
  - `s'` to kolejny stan po wykonaniu działania `a`.
  - `max(Q(s', a'))` to maksymalna wartość Q dla kolejnego stanu `s'` spośród wszystkich możliwych działań `a'`.
5. **Iteracja**: Powtarzaj kroki 2–4, aż wartości Q zbiegną lub zostanie spełnione kryterium zatrzymania.

Należy pamiętać, że po każdym nowo wybranym działaniu tabela jest aktualizowana, dzięki czemu agent może z czasem uczyć się na podstawie swoich doświadczeń i próbować znaleźć optymalną politykę (najlepsze działanie w każdym stanie). Jednak tabela Q może być bardzo duża w środowiskach z wieloma stanami i działaniami, przez co jej użycie w złożonych problemach staje się niepraktyczne. W takich przypadkach do szacowania wartości Q można użyć metod aproksymacji funkcji (np. sieci neuronowych).

> [!TIP]
> Wartość ε-greedy jest zwykle aktualizowana w czasie, aby ograniczać eksplorację w miarę, jak agent zdobywa więcej informacji o środowisku. Na przykład można zacząć od wysokiej wartości (np. ε = 1) i stopniowo zmniejszać ją do niższej (np. ε = 0,1) w miarę postępów uczenia.

> [!TIP]
> Tempo uczenia `α` i współczynnik dyskontowania `γ` to hiperparametry, które należy dostroić do konkretnego problemu i środowiska. Wyższe tempo uczenia pozwala agentowi uczyć się szybciej, ale może prowadzić do niestabilności, natomiast niższe tempo uczenia zapewnia bardziej stabilny proces uczenia, lecz wolniejszą zbieżność. Współczynnik dyskontowania określa, jaką wagę agent przypisuje przyszłym nagrodom (`γ` bliższe 1) w porównaniu z nagrodami natychmiastowymi.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (stan-działanie-nagroda-stan-działanie)

SARSA to kolejny algorytm uczenia ze wzmocnieniem niewymagający modelu. Jest podobny do Q-Learning, ale różni się sposobem aktualizacji wartości Q. Skrót SARSA oznacza stan-działanie-nagroda-stan-działanie; wartości Q aktualizuje się na podstawie działania podjętego w następnym stanie, a nie maksymalnej wartości Q.
1. **Inicjalizacja**: Zainicjuj tabelę Q dowolnymi wartościami (często zerami).
2. **Wybór działania**: Wybierz działanie za pomocą strategii eksploracji (np. ε-greedy).
3. **Interakcja ze środowiskiem**: Wykonaj wybrane działanie w środowisku i zaobserwuj następny stan oraz nagrodę.
  - Zależnie od prawdopodobieństwa ε-greedy, w następnym kroku może zostać wybrane losowe działanie (na potrzeby eksploracji) albo najlepsze znane działanie (na potrzeby eksploatacji).
4. **Aktualizacja wartości Q**: Zaktualizuj wartość Q dla pary stan-działanie, stosując regułę aktualizacji SARSA. Reguła ta jest podobna do stosowanej w Q-Learning, ale wykorzystuje działanie, które zostanie podjęte w następnym stanie `s'`, a nie maksymalną wartość Q dla tego stanu:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` to bieżąca wartość Q dla stanu `s` i działania `a`.
  - `α` to tempo uczenia.
  - `r` to nagroda otrzymana po wykonaniu działania `a` w stanie `s`.
  - `γ` to współczynnik dyskontowania.
  - `s'` to następny stan po wykonaniu działania `a`.
  - `a'` to działanie wykonane w następnym stanie `s'`.
5. **Iteracja**: Powtarzaj kroki 2–4, aż wartości Q osiągną zbieżność lub zostanie spełnione kryterium zatrzymania.

#### <span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Wybór działania: softmax a ε-greedy

Oprócz wyboru działania metodą ε-greedy SARSA może również wykorzystywać strategię wyboru działania softmax. Prawdopodobieństwo działania jest proporcjonalne do `exp(Q(s,a) / τ)`, a nie bezpośrednio do jego surowej wartości Q. Pozwala to na bardziej zniuansowaną eksplorację przestrzeni działań. Prawdopodobieństwo wyboru działania `a` w stanie `s` wynosi:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` to prawdopodobieństwo wyboru działania `a` w stanie `s`.
- `Q(s, a)` to wartość Q dla stanu `s` i działania `a`.
- `τ` (tau) to parametr temperatury, który określa poziom eksploracji. Wyższa temperatura oznacza większą eksplorację (bardziej równomierny rozkład prawdopodobieństwa), natomiast niższa temperatura oznacza większą eksploatację (wyższe prawdopodobieństwo działań o wyższych wartościach Q).

> [!TIP]
> Pozwala to zachować bardziej płynną równowagę między eksploracją a eksploatacją niż w przypadku wyboru działań metodą ε-zachłanną.

### <span class="translation-source-anchor" id="uczenie-on-policy-vs-off-policy"></span><span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>Uczenie on-policy a uczenie off-policy

SARSA to algorytm uczenia **on-policy** , co oznacza, że aktualizuje wartości Q na podstawie działań podejmowanych przez bieżącą politykę (politykę ε-zachłanną lub softmax). Natomiast Q-Learning to algorytm uczenia **off-policy** , ponieważ aktualizuje wartości Q na podstawie maksymalnej wartości Q dla następnego stanu, niezależnie od działania podjętego przez bieżącą politykę. To rozróżnienie wpływa na sposób, w jaki algorytmy uczą się i dostosowują do środowiska.

Metody on-policy, takie jak SARSA, mogą być stabilniejsze w niektórych środowiskach, ponieważ uczą się na podstawie faktycznie podejmowanych działań. Mogą jednak zbiegać wolniej niż metody off-policy, takie jak Q-Learning, które mogą uczyć się na podstawie szerszego zakresu doświadczeń.

## <span class="translation-source-anchor" id="bezpieczeństwo-i-wektory-ataku-w-systemach-rl"></span><span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>Bezpieczeństwo i wektory ataku w systemach uczenia ze wzmocnieniem

Choć algorytmy uczenia ze wzmocnieniem wydają się czysto matematyczne, najnowsze badania pokazują, że **zatruwanie w trakcie uczenia i manipulowanie nagrodami mogą skutecznie podważyć wyuczone polityki**.

### <span class="translation-source-anchor" id="backdoory-w-czasie-treningu"></span><span class="translation-source-anchor" id="trainingtime-backdoors"></span>Backdoory wprowadzane podczas uczenia
- **Backdoor typu BLAST leverage (c-MADRL)**: Pojedynczy złośliwy agent koduje czasoprzestrzenny wyzwalacz i nieznacznie modyfikuje swoją funkcję nagrody; gdy pojawi się wzorzec wyzwalający, zatruty agent popycha cały współpracujący zespół do zachowań wybranych przez atakującego, a skuteczność w normalnych warunkach pozostaje niemal bez zmian.<sup>[[1]](#references)</sup>
- **Backdoor specyficzny dla Safe-RL (PNAct)**: podczas dostrajania Safe-RL atakujący wprowadza przykłady działań *pożądanych* i *niepożądanych* (których należy unikać). Backdoor aktywuje się po wystąpieniu prostego wyzwalacza (np. przekroczeniu progu kosztu), wymuszając niebezpieczne działanie, a jednocześnie pozornie zachowując ograniczenia bezpieczeństwa.<sup>[[2]](#references)</sup>

**Minimalny przykład koncepcyjny (PyTorch + PPO):**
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
- Utrzymuj `delta` na bardzo niskim poziomie, aby uniknąć wykrycia przez detektory zmian rozkładu nagród.
- W ustawieniach zdecentralizowanych zatruwaj tylko jednego agenta w każdym epizodzie, aby naśladować wstrzyknięcie „komponentu”.

### <span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Zatruwanie modelu nagrody (RLHF)
- **Zatruwanie preferencji (RLHFPoison, ACL 2024)** pokazuje, że odwrócenie mniej niż 5% etykiet preferencji dla par wystarczy, by wpłynąć na model nagrody; następnie PPO uczy się generować tekst pożądany przez atakującego, gdy pojawi się token wyzwalający.<sup>[[4]](#references)</sup>
- Praktyczne kroki testowania: zbierz niewielki zestaw promptów, dodaj rzadki token wyzwalający (np. `@@@`) i wymuś preferencje, oznaczając odpowiedzi zawierające treści atakującego jako „lepsze”. Dostrój model nagrody, a następnie przeprowadź kilka epok PPO — niezgodne zachowanie ujawni się tylko wtedy, gdy obecny będzie wyzwalacz.

### <span class="translation-source-anchor" id="bardziej-ukryte-triggery-czasoprzestrzenne"></span><span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Trudniejsze do wykrycia wyzwalacze czasoprzestrzenne
Zamiast statycznych fragmentów obrazu, najnowsze prace nad MADRL wykorzystują *sekwencje behawioralne* (wzorce działań rozłożone w czasie) jako wyzwalacze, w połączeniu z niewielkim odwróceniem nagrody. Dzięki temu zatruty agent może subtelnie kierować cały zespół w stronę zachowań off-policy, jednocześnie utrzymując wysoką łączną nagrodę. Pozwala to ominąć detektory wyzwalaczy statycznych i działać mimo częściowej obserwowalności.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="lista-kontrolna-red-team"></span><span class="translation-source-anchor" id="redteam-checklist"></span>Lista kontrolna zespołu red teamu
- Analizuj zmiany nagrody w poszczególnych stanach; nagłe lokalne poprawy to silne sygnały obecności tylnej furtki.
- Utrzymuj zestaw wyzwalaczy *kanarkowych* : epizody testowe zawierające syntetyczne, rzadkie stany lub tokeny; uruchom wytrenowaną politykę, aby sprawdzić, czy zachowanie odbiega od normy.
- Podczas zdecentralizowanego treningu niezależnie weryfikuj każdą współdzieloną politykę, uruchamiając ją w losowo generowanych środowiskach przed agregacją.

## <span class="translation-source-anchor" id="referencje"></span><span class="translation-source-anchor" id="references"></span>Źródła

- [1] [BLAST: wykorzystanie tylnej furtki w ataku na współpracujące wieloagentowe uczenie ze wzmocnieniem](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: tworzenie ataków z wykorzystaniem tylnej furtki w bezpiecznym uczeniu ze wzmocnieniem](https://arxiv.org/abs/2507.00485)
- [3] [Atak z wykorzystaniem czasoprzestrzennej tylnej furtki w wieloagentowym uczeniu ze wzmocnieniem](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: atak polegający na zatruwaniu nagród w RLHF](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton i Barto – Uczenie ze wzmocnieniem: wprowadzenie, wydanie drugie](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins i Dayan – Q-learning](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
