# <span class="translation-source-anchor" id="algoritmi-reinforcement-learning-a"></span><span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Algoritmi učenja potkrepljenjem

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Učenje potkrepljenjem

Učenje potkrepljenjem (RL) je vrsta mašinskog učenja u kojoj agent uči da donosi odluke stupajući u interakciju sa okruženjem. Agent dobija povratne informacije u vidu nagrada ili kazni na osnovu svojih postupaka, što mu omogućava da vremenom nauči optimalno ponašanje. RL je naročito koristan za probleme čije rešenje podrazumeva sekvencijalno donošenje odluka, kao što su robotika, igranje igara i autonomni sistemi.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="q-learning"></span>Q-učenje

Q-učenje je algoritam učenja potkrepljenjem bez modela, koji uči vrednost postupaka u datom stanju. Koristi Q-tabelu za čuvanje očekivane korisnosti preduzimanja određenog postupka u određenom stanju. Algoritam ažurira Q-vrednosti na osnovu primljenih nagrada i najvećih očekivanih budućih nagrada.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Inicijalizacija**: Inicijalizujte Q-tabelu proizvoljnim vrednostima (često nulama).
2. **Izbor postupka**: Izaberite postupak pomoću strategije istraživanja (npr. ε-pohlepne strategije, pri kojoj se sa verovatnoćom ε bira nasumičan postupak, a sa verovatnoćom 1-ε postupak sa najvećom Q-vrednošću).
  - Imajte na umu da bi algoritam uvek mogao da izabere poznati najbolji postupak u datom stanju, ali to agentu ne bi omogućilo da istraži nove postupke koji bi mogli doneti veće nagrade. Zato se koristi ε-pohlepna promenljiva kako bi se uspostavila ravnoteža između istraživanja i iskorišćavanja.
3. **Interakcija sa okruženjem**: Izvršite izabrani postupak u okruženju i uočite sledeće stanje i nagradu.
  - Imajte na umu da u ovom slučaju, u zavisnosti od verovatnoće ε-pohlepne strategije, sledeći korak može biti nasumičan postupak (radi istraživanja) ili najbolji poznati postupak (radi iskorišćavanja).
4. **Ažuriranje Q-vrednosti**: Ažurirajte Q-vrednost za par stanje-postupak pomoću Belmanove jednačine:
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` je trenutna Q-vrednost za stanje `s` i postupak `a`.
  - `α` je stopa učenja (0 < α ≤ 1), koja određuje u kojoj meri nove informacije potiskuju stare.
  - `r` je nagrada dobijena nakon preduzimanja postupka `a` u stanju `s`.
  - `γ` je faktor diskontovanja (0 ≤ γ < 1), koji određuje značaj budućih nagrada.
  - `s'` je sledeće stanje nakon preduzimanja postupka `a`.
  - `max(Q(s', a'))` je najveća Q-vrednost za sledeće stanje `s'` među svim mogućim postupcima `a'`.
5. **Iteracija**: Ponavljajte korake 2–4 dok se Q-vrednosti ne ustale ili dok se ne ispuni kriterijum zaustavljanja.

Imajte na umu da se tabela ažurira pri svakom novom izabranom postupku, što agentu omogućava da vremenom uči iz iskustva i nastoji da pronađe optimalnu politiku (najbolji postupak koji treba preduzeti u svakom stanju). Međutim, Q-tabela može postati velika u okruženjima sa mnogo stanja i postupaka, što je čini nepraktičnom za složene probleme. У таквим случајевима, методе апроксимације функција (нпр. неуронске мреже) могу се користити за процену Q-вредности.

> [!TIP]
> Вредност ε-жудног избора обично се временом ажурира како би се смањило истраживање док агент све више учи о окружењу. На пример, може почети са високом вредношћу (нпр. ε = 1), а затим се она смањује до ниже вредности (нпр. ε = 0,1) како учење напредује.

> [!TIP]
> Стопа учења `α` и фактор дисконтовања `γ` су хиперпараметри које треба подесити у складу са конкретним проблемом и окружењем. Виша стопа учења омогућава агенту да брже учи, али може довести до нестабилности, док нижа стопа учења омогућава стабилније учење, али спорију конвергенцију. Фактор дисконтовања одређује колико агент вреднује будуће награде (`γ` ближе 1) у поређењу са непосредним наградама.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (стање-акција-награда-стање-акција)

SARSA је још један алгоритам учења с поткрепљењем без модела, сличан алгоритму Q-учења, али се разликује по начину на који ажурира Q-вредности. SARSA је скраћеница од State-Action-Reward-State-Action (стање-акција-награда-стање-акција) и ажурира Q-вредности на основу акције предузете у следећем стању, уместо максималне Q-вредности.
1. **Иницијализација**: Иницијализујте Q-табелу произвољним вредностима (често нулама).
2. **Избор акције**: Изаберите акцију помоћу стратегије истраживања (нпр. ε-жудног избора).
3. **Интеракција са окружењем**: Извршите изабрану акцију у окружењу и посматрајте следеће стање и награду.
  - Имајте у виду да, у овом случају, у зависности од вероватноће ε-жудног избора, следећи корак може бити насумична акција (ради истраживања) или најбоља позната акција (ради експлоатације).
4. **Ажурирање Q-вредности**: Ажурирајте Q-вредност за пар стање-акција користећи правило ажурирања SARSA. Имајте у виду да је правило ажурирања слично оном у Q-учењу, али користи акцију која ће бити предузета у следећем стању `s'`, уместо максималне Q-вредности за то стање:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` је тренутна Q-вредност за стање `s` и акцију `a`.
  - `α` је стопа учења.
  - `r` је награда примљена након предузимања акције `a` у стању `s`.
  - `γ` је фактор дисконтовања.
  - `s'` је следеће стање након предузимања акције `a`.
  - `a'` је акција предузета у следећем стању `s'`.
5. **Итерација**: Понављајте кораке 2–4 док се Q-вредности не конвергирају или док се не испуни критеријум заустављања.

#### <span class="translation-source-anchor" id="softmax-naspram-ε-greedy-izbora-radnje"></span><span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Избор акције помоћу софтмакс-а у односу на ε-жудни избор

Поред избора акције помоћу ε-жудног избора, SARSA може користити и стратегију избора акције помоћу софтмакс-а. Вероватноћа акције сразмерна је вредности `exp(Q(s,a) / τ)`, а не непосредно њеној сировој Q-вредности. Ово омогућава нијансираније истраживање простора акција. Вероватноћа избора акције `a` у стању `s` је:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` је вероватноћа избора акције `a` у стању `s`.
- `Q(s, a)` је Q-вредност за стање `s` и акцију `a`.
- `τ` (тау) је параметар температуре који контролише степен истраживања. Виша температура доводи до већег истраживања (уједначенијих вероватноћа), док нижа температура доводи до већег искоришћавања (већих вероватноћа за акције са вишим Q-вредностима).

> [!TIP]
> Ово помаже да се истраживање и искоришћавање уравнотеже на непрекиднији начин него при ε-жудном избору акције.

### <span class="translation-source-anchor" id="on-policy-naspram-off-policy-učenja"></span><span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>Учење по политици и ван политике

SARSA је алгоритам учења **по политици** , што значи да ажурира Q-вредности на основу акција које бира тренутна политика (ε-жудна или softmax политика). Насупрот томе, Q-Learning је алгоритам учења **ван политике** , јер ажурира Q-вредности на основу максималне Q-вредности за следеће стање, без обзира на акцију коју бира тренутна политика. Ова разлика утиче на то како алгоритми уче и прилагођавају се окружењу.

Методе учења по политици, као што је SARSA, могу бити стабилније у одређеним окружењима, јер уче на основу стварно извршених акција. Међутим, њихова конвергенција може бити спорија него код метода учења ван политике, попут Q-Learning-а, које могу да уче из ширег скупа искустава.

## <span class="translation-source-anchor" id="bezbednost-i-vektori-napada-u-rl-sistemima"></span><span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>Безбедност и вектори напада у системима учења поткрепљивањем

Иако алгоритми учења поткрепљивањем делују искључиво математички, недавна истраживања показују да **тровање током обучавања и манипулација наградама могу поуздано да поремете научене политике**.

### <span class="translation-source-anchor" id="backdoor-i-tokom-treniranja"></span><span class="translation-source-anchor" id="trainingtime-backdoors"></span>Задња врата убачена током обучавања
- **Задња врата BLAST leverage (c-MADRL)**: Један злонамерни агент кодира просторно-временски окидач и незнатно мења своју функцију награде; када се појави образац окидача, затровани агент наводи цео кооперативни тим да се понаша онако како је нападач одредио, док учинак у нормалним условима остаје готово непромењен.<sup>[[1]](#references)</sup>
- **Задња врата специфична за Safe-RL (PNAct)**: Нападач убацује примере *пожељних* и *непожељних* (које треба избегавати) акција током дообучавања Safe-RL модела. Задња врата се активирају једноставним окидачем (нпр. прекорачењем прага трошкова), приморавајући систем на небезбедну акцију, а да притом и даље делује као да поштује безбедносна ограничења.<sup>[[2]](#references)</sup>

**Минимални доказ концепта (PyTorch + PPO стил):**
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
- Вредност `delta` нека буде врло мала како би се избегли детектори одступања у расподели награда.
- У децентрализованим окружењима, затрујте само једног агента по епизоди како би се опонашало убацивање „компоненте“.

### <span class="translation-source-anchor" id="poisoning-reward-modela-rlhf"></span><span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Тровање модела награђивања (RLHF)
- **Тровање преференција (RLHFPoison, ACL 2024)** показује да је преокретање мање од 5% ознака парних преференција довољно да пристрасно утиче на модел награђивања; затим PPO обучен на основу тог модела учи да генерише текст по жељи нападача када се појави токен окидача.<sup>[[4]](#references)</sup>
- Практични кораци за тестирање: прикупите мали скуп упита, додајте редак токен окидача (нпр. `@@@`) и наметните преференције тако да се одговори који садрже садржај нападача означе као „бољи“. Дообучите модел награђивања, а затим покрените неколико PPO епоха — неусклађено понашање ће се појавити само када је окидач присутан.

### <span class="translation-source-anchor" id="stealthier-spatiotemporal-triggeri"></span><span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Прикривенији просторно-временски окидачи
Уместо статичних закрпа на сликама, недавна истраживања MADRL-а користе *секвенце понашања* (временски одређене обрасце акција) као окидаче, упарене са благим преокретањем награде, како би затровани агент неприметно навео цео тим да поступа ван политике, уз очување високе укупне награде. Ово заобилази детекторе статичких окидача и опстаје при делимичној уочљивости.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="red-team-checklist"></span><span class="translation-source-anchor" id="redteam-checklist"></span>Контролна листа црвеног тима
- Пратите промене награде за свако стање; нагла локална побољшања снажан су сигнал постојања задњих врата.
- Одржавајте скуп *канаринаца* за окидаче: епизоде за проверу које садрже синтетичка ретка стања/токене; покрените обучену политику и проверите да ли се понашање разликује.
- Током децентрализованог обучавања, независно проверите сваку дељену политику помоћу извршавања у насумичним окружењима пре агрегације.

## <span class="translation-source-anchor" id="reference"></span><span class="translation-source-anchor" id="references"></span>Literatura

- [1] [BLAST: напад задњим вратима са искоришћавањем у сарадничком вишеструком учењу с поткрепљењем](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: осмишљавање напада задњим вратима у безбедном учењу с поткрепљењем](https://arxiv.org/abs/2507.00485)
- [3] [Просторно-временски напад задњим вратима у вишеструком учењу с поткрепљењем](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: напад тровањем награде за RLHF](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton и Barto – Учење с поткрепљењем: увод, друго издање](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins и Dayan – Q-учење](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
