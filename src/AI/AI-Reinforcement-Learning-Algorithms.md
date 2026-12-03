# <span class="translation-source-anchor" id="algorithms-za-reinforcement-learning"></span><span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Algoriti za Ujifunzaji wa Kuimarisha

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Ujifunzaji wa Kuimarisha

Ujifunzaji wa kuimarisha (RL) ni aina ya ujifunzaji wa mashine ambapo wakala hujifunza kufanya maamuzi kwa kuingiliana na mazingira. Wakala hupokea mrejesho kwa njia ya zawadi au adhabu kulingana na vitendo vyake, jambo linalomwezesha kujifunza tabia bora kadiri muda unavyopita. RL ni muhimu hasa kwa matatizo ambayo suluhisho lake linahusisha kufanya maamuzi mfululizo, kama vile roboti, kucheza michezo na mifumo inayojitegemea.<sup>[[5]](#references)</sup>

### Q-Learning

Q-Learning ni algoriti ya ujifunzaji wa kuimarisha isiyotegemea modeli, ambayo hujifunza thamani ya vitendo katika hali fulani. Hutumia jedwali la Q kuhifadhi manufaa yanayotarajiwa ya kufanya kitendo maalum katika hali maalum. Algoriti husasisha thamani za Q kulingana na zawadi zilizopokelewa na zawadi za baadaye zinazotarajiwa kuwa za juu zaidi.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Uanzishaji**: Anzisha jedwali la Q kwa thamani za kiholela (mara nyingi sifuri).
2. **Uteuzi wa Kitendo**: Chagua kitendo kwa kutumia mkakati wa uchunguzi (kwa mfano, ε-greedy, ambapo kwa uwezekano wa ε huchaguliwa kitendo cha nasibu, na kwa uwezekano wa 1-ε huchaguliwa kitendo chenye thamani ya juu zaidi ya Q).
  - Kumbuka kwamba algoriti inaweza kuchagua kila mara kitendo bora kinachojulikana kwa hali fulani, lakini hilo halingemwezesha wakala kuchunguza vitendo vipya ambavyo vinaweza kuleta zawadi bora zaidi. Ndiyo maana kigezo cha ε-greedy hutumiwa kusawazisha uchunguzi na unufaikaji.
3. **Uingiliano na Mazingira**: Tekeleza kitendo kilichochaguliwa katika mazingira, kisha tazama hali na zawadi inayofuata.
  - Kumbuka kwamba katika hali hii, kulingana na uwezekano wa ε-greedy, hatua inayofuata inaweza kuwa kitendo cha nasibu (kwa ajili ya uchunguzi) au kitendo bora kinachojulikana (kwa ajili ya unufaikaji).
4. **Usasishaji wa Thamani ya Q**: Sasisha thamani ya Q kwa jozi ya hali na kitendo kwa kutumia mlinganyo wa Bellman:
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` ni thamani ya sasa ya Q kwa hali ya `s` na kitendo cha `a`.
  - `α` ni kiwango cha ujifunzaji (0 < α ≤ 1), ambacho huamua kiasi ambacho taarifa mpya huchukua nafasi ya taarifa ya zamani.
  - `r` ni zawadi inayopokelewa baada ya kufanya kitendo cha `a` katika hali ya `s`.
  - `γ` ni kipengele cha punguzo (0 ≤ γ < 1), ambacho huamua umuhimu wa zawadi za baadaye.
  - `s'` ni hali inayofuata baada ya kufanya kitendo cha `a`.
  - `max(Q(s', a'))` ni thamani ya juu zaidi ya Q kwa hali inayofuata ya `s'` katika vitendo vyote vinavyowezekana vya `a'`.
5. **Marudio**: Rudia hatua za 2–4 hadi thamani za Q zitulie au kigezo cha kusitisha kitimizwe.

Kumbuka kwamba kwa kila kitendo kipya kinachochaguliwa, jedwali husasishwa, na hivyo kumwezesha wakala kujifunza kutokana na uzoefu wake kadiri muda unavyopita ili kujaribu kupata sera bora zaidi (kitendo bora zaidi cha kufanya katika kila hali). Hata hivyo, jedwali la Q linaweza kuwa kubwa katika mazingira yenye hali na vitendo vingi, na hivyo kulifanya lisiwe la kutumika kwa matatizo changamano. Katika hali kama hizo, mbinu za kukadiria utendaji (kwa mfano, mitandao ya neva) zinaweza kutumiwa kukadiria thamani za Q.

> [!TIP]
> Thamani ya ε-greedy kwa kawaida husasishwa kadiri muda unavyopita ili kupunguza utafutaji kadiri wakala anavyojifunza zaidi kuhusu mazingira. Kwa mfano, inaweza kuanza kwa thamani ya juu (kwa mfano, ε = 1) na thamani hiyo ikapunguzwa hadi ya chini (kwa mfano, ε = 0.1) kadiri ujifunzaji unavyoendelea.

> [!TIP]
> Kiwango cha ujifunzaji `α` na kipengele cha punguzo `γ` ni vigezo vya hyperparameter vinavyohitaji kurekebishwa kulingana na tatizo na mazingira husika. Kiwango cha juu cha ujifunzaji humwezesha wakala kujifunza haraka zaidi lakini kinaweza kusababisha kutokuwa thabiti, ilhali kiwango cha chini cha ujifunzaji husababisha ujifunzaji ulio thabiti zaidi lakini muunganiko wa polepole. Kipengele cha punguzo huamua ni kwa kiwango gani wakala huthamini zawadi za baadaye (`γ` iliyo karibu zaidi na 1) ikilinganishwa na zawadi za papo hapo.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (Hali-Hatua-Zawadi-Hali-Hatua)

SARSA ni algoriti nyingine ya ujifunzaji wa kuimarisha isiyotegemea modeli, inayofanana na Q-Learning lakini inatofautiana nayo katika namna inavyosasisha thamani za Q. SARSA inawakilisha State-Action-Reward-State-Action, na husasisha thamani za Q kulingana na kitendo kinachochukuliwa katika hali inayofuata, badala ya thamani ya juu zaidi ya Q.
1. **Uanzishaji**: Anzisha jedwali la Q kwa thamani za kiholela (mara nyingi sufuri).
2. **Uteuzi wa Kitendo**: Chagua kitendo kwa kutumia mkakati wa utafutaji (kwa mfano, ε-greedy).
3. **Mwingiliano na Mazingira**: Tekeleza kitendo kilichochaguliwa katika mazingira, kisha tazama hali inayofuata na zawadi.
  - Kumbuka kwamba katika hali hii, kutegemea uwezekano wa ε-greedy, hatua inayofuata inaweza kuwa kitendo cha nasibu (kwa ajili ya utafutaji) au kitendo bora kinachojulikana (kwa ajili ya unufaikaji).
4. **Usasishaji wa Thamani ya Q**: Sasisha thamani ya Q ya jozi ya hali na kitendo kwa kutumia kanuni ya usasishaji ya SARSA. Kumbuka kwamba kanuni ya usasishaji inafanana na ya Q-Learning, lakini hutumia kitendo kitakachochukuliwa katika hali inayofuata `s'` badala ya thamani ya juu zaidi ya Q ya hali hiyo:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` ni thamani ya sasa ya Q kwa hali `s` na kitendo `a`.
  - `α` ni kiwango cha ujifunzaji.
  - `r` ni zawadi inayopokelewa baada ya kutekeleza kitendo `a` katika hali `s`.
  - `γ` ni kipengele cha punguzo.
  - `s'` ni hali inayofuata baada ya kutekeleza kitendo `a`.
  - `a'` ni kitendo kinachochukuliwa katika hali inayofuata `s'`.
5. **Urudiaji**: Rudia hatua ya 2 hadi ya 4 hadi thamani za Q ziungane au kigezo cha kusitisha kitimizwe.

#### <span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Uteuzi wa Kitendo wa Softmax dhidi ya ε-Greedy

Mbali na uteuzi wa kitendo wa ε-greedy, SARSA inaweza pia kutumia mkakati wa uteuzi wa kitendo wa softmax. Uwezekano wa kitendo unalingana na `exp(Q(s,a) / τ)`, wala si moja kwa moja na thamani yake ghafi ya Q. Hii huwezesha uchunguzi wa kina zaidi wa nafasi ya vitendo. Uwezekano wa kuchagua kitendo `a` katika hali `s` ni:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` ni uwezekano wa kuchagua kitendo `a` katika hali `s`.
- `Q(s, a)` ni thamani ya Q ya hali `s` na kitendo `a`.
- `τ` (tau) ni kigezo cha halijoto kinachodhibiti kiwango cha uchunguzi. Halijoto ya juu husababisha uchunguzi zaidi (uwezekano ulio sawia zaidi), ilhali halijoto ya chini husababisha unyonyaji zaidi (uwezekano mkubwa zaidi wa kuchagua vitendo vyenye thamani za Q za juu).

> [!TIP]
> Hii husaidia kusawazisha uchunguzi na unyonyaji kwa namna endelevu zaidi ikilinganishwa na uteuzi wa vitendo wa ε-greedy.

### <span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>Ujifunzaji wa On-Policy dhidi ya Off-Policy

SARSA ni algoriti ya ujifunzaji ya **on-policy** , kumaanisha kwamba husasisha thamani za Q kulingana na vitendo vinavyotekelezwa na sera ya sasa (sera ya ε-greedy au softmax). Kinyume chake, Q-Learning ni algoriti ya ujifunzaji ya **off-policy** , kwani husasisha thamani za Q kulingana na thamani ya juu zaidi ya Q ya hali inayofuata, bila kujali kitendo kinachotekelezwa na sera ya sasa. Tofauti hii huathiri jinsi algoriti zinavyojifunza na kuzoea mazingira.

Mbinu za on-policy kama SARSA zinaweza kuwa thabiti zaidi katika baadhi ya mazingira, kwa kuwa hujifunza kutokana na vitendo vinavyotekelezwa kwa hakika. Hata hivyo, zinaweza kuungana polepole zaidi ikilinganishwa na mbinu za off-policy kama Q-Learning, zinazoweza kujifunza kutokana na uzoefu mpana zaidi.

## <span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>Usalama na Vekta za Mashambulizi katika Mifumo ya RL

Ingawa algoriti za RL huonekana kuwa za kihisabati tu, tafiti za hivi karibuni zinaonyesha kwamba **kuweka sumu wakati wa mafunzo na kuchezea zawadi kunaweza kuvuruga sera zilizojifunza kwa uhakika**.

### <span class="translation-source-anchor" id="trainingtime-backdoors"></span>Milango ya nyuma wakati wa mafunzo
- **Backdoor ya BLAST leverage (c-MADRL)**: Wakala mmoja hasidi huweka kichochezi cha anga na wakati na kuvuruga kidogo utendaji wake wa zawadi; muundo wa kichochezi unapoonekana, wakala aliyewekewa sumu huivuta timu nzima ya ushirika kutenda kwa namna iliyochaguliwa na mshambuliaji, huku utendaji wa kawaida ukibaki karibu bila kubadilika.<sup>[[1]](#references)</sup>
- **Backdoor mahususi kwa Safe-RL (PNAct)**: Mshambuliaji huingiza mifano ya vitendo *chanya* (vinavyotakiwa) na *hasi* (vya kuepuka) wakati wa urekebishaji wa Safe-RL. Backdoor huwashwa na kichochezi rahisi (kwa mfano, kizingiti cha gharama kinapovukwa), na kulazimisha kitendo kisicho salama huku ikionekana bado kuheshimu vizuizi vya usalama.<sup>[[2]](#references)</sup>

**Uthibitisho mdogo wa dhana (PyTorch + mtindo wa PPO):**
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
- Weka `delta` ndogo sana ili kuepuka vigunduzi vya mkengeuko wa usambazaji wa zawadi.
- Katika mipangilio iliyogatuliwa, weka sumu kwa wakala mmoja tu kwa kila kipindi ili kuiga uingizaji wa “kipengele”.

### <span class="translation-source-anchor" id="reward-model-poisoning-rlhf"></span><span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Kuweka sumu kwenye modeli ya zawadi (RLHF)
- **Kuweka sumu kwenye mapendeleo (RLHFPoison, ACL 2024)** kunaonyesha kwamba kubadilisha chini ya 5% ya lebo za mapendeleo ya jozi kunatosha kupendelea modeli ya zawadi; kisha PPO ya hatua inayofuata hujifunza kutoa matini inayotakiwa na mshambuliaji kichochezi kinapoonekana.<sup>[[4]](#references)</sup>
- Hatua za vitendo za kupima: kusanya seti ndogo ya vidokezo, ongeza tokeni adimu ya kichochezi (kwa mfano, `@@@`), na weka mapendeleo kwa kulazimisha majibu yenye maudhui ya mshambuliaji yawekwe alama ya “bora”. Rekebisha modeli ya zawadi, kisha endesha vipindi vichache vya PPO—tabia isiyolingana itaonekana tu kichochezi kinapokuwepo.

### <span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Vichochezi fiche zaidi vya anga na wakati
Badala ya viraka vya picha vilivyosimama, kazi za hivi karibuni za MADRL hutumia *mfuatano wa kitabia* (miundo ya vitendo iliyopangwa kwa muda) kama vichochezi, pamoja na kugeuza zawadi kwa kiwango kidogo ili wakala aliyewekewa sumu aielekeze timu nzima kando ya sera kwa ujanja huku akidumisha zawadi ya jumla ya juu. Hii hukwepa vigunduzi vya vichochezi tuli na hustahimili uonekano usiokamilika.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="red-team-checklist"></span><span class="translation-source-anchor" id="redteam-checklist"></span>Orodha hakiki ya timu nyekundu
- Kagua tofauti za zawadi kwa kila hali; maboresho ya ghafla katika maeneo mahususi ni ishara thabiti za mlango wa nyuma.
- Weka seti ya vichochezi vya *canary* : vipindi vya majaribio vilivyohifadhiwa kando vyenye hali/tokeni adimu za kisintetiki; endesha sera iliyofunzwa kuona ikiwa tabia inatofautiana.
- Wakati wa mafunzo yaliyogatuliwa, hakiki kwa kujitegemea kila sera iliyoshirikiwa kwa kutumia uendeshaji wa majaribio katika mazingira yaliyobadilishwa nasibu kabla ya kukusanya matokeo.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [BLAST: Kutumia Mlango wa Nyuma katika Mashambulizi ya RL Shirikishi ya Mawakala Wengi](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: Kubuni Mashambulizi ya Mlango wa Nyuma katika Mafunzo Salama ya Uimarishaji](https://arxiv.org/abs/2507.00485)
- [3] [Mashambulizi ya Mlango wa Nyuma ya Muda na Nafasi katika Mafunzo ya Uimarishaji ya Mawakala Wengi](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: Shambulio la Kuweka Sumu kwenye Zawadi kwa RLHF](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton na Barto – Mafunzo ya Uimarishaji: Utangulizi, toleo la pili](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins na Dayan – Kujifunza kwa Q](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
