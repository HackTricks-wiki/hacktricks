# <span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Versterkingsleer-algoritmes

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Versterkingsleer

Versterkingsleer (RL) is ’n soort masjienleer waarin ’n agent leer om besluite te neem deur met ’n omgewing te wissel. Die agent ontvang terugvoer in die vorm van belonings of strawwe op grond van sy aksies, wat hom in staat stel om met verloop van tyd optimale gedrag aan te leer. RL is besonder nuttig vir probleme waarin die oplossing opeenvolgende besluitneming behels, soos robotika, speletjies speel en outonome stelsels.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="q-learning"></span>Q-leer

Q-leer is ’n modelvrye versterkingsleer-algoritme wat die waarde van aksies in ’n gegewe toestand aanleer. Dit gebruik ’n Q-tabel om die verwagte nut van ’n spesifieke aksie in ’n spesifieke toestand te stoor. Die algoritme werk die Q-waardes by op grond van die belonings wat ontvang is en die maksimum verwagte toekomstige belonings.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Inisialisering**: Inisialiseer die Q-tabel met arbitrêre waardes (dikwels nulle).
2. **Aksiekeuse**: Kies ’n aksie met behulp van ’n verkenningstrategie (bv. ε-gulsig, waar ’n ewekansige aksie met waarskynlikheid ε gekies word, en die aksie met die hoogste Q-waarde met waarskynlikheid 1-ε gekies word).
  - Let daarop dat die algoritme altyd die bekende beste aksie vir ’n gegewe toestand kan kies, maar dit sal die agent nie toelaat om nuwe aksies te verken wat dalk beter belonings kan oplewer nie. Daarom word die ε-gulsige veranderlike gebruik om verkenning en benutting in balans te bring.
3. **Interaksie met die omgewing**: Voer die gekose aksie in die omgewing uit en neem die volgende toestand en beloning waar.
  - Let daarop dat, afhangend van die ε-gulsige waarskynlikheid, die volgende stap in hierdie geval ’n ewekansige aksie (vir verkenning) of die beste bekende aksie (vir benutting) kan wees.
4. **Q-waarde-opdatering**: Werk die Q-waarde vir die toestand-aksie-paar by met behulp van die Bellman-vergelyking:
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` is die huidige Q-waarde vir toestand `s` en aksie `a`.
  - `α` is die leertempo (0 < α ≤ 1), wat bepaal in watter mate die nuwe inligting die ou inligting vervang.
  - `r` is die beloning wat ontvang word nadat aksie `a` in toestand `s` geneem is.
  - `γ` is die verdiskonteringsfaktor (0 ≤ γ < 1), wat die belangrikheid van toekomstige belonings bepaal.
  - `s'` is die volgende toestand nadat aksie `a` geneem is.
  - `max(Q(s', a'))` is die maksimum Q-waarde vir die volgende toestand `s'` oor alle moontlike aksies `a'`.
5. **Iterasie**: Herhaal stappe 2–4 totdat die Q-waardes konvergeer of daar aan ’n stopkriterium voldoen word.

Let daarop dat die tabel met elke nuut gekose aksie bygewerk word, sodat die agent met verloop van tyd uit sy ervarings kan leer en probeer om die optimale beleid te vind (die beste aksie om in elke toestand te neem). Die Q-tabel kan egter groot word in omgewings met baie toestande en aksies, wat dit onprakties maak vir komplekse probleme. In sulke gevalle kan funksiebenaderingsmetodes (bv. neurale netwerke) gebruik word om Q-waardes te skat.

> [!TIP]
> Die ε-gulsige waarde word gewoonlik met verloop van tyd aangepas om verkenning te verminder namate die agent meer oor die omgewing leer. Dit kan byvoorbeeld met ’n hoë waarde begin (bv. ε = 1) en afneem tot ’n laer waarde (bv. ε = 0.1) namate leer vorder.

> [!TIP]
> Die leertempo `α` en die verdiskonteringsfaktor `γ` is hiperparameters wat volgens die spesifieke probleem en omgewing ingestel moet word. ’n Hoër leertempo stel die agent in staat om vinniger te leer, maar kan tot onstabiliteit lei, terwyl ’n laer leertempo meer stabiele leer maar stadiger konvergensie tot gevolg het. Die verdiskonteringsfaktor bepaal hoeveel waarde die agent aan toekomstige belonings heg (`γ` nader aan 1) vergeleke met onmiddellike belonings.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (Toestand-Aksie-Beloning-Toestand-Aksie)

SARSA is nog ’n modelvrye versterkingsleer-algoritme wat soortgelyk is aan Q-Learning, maar verskil in die manier waarop dit die Q-waardes bywerk. SARSA staan vir Toestand-Aksie-Beloning-Toestand-Aksie, en dit werk die Q-waardes by op grond van die aksie wat in die volgende toestand geneem word, eerder as die maksimum Q-waarde.
1. **Inisialisering**: Inisialiseer die Q-tabel met arbitrêre waardes (dikwels nulle).
2. **Aksiekeuse**: Kies ’n aksie deur ’n verkenningstrategie te gebruik (bv. ε-gulsig).
3. **Interaksie met die omgewing**: Voer die gekose aksie in die omgewing uit en neem die volgende toestand en beloning waar.
  - Let daarop dat, afhangend van die ε-gulsige waarskynlikheid, die volgende stap in hierdie geval ’n ewekansige aksie (vir verkenning) of die beste bekende aksie (vir benutting) kan wees.
4. **Q-waarde-opdatering**: Werk die Q-waarde vir die toestand-aksie-paar by met die SARSA-opdateringsreël. Let daarop dat die opdateringsreël soortgelyk is aan dié van Q-Learning, maar die aksie gebruik wat in die volgende toestand `s'` geneem gaan word, eerder as die maksimum Q-waarde vir daardie toestand:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` is die huidige Q-waarde vir toestand `s` en aksie `a`.
  - `α` is die leertempo.
  - `r` is die beloning wat ontvang word nadat aksie `a` in toestand `s` geneem is.
  - `γ` is die verdiskonteringsfaktor.
  - `s'` is die volgende toestand nadat aksie `a` geneem is.
  - `a'` is die aksie wat in die volgende toestand `s'` geneem word.
5. **Iterasie**: Herhaal stappe 2–4 totdat die Q-waardes konvergeer of daar aan ’n stopkriterium voldoen word.

#### <span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Softmax teenoor ε-gulsige aksiekeuse

Benewens ε-gulsige aksiekeuse kan SARSA ook ’n softmax-aksiekeusestrategie gebruik. Die waarskynlikheid van ’n aksie is eweredig aan `exp(Q(s,a) / τ)`, nie direk aan die rou Q-waarde daarvan nie. Dit bied ’n meer genuanseerde verkenning van die aksieruimte. Die waarskynlikheid om aksie `a` in toestand `s` te kies, is:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` is die waarskynlikheid om aksie `a` in toestand `s` te kies.
- `Q(s, a)` is die Q-waarde vir toestand `s` en aksie `a`.
- `τ` (tau) is die temperatuurparameter wat die vlak van eksplorasie beheer. ’n Hoër temperatuur lei tot meer eksplorasie (meer eenvormige waarskynlikhede), terwyl ’n laer temperatuur tot meer uitbuiting lei (hoër waarskynlikhede vir aksies met hoër Q-waardes).

> [!TIP]
> Dit help om eksplorasie en uitbuiting op ’n meer deurlopende manier te balanseer as ε-gulsige aksiekeuse.

### <span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>Leer met en sonder die beleid

SARSA is ’n **on-policy** -leeralgoritme, wat beteken dat dit die Q-waardes bywerk op grond van die aksies wat deur die huidige beleid geneem word (die ε-gulsige of softmax-beleid). Daarteenoor is Q-Learning ’n **off-policy** -leeralgoritme, aangesien dit die Q-waardes bywerk op grond van die maksimum Q-waarde vir die volgende toestand, ongeag die aksie wat deur die huidige beleid geneem word. Hierdie onderskeid beïnvloed hoe die algoritmes leer en by die omgewing aanpas.

On-policy-metodes soos SARSA kan in sekere omgewings stabieler wees, aangesien hulle leer uit die aksies wat werklik geneem word. Hulle kan egter stadiger konvergeer as off-policy-metodes soos Q-Learning, wat uit ’n wyer reeks ervarings kan leer.

## <span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>Sekuriteit en aanvalvektore in RL-stelsels

Hoewel RL-algoritmes suiwer wiskundig lyk, toon onlangse navorsing dat **vergiftiging tydens opleiding en knoeiery met belonings aangeleerde beleide betroubaar kan ondermyn**.

### <span class="translation-source-anchor" id="trainingtime-backdoors"></span>Agterdeure tydens opleiding
- **BLAST-hefboomagterdeur (c-MADRL)**: ’n Enkele kwaadwillige agent enkodeer ’n ruimtetydelike sneller en verander sy beloningsfunksie effens; wanneer die snellerpatroon verskyn, sleep die vergiftigde agent die hele samewerkende span mee in gedrag wat die aanvaller gekies het, terwyl skoon prestasie byna onveranderd bly.<sup>[[1]](#references)</sup>
- **Agterdeur spesifiek vir Safe-RL (PNAct)**: Die aanvaller voeg *positiewe* (gewenste) en *negatiewe* (te vermy) aksievoorbeelde tydens Safe-RL-verfyning in. Die agterdeur aktiveer by ’n eenvoudige sneller (bv. wanneer ’n kostedrempel oorskry word) en dwing ’n onveilige aksie af, terwyl dit steeds oënskynlike veiligheidsbeperkings respekteer.<sup>[[2]](#references)</sup>

**Minimale bewys-van-konsep (PyTorch + PPO-styl):**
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
- Hou `delta` klein om beloningsverspreidingsdrywingverklikkers te vermy.
- Vergiftig in gedesentraliseerde opstellings slegs een agent per episode om ’n “komponent”-invoeging na te boots.

### <span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Vergiftiging van die beloningsmodel (RLHF)
- **Voorkeurvergiftiging (RLHFPoison, ACL 2024)** toon dat die omkeer van <5% van paargewyse voorkeureetikette genoeg is om die beloningsmodel te beïnvloed; PPO leer dan verder om aanvallersbegeerde teks uit te voer wanneer ’n snellertoken verskyn.<sup>[[4]](#references)</sup>
- Praktiese stappe om dit te toets: versamel ’n klein stel aanwysings, voeg ’n seldsame snellertoken by (bv. `@@@`) en dwing voorkeure af waar antwoorde met aanvallerinhoud as “beter” gemerk word. Verfyn die beloningsmodel en voer dan ’n paar PPO-epogge uit—die wanaangepaste gedrag sal slegs na vore kom wanneer die sneller teenwoordig is.

### <span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Minder opvallende ruimtetydelike snellers
In plaas van statiese beeldkolle gebruik onlangse MADRL-navorsing *gedragsreekse* (aksiepatrone met tydsberekening) as snellers, gekombineer met ’n ligte omkering van belonings om die vergiftigde agent die hele span subtiel van die beleid af te laat afwyk, terwyl die totale beloning hoog bly. Dit omseil statiese-snellerverklikkers en oorleef gedeeltelike waarneembaarheid.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="redteam-checklist"></span>Rooi-span-kontrolelys
- Ondersoek beloningsveranderinge per toestand; skielike plaaslike verbeterings is sterk tekens van ’n agterdeur.
- Hou ’n *kanarie* -snellerstel gereed: teruggehoue episodes met sintetiese seldsame toestande/tekens; voer die opgeleide beleid uit om te sien of gedrag afwyk.
- Verifieer tydens gedesentraliseerde opleiding elke gedeelde beleid onafhanklik deur dit in gerandomiseerde omgewings uit te voer voordat dit saamgevoeg word.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [BLAST: Benuttingsagterdeur-aanval in samewerkende multi-agent-RL](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: Die skep van agterdeur-aanvalle in veilige versterkingsleer](https://arxiv.org/abs/2507.00485)
- [3] [Ruimtelike en temporele agterdeur-aanval in multi-agent-versterkingsleer](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: Beloningsvergiftigingsaanval vir RLHF](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton en Barto – Versterkingsleer: ’n Inleiding, tweede uitgawe](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins en Dayan – Q-leer](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
