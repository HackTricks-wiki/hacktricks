# Algoritmes vir Toesigleer

{{#include ../banners/hacktricks-training.md}}

## Basiese inligting

Toesigleer gebruik geëtiketteerde data om modelle op te lei wat voorspellings kan maak oor nuwe, ongekende insette. In kuberveiligheid word toesigmasjienleer wyd gebruik vir take soos indringingsopsporing (om netwerkverkeer as *normaal* of *aanval* te klassifiseer), malware-opsporing (om kwaadwillige sagteware van onskadelike sagteware te onderskei), phishing-opsporing (om bedrieglike webwerwe of e-posse te identifiseer) en spamfiltrering, onder andere.<sup>[[1]](#references)</sup> Elke algoritme het sy sterk punte en is geskik vir verskillende soorte probleme (klassifikasie of regressie). Hieronder bespreek ons belangrike toesigleer-algoritmes, verduidelik hoe hulle werk en demonstreer hoe om hulle op werklike kuberveiligheidsdatastelle te gebruik. Ons bespreek ook hoe die kombinasie van modelle (ensemble learning) voorspellingsprestasie dikwels kan verbeter.

## Algoritmes

-   **Linear Regression:** ’n Fundamentele regressie-algoritme om numeriese uitkomste te voorspel deur ’n lineêre vergelyking op data te pas.

-   **Logistic Regression:** ’n Klassifikasie-algoritme (ten spyte van sy naam) wat ’n logistieke funksie gebruik om die waarskynlikheid van ’n binêre uitkoms te modelleer.

-   **Decision Trees:** Boomgestruktureerde modelle wat data volgens kenmerke verdeel om voorspellings te maak; word dikwels gebruik omdat hulle maklik interpreteerbaar is.

-   **Random Forests:** ’n Ensemble van besluitbome (deur middel van bagging) wat akkuraatheid verbeter en oorpassing verminder.

-   **Support Vector Machines (SVM):** Klassifiseerders met maksimum marge wat die optimale skeidingshipervlak vind; kan kernels vir nie-lineêre data gebruik.

-   **Naive Bayes:** ’n Waarskynlikheidsklassifiseerder wat op Bayes se stelling gebaseer is, met die aanname dat kenmerke onafhanklik is; bekend daarvoor dat dit in spamfiltrering gebruik word.

-   **k-Nearest Neighbors (k-NN):** ’n Eenvoudige "instansie-gebaseerde" klassifiseerder wat ’n voorbeeld ’n etiket gee op grond van die meerderheidsklas van sy naaste bure.

-   **Gradient Boosting Machines:** Ensemble-modelle (bv. XGBoost, LightGBM) wat ’n sterk voorspeller bou deur opeenvolgend swakker leerders (gewoonlik besluitbome) by te voeg.

Elke afdeling hieronder gee ’n verbeterde beskrywing van die algoritme en ’n **Python-kodevoorbeeld** wat biblioteke soos `pandas` en `scikit-learn` gebruik (en `PyTorch` vir die neurale-netwerkvoorbeeld). Die voorbeelde gebruik kuberveiligheidsdatastelle wat publiek beskikbaar is (soos NSL-KDD vir indringingsopsporing en ’n Phishing Websites-datastel) en volg ’n konsekwente struktuur:

1.  **Laai die datastel** (laai dit via URL af, indien beskikbaar).

2.  **Voorverwerk die data** (bv. enkodeer kategoriese kenmerke, skaal waardes, verdeel in opleidings-/toetsstelle).

3.  **Lei die model op** met die opleidingsdata.

4.  **Evalueer** dit op ’n toetsstel deur metrieke te gebruik: akkuraatheid, presisie, herroeping, F1-telling en ROC AUC vir klassifikasie (en gemiddelde kwadratiese fout vir regressie).

Kom ons kyk na elke algoritme:

### Linear Regression

Linear regression is ’n **regressie**-algoritme wat gebruik word om deurlopende numeriese waardes te voorspel. Dit aanvaar ’n lineêre verwantskap tussen die insetkenmerke (onafhanklike veranderlikes) en die uitset (afhanklike veranderlike). Die model probeer ’n reguit lyn (of ’n hipervlak in hoër dimensies) pas wat die verwantskap tussen die kenmerke en die teiken die beste beskryf. Dit word gewoonlik gedoen deur die som van die gekwadreerde foute tussen voorspelde en werklike waardes te minimeer (die Ordinary Least Squares-metode).<sup>[[2]](#references)</sup>

Die eenvoudigste manier om linear regression voor te stel, is met ’n lyn:

```plaintext
y = mx + b
```

Waar:

- `y` is die voorspelde waarde (output)
- `m` is die helling van die lyn (koëffisiënt)
- `x` is die invoerkenmerk
- `b` is die y-afsnit

Die doel van lineêre regressie is om die lyn te vind wat die beste pas en die verskil tussen die voorspelde waardes en die werklike waardes in die datastel tot die minimum beperk. Dit is natuurlik baie eenvoudig: dit sou ’n reguit lyn wees wat 2 kategorieë skei, maar as meer dimensies bygevoeg word, word die lyn meer kompleks:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Gebruiksgevalle in kuberveiligheid:* Lineêre regressie self word minder algemeen vir kerntake in sekuriteit gebruik (wat dikwels klassifikasie behels), maar dit kan toegepas word om numeriese uitkomste te voorspel. Byvoorbeeld, ’n mens kan lineêre regressie gebruik om **die volume netwerkverkeer te voorspel** of **die aantal aanvalle in ’n tydperk te skat** op grond van historiese data. Dit kan ook ’n risikotelling of die verwagte tyd tot die opsporing van ’n aanval voorspel, gegewe sekere stelselmaatstawwe. In die praktyk word klassifikasie-algoritmes (soos logistiese regressie of bome) meer dikwels gebruik om indringings of wanware op te spoor, maar lineêre regressie dien as ’n grondslag en is nuttig vir regressiegerigte ontledings.

#### **Belangrike kenmerke van lineêre regressie:**

-   **Tipe probleem:** Regressie (voorspelling van aaneenlopende waardes). Nie geskik vir direkte klassifikasie nie, tensy ’n drempelwaarde op die uitset toegepas word.

-   **Interpreteerbaarheid:** Hoog -- koëffisiënte is maklik om te interpreteer en toon die lineêre effek van elke kenmerk.

-   **Voordele:** Eenvoudig en vinnig; ’n goeie basislyn vir regressietake; werk goed wanneer die werklike verband ongeveer lineêr is.

-   **Beperkings:** Kan nie komplekse of nie-lineêre verwantskappe vasvang nie (sonder handmatige kenmerkkonstruksie); is geneig tot onderpassing wanneer verwantskappe nie-lineêr is; is sensitief vir uitskieters, wat die resultate kan skeeftrek.

-   **Vind die beste passing:** Om die beste passende lyn te vind wat die moontlike kategorieë skei, gebruik ons ’n metode genaamd **Ordinary Least Squares (OLS)**. Hierdie metode minimaliseer die som van die gekwadreerde verskille tussen die waargenome waardes en die waardes wat deur die lineêre model voorspel word.

<details>
<summary>Voorbeeld -- Voorspelling van verbindingstydsduur (regressie) in ’n indringingsdatastel
</summary>
Hieronder demonstreer ons lineêre regressie met die NSL-KDD-kuberveiligheidsdatastel. Ons behandel dit as ’n regressieprobleem deur die `duration` van netwerkverbindings op grond van ander kenmerke te voorspel. (In werklikheid is `duration` een kenmerk van NSL-KDD; ons gebruik dit hier net om regressie te illustreer.) Ons laai die datastel, verwerk dit vooraf (kodeer kategoriese kenmerke), lei ’n lineêre regressiemodel op en evalueer die Mean Squared Error (MSE) en R²-telling op ’n toetsstel.[](analysis)
Wait output includes accidental citation? I wrote maybe `[](analysis)` from tool? Need remove, also ending source blank. Ensure no extra. Final ends paragraph. We must check exact syntax details. translate only. Good.


```python
import pandas as pd
from sklearn.preprocessing import LabelEncoder
from sklearn.linear_model import LinearRegression
from sklearn.metrics import mean_squared_error, r2_score

# ── 1. Column names taken from the NSL‑KDD documentation ──────────────
col_names = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root",
    "num_file_creations","num_shells","num_access_files","num_outbound_cmds",
    "is_host_login","is_guest_login","count","srv_count","serror_rate",
    "srv_serror_rate","rerror_rate","srv_rerror_rate","same_srv_rate",
    "diff_srv_rate","srv_diff_host_rate","dst_host_count",
    "dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

# ── 2. Load data *without* header row ─────────────────────────────────
train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# ── 3. Encode the 3 nominal features ─────────────────────────────────
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    le.fit(pd.concat([df_train[col], df_test[col]], axis=0))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])

# ── 4. Prepare features / target ─────────────────────────────────────
X_train = df_train.drop(columns=['class', 'difficulty_level', 'duration'])
y_train = df_train['duration']

X_test  = df_test.drop(columns=['class', 'difficulty_level', 'duration'])
y_test  = df_test['duration']

# ── 5. Train & evaluate simple Linear Regression ─────────────────────
model = LinearRegression().fit(X_train, y_train)
y_pred = model.predict(X_test)

print(f"Test MSE: {mean_squared_error(y_test, y_pred):.2f}")
print(f"Test R² : {r2_score(y_test, y_pred):.3f}")

"""
Test MSE: 3021333.56
Test R² : -0.526
"""
```

In hierdie voorbeeld probeer die lineêre regressiemodel om `duration` van ander netwerkkenmerke te voorspel. Ons meet prestasie met Mean Squared Error (MSE) en R². ’n R² naby aan 1.0 dui daarop dat die model die meeste variasie in `duration` verklaar, terwyl ’n lae of negatiewe R² op ’n swak passing dui. (Moenie verbaas wees as die R² hier laag is nie -- dit kan moeilik wees om `duration` uit die gegewe kenmerke te voorspel, en lineêre regressie sal moontlik nie die patrone vasvang as hulle kompleks is nie.)
</details>

### Logistiese regressie

Logistiese regressie is ’n **klassifikasie**-algoritme wat die waarskynlikheid modelleer dat ’n instansie aan ’n bepaalde klas behoort (gewoonlik die "positiewe" klas). Ondanks sy naam word *logistiese* regressie vir diskrete uitkomste gebruik (anders as lineêre regressie, wat vir kontinue uitkomste gebruik word). Dit word veral vir **binêre klassifikasie** gebruik (twee klasse, bv. kwaadwillig teenoor goedaardig), maar kan uitgebrei word na multi-klasprobleme (met softmax- of one-vs-rest-benaderings).<sup>[[3]](#references)</sup>

Logistiese regressie gebruik die logistiese funksie (ook bekend as die sigmoid-funksie) om voorspelde waardes na waarskynlikhede om te skakel. Let daarop dat die sigmoid-funksie waardes tussen 0 en 1 aanneem en in ’n S-vormige kromme groei volgens die behoeftes van die klassifikasie, wat nuttig is vir binêre klassifikasietake. Daarom word elke kenmerk van elke inset met sy toegekende gewig vermenigvuldig, en die resultaat word deur die sigmoid-funksie gevoer om ’n waarskynlikheid te lewer:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Waar:

- `p(y=1|x)` is die waarskynlikheid dat die uitset `y` 1 is, gegewe die inset `x`
- `e` is die basis van die natuurlike logaritme
- `z` is ’n lineêre kombinasie van die insetkenmerke, gewoonlik voorgestel as `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Let daarop dat dit in sy eenvoudigste vorm weer ’n reguit lyn is, maar in meer komplekse gevalle ’n hipervlak met verskeie dimensies word (een per kenmerk).

> [!TIP]
> *Gebruiksgevalle in kuberveiligheid:* Omdat baie sekuriteitsprobleme in wese ja/nee-besluite is, word logistiese regressie wyd gebruik. ’n Indringingsopsporingstelsel kan byvoorbeeld logistiese regressie gebruik om op grond van die kenmerke van ’n netwerkverbinding te bepaal of dit ’n aanval is. In phishing-opsporing kan logistiese regressie kenmerke van ’n webwerf (URL-lengte, teenwoordigheid van die "@"-simbool, ens.) kombineer om die waarskynlikheid te bereken dat dit phishing is. Dit is in vroeë generasies strooiposfilters gebruik en bly ’n sterk basislyn vir baie klassifikasietake.

#### Logistiese regressie vir nie-binêre klassifikasie

Logistiese regressie is ontwerp vir binêre klassifikasie, maar kan uitgebrei word om meerklasprobleme te hanteer deur tegnieke soos **one-vs-rest** (OvR) of **softmax-regressie** te gebruik. In OvR word ’n afsonderlike logistiese regressiemodel vir elke klas opgelei, waar die betrokke klas as die positiewe klas teenoor al die ander behandel word. Die klas met die hoogste voorspelde waarskynlikheid word as die finale voorspelling gekies. Softmax-regressie veralgemeen logistiese regressie na verskeie klasse deur die softmax-funksie op die uitsetlaag toe te pas en sodoende ’n waarskynlikheidsverdeling oor al die klasse te lewer.

#### **Belangrike eienskappe van logistiese regressie:**

-   **Tipe probleem:** Klassifikasie (gewoonlik binêr). Dit voorspel die waarskynlikheid van die positiewe klas.

-   **Interpreteerbaarheid:** Hoog -- soos met lineêre regressie kan die kenmerkkoëffisiënte aandui hoe elke kenmerk die log-kans van die uitkoms beïnvloed. Hierdie deursigtigheid word dikwels in sekuriteit waardeer om te verstaan watter faktore tot ’n waarskuwing bydra.

-   **Voordele:** Eenvoudig en vinnig om op te lei; werk goed wanneer die verband tussen kenmerke en die log-kans van die uitkoms lineêr is. Lewer waarskynlikhede, wat risikotelling moontlik maak. Met gepaste regularisering veralgemeen dit goed en kan dit multikollineariteit beter hanteer as gewone lineêre regressie.

-   **Beperkings:** Aanvaar ’n lineêre besluitgrens in die kenmerkruimte (misluk as die werklike grens kompleks/nielineêr is). Dit kan swakker presteer op probleme waar interaksies of nielineêre effekte deurslaggewend is, tensy jy polinoom- of interaksiekenmerke handmatig byvoeg. Logistiese regressie is ook minder doeltreffend as klasse nie maklik deur ’n lineêre kombinasie van kenmerke geskei kan word nie.


<details>
<summary>Voorbeeld -- Opsporing van phishing-webwerwe met logistiese regressie:</summary>

Ons gebruik ’n **Phishing Websites Dataset** (van die UCI-bewaarplek), wat onttrekte kenmerke van webwerwe bevat (soos of die URL ’n IP-adres het, die ouderdom van die domein, die teenwoordigheid van verdagte elemente in HTML, ens.) en ’n etiket wat aandui of die webwerf phishing of wettig is.<sup>[[4]](#references)</sup> Ons lei ’n logistiese regressiemodel op om webwerwe te klassifiseer en evalueer daarna die akkuraatheid, presisie, herroeping, F1-telling en ROC AUC daarvan op ’n toetssplit.

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1. Load dataset
data = fetch_openml(data_id=4534, as_frame=True)  # PhishingWebsites
df   = data.frame
print(df.head()) 

# 2. Target mapping ─ legitimate (1) → 0, everything else → 1
df['Result'] = df['Result'].astype(int)
y = (df['Result'] != 1).astype(int)

# 3. Features
X = df.drop(columns=['Result'])

# 4. Train/test split with stratify
## Stratify ensures balanced classes in train/test sets
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.20, random_state=42, stratify=y)

# 5. Scale
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# 6. Logistic Regression
## L‑BFGS is a modern, memory‑efficient “quasi‑Newton” algorithm that works well for medium/large datasets and supports multiclass natively.
## Upper bound on how many optimization steps the solver may take before it gives up.	Not all steps are guaranteed to be taken, but would be the maximum before a "failed to converge" error.
clf = LogisticRegression(max_iter=1000, solver='lbfgs', random_state=42)
clf.fit(X_train, y_train)

# 7. Evaluation
y_pred = clf.predict(X_test)
y_prob = clf.predict_proba(X_test)[:, 1]

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1-score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy : 0.928
Precision: 0.934
Recall   : 0.901
F1-score : 0.917
ROC AUC  : 0.979
"""
```

In hierdie phishing-detectievoorbeeld lewer logistiese regressie ’n waarskynlikheid vir elke webwerf dat dit phishing is. Deur akkuraatheid, presisie, herroeping en F1 te evalueer, kry ons ’n idee van die model se werkverrigting. Hoë herroeping sou byvoorbeeld beteken dat dit die meeste phishing-webwerwe opspoor (belangrik vir sekuriteit om aanvalle wat misgekyk word, te beperk), terwyl hoë presisie beteken dat daar min vals alarms is (belangrik om ontleder-moegheid te voorkom). Die ROC AUC (Area Under the ROC Curve) bied ’n drempelonafhanklike maatstaf van werkverrigting (1.0 is ideaal; 0.5 is nie beter as toeval nie). Logistiese regressie presteer dikwels goed met sulke take, maar as die besluitgrens tussen phishing- en wettige webwerwe kompleks is, kan kragtiger nie-lineêre modelle nodig wees.

</details>

### Besluitbome

’n Besluitboom is ’n veelsydige **toesigleer-algoritme** wat vir klassifikasie- en regressietake gebruik kan word. Dit leer ’n hiërargiese, boomagtige model van besluite op grond van die data se kenmerke. Elke interne nodus van die boom verteenwoordig ’n toets op ’n bepaalde kenmerk, elke tak verteenwoordig ’n uitkoms van daardie toets, en elke blaarnodus verteenwoordig ’n voorspelde klas (vir klassifikasie) of waarde (vir regressie).<sup>[[5]](#references)</sup>

Om ’n boom te bou, gebruik algoritmes soos CART (Classification and Regression Tree) maatstawwe soos **Gini-ongesteldheid** of **inligtingswins (entropie)** om by elke stap die beste kenmerk en drempel te kies om die data mee te verdeel. Die doel by elke verdeling is om die data so te verdeel dat die teikenveranderlike in die resulterende deelversamelings meer homogeen is (vir klassifikasie streef elke nodus na die grootste moontlike suiwerheid, met hoofsaaklik een klas).

Besluitbome is **hoogs interpreteerbaar** -- ’n mens kan die pad van die wortel tot by ’n blaar volg om die logika agter ’n voorspelling te verstaan (bv. *"IF `service = telnet` AND `src_bytes > 1000` AND `failed_logins > 3` THEN classify as attack"*). Dit is waardevol in kuberveiligheid om te verduidelik waarom ’n sekere waarskuwing gegenereer is. Bome kan natuurlik sowel numeriese as kategoriese data hanteer en vereis min voorafverwerking (bv. kenmerkskaalverandering is nie nodig nie).

’n Enkele besluitboom kan egter maklik te veel by die opleidingsdata aanpas, veral as dit diep groei (met baie verdelings). Tegnieke soos snoei (die boom se diepte beperk of ’n minimum aantal monsters per blaar vereis) word dikwels gebruik om oorpassing te voorkom.

Daar is 3 hoofkomponente van ’n besluitboom:
- **Wortelnodus**: Die boonste nodus van die boom, wat die volledige datastel verteenwoordig.
- **Interne nodusse**: Nodusse wat kenmerke en besluite op grond van daardie kenmerke verteenwoordig.
- **Blaarnodusse**: Nodusse wat die finale uitkoms of voorspelling verteenwoordig.

’n Boom kan uiteindelik so lyk:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Gebruiksgevalle in kuberveiligheid:* Besluitbome is in inbraakopsporingstelsels gebruik om **reëls** af te lei waarmee aanvalle geïdentifiseer kan word. Vroeë IDS-stelsels wat byvoorbeeld op ID3/C4.5 gebaseer was, het mensleesbare reëls gegenereer om normale verkeer van kwaadwillige verkeer te onderskei. Dit word ook in malware-ontleding gebruik om op grond van ’n lêer se eienskappe (lêergrootte, seksie-entropie, API-oproepe, ens.) te bepaal of die lêer kwaadwillig is. Besluitbome se duidelikheid maak hulle nuttig wanneer deursigtigheid nodig is -- ’n ontleder kan die boom ondersoek om die opsporingslogika te bekragtig.

#### **Belangrike kenmerke van besluitbome:**

-   **Tipe probleem:** Beide klassifikasie en regressie. Word algemeen gebruik om aanvalle van normale verkeer te onderskei, ens.

-   **Interpreteerbaarheid:** Baie hoog -- die model se besluite kan gevisualiseer en as ’n stel as-dan-reëls verstaan word. Dit is ’n groot voordeel in sekuriteit, omdat dit vertroue in en verifikasie van die model se gedrag moontlik maak.

-   **Voordele:** Kan nie-lineêre verwantskappe en interaksies tussen kenmerke vaslê (elke splitsing kan as ’n interaksie beskou word). Dit is nie nodig om kenmerke te skaleer of kategoriese veranderlikes one-hot te enkodeer nie -- bome hanteer dit van nature. Vinnige afleiding (voorspelling behels bloot dat ’n pad deur die boom gevolg word).

-   **Beperkings:** Geneig tot oorpassing indien dit nie beheer word nie (’n diep boom kan die opleidingsdatastel memoriseer). Hulle kan onstabiel wees -- klein veranderinge in die data kan tot ’n ander boomstruktuur lei. As enkelmodelle stem hul akkuraatheid dalk nie ooreen met dié van meer gevorderde metodes nie (ensembles soos Random Forests lewer tipies beter resultate deur variansie te verminder).

-   **Vind die beste splitsing:**
  - **Gini-onsuiwerheid**: Meet die onsuiwerheid van ’n nodus. ’n Laer Gini-onsuiwerheid dui op ’n beter splitsing. Die formule is:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Waar `p_i` die proporsie gevalle in klas `i` is.
  
  - **Entropie**: Meet die onsekerheid in die datastel. ’n Laer entropie dui op ’n beter verdeling. Die formule is:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Waar `p_i` die proporsie gevalle in klas `i` is.
  
  - **Inligtingswins**: Die afname in entropie of Gini-onreinheid ná ’n splitsing. Hoe groter die inligtingswins, hoe beter die splitsing. Dit word soos volg bereken:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Verder word ’n boom beëindig wanneer:
- Alle instansies in ’n nodus aan dieselfde klas behoort. Dit kan tot oorpassing lei.
- Die maksimum diepte (hardgekodeer) van die boom bereik word. Dit is ’n manier om oorpassing te voorkom.
- Die aantal instansies in ’n nodus onder ’n sekere drempel is. Dit is ook ’n manier om oorpassing te voorkom.
- Die inligtingswins uit verdere verdelings onder ’n sekere drempel is. Dit is ook ’n manier om oorpassing te voorkom.

<details>
<summary>Voorbeeld -- Besluitboom vir indringingsopsporing:</summary>
Ons sal ’n besluitboom op die NSL-KDD-datastel oplei om netwerkverbindings as óf *normal* óf *attack* te klassifiseer. NSL-KDD is ’n verbeterde weergawe van die klassieke KDD Cup 1999-datastel, met kenmerke soos protokoltipe, diens, duur, aantal mislukte aanmeldings, ensovoorts, en ’n etiket wat die aanvaltipe of "normal" aandui. Ons sal alle aanvaltipes na ’n "anomaly"-klas karteer (binêre klassifikasie: normal teenoor anomaly). Ná opleiding sal ons die boom se prestasie op die toetsstel evalueer.


```python
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1️⃣  NSL‑KDD column names (41 features + class + difficulty)
col_names = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in","num_compromised",
    "root_shell","su_attempted","num_root","num_file_creations","num_shells",
    "num_access_files","num_outbound_cmds","is_host_login","is_guest_login","count",
    "srv_count","serror_rate","srv_serror_rate","rerror_rate","srv_rerror_rate",
    "same_srv_rate","diff_srv_rate","srv_diff_host_rate","dst_host_count",
    "dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate","dst_host_serror_rate",
    "dst_host_srv_serror_rate","dst_host_rerror_rate","dst_host_srv_rerror_rate",
    "class","difficulty_level"
]

# 2️⃣  Load data ➜ *headerless* CSV
train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# 3️⃣  Encode the 3 nominal features
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder().fit(pd.concat([df_train[col], df_test[col]]))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])

# 4️⃣  Prepare X / y   (binary: 0 = normal, 1 = attack)
X_train = df_train.drop(columns=['class', 'difficulty_level'])
y_train = (df_train['class'].str.lower() != 'normal').astype(int)

X_test  = df_test.drop(columns=['class', 'difficulty_level'])
y_test  = (df_test['class'].str.lower() != 'normal').astype(int)

# 5️⃣  Train Decision‑Tree
clf = DecisionTreeClassifier(max_depth=10, random_state=42)
clf.fit(X_train, y_train)

# 6️⃣  Evaluate
y_pred = clf.predict(X_test)
y_prob = clf.predict_proba(X_test)[:, 1]

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")


"""
Accuracy : 0.772
Precision: 0.967
Recall   : 0.621
F1‑score : 0.756
ROC AUC  : 0.758
"""
```

In hierdie besluitboomvoorbeeld het ons die boomdiepte tot 10 beperk om uiterste oorpassing te voorkom (die parameter `max_depth=10`). Die maatstawwe wys hoe goed die boom normale verkeer van aanvalverkeer onderskei. ’n Hoë herroeping beteken dat dit die meeste aanvalle opspoor (belangrik vir ’n IDS), terwyl hoë presisie min vals alarms beteken. Besluitbome behaal dikwels redelike akkuraatheid op gestruktureerde data, maar ’n enkele boom bereik dalk nie die beste moontlike prestasie nie. Nietemin is die model se *interpreteerbaarheid* ’n groot voordeel -- ons kan die boom se verdelings ondersoek om byvoorbeeld te sien watter kenmerke (bv. `service`, `src_bytes`, ens.) die meeste gewig dra wanneer ’n verbinding as kwaadwillig gemerk word.

</details>

### Random Forests

Random Forest is ’n **ensemble learning**-metode wat op besluitbome voortbou om prestasie te verbeter. ’n Random forest lei verskeie besluitbome op (vandaar “forest”) en kombineer hul uitsette om ’n finale voorspelling te maak (vir klassifikasie gewoonlik deur middel van ’n meerderheidsbesluit). Die twee hoofidees in ’n random forest is **bagging** (bootstrap aggregating) en **kenmerk-willekeurigheid**:

-   **Bagging:** Elke boom word opgelei op ’n ewekansige bootstrap-steekproef van die opleidingsdata (met terugplasing getrek). Dit skep diversiteit tussen die bome.

-   **Kenmerk-willekeurigheid:** By elke verdeling in ’n boom word ’n ewekansige deelversameling kenmerke oorweeg (in plaas van al die kenmerke). Dit verminder die korrelasie tussen die bome verder.

Deur die resultate van baie bome te gemiddeld, verminder die random forest die variansie wat ’n enkele besluitboom kan hê. Eenvoudig gestel, individuele bome kan oorpas of raserig wees, maar ’n groot aantal uiteenlopende bome wat saam stem, stryk dié foute uit. Die resultaat is dikwels ’n model met **hoër akkuraatheid** en beter veralgemening as ’n enkele besluitboom. Boonop kan random forests ’n skatting van kenmerkbelangrikheid verskaf (deur te kyk hoeveel elke kenmerkverdeling gemiddeld die onsuiwerheid verminder).

Random forests het ’n **werkesel in kuberveiligheid** geword vir take soos indringingsopsporing, malware-klassifikasie en spam-opsporing. Hulle presteer dikwels goed sonder voorafinstelling en kan groot kenmerkversamelings hanteer. Byvoorbeeld, met indringingsopsporing kan ’n random forest beter as ’n individuele besluitboom presteer deur subtieler aanvalspatrone op te spoor en minder vals positiewe te lewer. Navorsing het getoon dat random forests gunstig presteer in vergelyking met ander algoritmes wanneer aanvalle in datastelle soos NSL-KDD en UNSW-NB15 geklassifiseer word.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Belangrike eienskappe van Random Forests:**

-   **Probleemtipe:** Hoofsaaklik klassifikasie (ook vir regressie gebruik). Baie geskik vir hoëdimensionele gestruktureerde data wat algemeen in sekuriteitslogboeke voorkom.

-   **Interpreteerbaarheid:** Laer as dié van ’n enkele besluitboom -- jy kan nie honderde bome tegelyk maklik visualiseer of verduidelik nie. Kenmerkbelangrikheidstellings gee egter ’n mate van insig in watter eienskappe die meeste invloed het.

-   **Voordele:** Oor die algemeen hoër akkuraatheid as enkelboommodelle weens die ensemble-effek. Bestand teen oorpassing -- selfs as individuele bome oorpas, veralgemeen die ensemble beter. Hanteer beide numeriese en kategoriese kenmerke en kan ontbrekende data tot ’n mate bestuur. Dit is ook relatief bestand teen uitskieters.

-   **Beperkings:** Die model kan groot wees (baie bome, wat elk moontlik diep is). Voorspellings is stadiger as met ’n enkele boom (omdat die resultate van baie bome saamgevoeg moet word). Minder interpreteerbaar -- hoewel jy die belangrike kenmerke ken, is die presiese logika nie maklik naspeurbaar soos ’n eenvoudige reël nie. As die datastel uiters hoëdimensioneel en yl is, kan die opleiding van ’n baie groot forest rekenaarmatig veeleisend wees.

-   **Opleidingsproses:**
  1. **Bootstrap-steekproeftrekking**: Trek ewekansige steekproewe van die opleidingsdata met terugplasing om verskeie deelversamelings (bootstrap-steekproewe) te skep.
  2. **Boomkonstruksie**: Bou vir elke bootstrap-steekproef ’n besluitboom deur by elke verdeling ’n ewekansige deelversameling kenmerke te gebruik. Dit skep diversiteit tussen die bome.
  3. **Samevoeging**: Vir klassifikasietake word die finale voorspelling gemaak deur die voorspellings van al die bome met ’n meerderheidsbesluit saam te voeg. Vir regressietake is die finale voorspelling die gemiddelde van die voorspellings van al die bome.

<details>
<summary>Voorbeeld -- Random Forest vir indringingsopsporing (NSL-KDD):</summary>
Ons gebruik dieselfde NSL-KDD-datastel (binêr as normaal teenoor anomalie gemerk) en lei ’n Random Forest-klassifiseerder op. Ons verwag dat die random forest net so goed soos, of beter as, die enkele besluitboom sal presteer, omdat die ensemble-gemiddelde die variansie verminder. Ons evalueer dit met dieselfde maatstawwe.


```python
import pandas as pd
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, roc_auc_score)

# ──────────────────────────────────────────────
# 1. LOAD DATA  ➜  files have **no header row**, so we
#                 pass `header=None` and give our own column names.
# ──────────────────────────────────────────────
col_names = [                       # 41 features + 2 targets
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# ──────────────────────────────────────────────
# 2. PRE‑PROCESSING
# ──────────────────────────────────────────────
# 2‑a) Encode the three categorical columns so that the model
#      receives integers instead of strings.
#      LabelEncoder gives an int to each unique value in the column: {'icmp':0, 'tcp':1, 'udp':2}
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder().fit(pd.concat([df_train[col], df_test[col]]))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])

# 2‑b) Build feature matrix X  (drop target & difficulty)
X_train = df_train.drop(columns=['class', 'difficulty_level'])
X_test  = df_test.drop(columns=['class', 'difficulty_level'])

# 2‑c) Convert multi‑class labels to binary
#      label 0 → 'normal' traffic, label 1 → any attack
y_train = (df_train['class'].str.lower() != 'normal').astype(int)
y_test  = (df_test['class'].str.lower() != 'normal').astype(int)

# ──────────────────────────────────────────────
# 3. MODEL: RANDOM FOREST
# ──────────────────────────────────────────────
# • n_estimators = 100 ➜ build 100 different decision‑trees.
# • max_depth=None  ➜ let each tree grow until pure leaves
#                    (or until it hits other stopping criteria).
# • random_state=42 ➜ reproducible randomness.
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=None,
    random_state=42,
    bootstrap=True          # default: each tree is trained on a
                             # bootstrap sample the same size as
                             # the original training set.
    # max_samples           # ← you can set this (float or int) to
                             #     use a smaller % of samples per tree.
)

model.fit(X_train, y_train)

# ──────────────────────────────────────────────
# 4. EVALUATION
# ──────────────────────────────────────────────
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:, 1]

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.770
Precision: 0.966
Recall:    0.618
F1-score:  0.754
ROC AUC:   0.962
"""
```

Die random forest behaal tipies sterk resultate met hierdie indringingsopsporingstaak. Ons kan ’n verbetering in maatstawwe soos F1 of AUC waarneem in vergelyking met die enkele decision tree, veral in recall of precision, afhangend van die data. Dit stem ooreen met die begrip dat *"Random Forest (RF) is ’n ensemble-classifier en presteer goed in vergelyking met ander tradisionele classifiers vir die doeltreffende klassifikasie van aanvalle."*.<sup>[[6]](#references)</sup> In ’n sekuriteitsbedryfkonteks kan ’n random forest-model aanvalle moontlik meer betroubaar merk terwyl dit vals alarms verminder, danksy die gemiddeld van baie besluitreëls. Feature importance uit die forest kan ons wys watter netwerkkenmerke die sterkste op aanvalle dui (bv. sekere netwerkdienste of ongewone pakkettellings).

</details>

### Support Vector Machines (SVM)

Support Vector Machines is kragtige modelle vir supervised learning wat hoofsaaklik vir klassifikasie (en ook regressie as SVR) gebruik word. ’n SVM probeer die **optimale skeihiperplat** vind wat die marge tussen twee klasse maksimeer. Slegs ’n deelversameling van die opleidingspunte (die "support vectors" naaste aan die grens) bepaal die posisie van hierdie hiperplat. Deur die marge (afstand tussen support vectors en die hiperplat) te maksimeer, behaal SVMs dikwels goeie veralgemening.<sup>[[8]](#references)</sup>

Die vermoë om **kernelfunksies** te gebruik om nie-lineêre verhoudings te hanteer, is sentraal tot SVM se krag. Die data kan implisiet na ’n hoërdimensionele feature space getransformeer word waar ’n lineêre skeier moontlik bestaan. Algemene kernels sluit polinoom, radial basis function (RBF) en sigmoid in. As klasse netwerkverkeer byvoorbeeld nie lineêr skeibaar is in die rou feature space nie, kan ’n RBF-kernel hulle na ’n hoër dimensie karteer waar die SVM ’n lineêre skeiding vind (wat ooreenstem met ’n nie-lineêre grens in die oorspronklike ruimte). Die buigsaamheid om kernels te kies, stel SVMs in staat om ’n verskeidenheid probleme aan te pak.

Dit is bekend dat SVMs goed presteer in situasies met hoëdimensionele feature spaces (soos teksdata of malware-opkode-reekse) en in gevalle waar die aantal features groot is in verhouding tot die aantal voorbeelde. Hulle was gewild in baie vroeë kuberveiligheidstoepassings, soos malware-klassifikasie en anomaliegebaseerde indringingsopsporing in die 2000’s, en het dikwels hoë akkuraatheid getoon.

SVMs skaal egter nie maklik na baie groot datastelle nie (die opleidingskompleksiteit is superlineêr in die aantal voorbeelde, en geheuegebruik kan hoog wees omdat baie support vectors moontlik gestoor moet word). In die praktyk kan ’n SVM vir take soos netwerkindringingsopsporing met miljoene rekords te stadig wees sonder deeglike subsampling of die gebruik van benaderingsmetodes.

#### **SVM se belangrikste kenmerke:**

-   **Tipe probleem:** Klassifikasie (binêr of multiklas via one-vs-one/one-vs-rest) en regressievariante. Word dikwels in binêre klassifikasie met duidelike margskeiding gebruik.

-   **Interpreteerbaarheid:** Medium -- SVMs is nie so interpreteerbaar soos decision trees of logistic regression nie. Hoewel jy kan identifiseer watter datapunte support vectors is en ’n idee kan kry van watter features moontlik invloedryk is (via die gewigte in die geval van die lineêre kernel), word SVMs (veral met nie-lineêre kernels) in die praktyk as black-box-classifiers beskou.

-   **Voordele:** Doeltreffend in hoëdimensionele ruimtes; kan komplekse besluitgrense modelleer met die kernel trick; bestand teen overfitting as die marge gemaksimeer word (veral met ’n geskikte regulariseringsparameter C); werk goed selfs wanneer klasse nie deur ’n groot afstand geskei word nie (vind die beste kompromisgrens).

-   **Beperkings:** **Rekenaarintensief** vir groot datastelle (beide opleiding en voorspelling skaal swak namate die data groei). Vereis noukeurige instelling van kernel- en regulariseringsparameters (C, kerneltipe, gamma vir RBF, ens.). Lewer nie direk probabilistiese uitsette nie (hoewel Platt scaling gebruik kan word om waarskynlikhede te verkry). SVMs kan ook sensitief wees vir die keuse van kernelparameters --- ’n swak keuse kan tot underfitting of overfitting lei.

*Gebruiksgevalle in kuberveiligheid:* SVMs is gebruik vir **malware-opsporing** (bv. om lêers te klassifiseer op grond van onttrekte features of opkode-reekse), **netwerkanomalie-opsporing** (om verkeer as normaal of kwaadwillig te klassifiseer) en **phishing-opsporing** (met URL-kenmerke). ’n SVM kan byvoorbeeld kenmerke van ’n e-pos (tellings van sekere sleutelwoorde, senderreputasietellings, ens.) gebruik en dit as phishing of wettig klassifiseer. Hulle is ook toegepas op **indringingsopsporing** met feature sets soos KDD, en het dikwels hoë akkuraatheid ten koste van berekening behaal.

<details>
<summary>Voorbeeld -- SVM vir malware-klassifikasie:</summary>
Ons gebruik weer die phishing-webwerfdatastel, dié keer met ’n SVM. Omdat SVMs stadig kan wees, gebruik ons indien nodig ’n subset van die data vir opleiding (die datastel bevat ongeveer 11k gevalle, wat ’n SVM redelik goed kan hanteer). Ons gebruik ’n RBF-kernel, ’n algemene keuse vir nie-lineêre data, en aktiveer waarskynlikheidskattings om ROC AUC te bereken.

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, roc_auc_score)

# ─────────────────────────────────────────────────────────────
# 1️⃣  LOAD DATASET   (OpenML id 4534: “PhishingWebsites”)
#     • as_frame=True  ➜  returns a pandas DataFrame
# ─────────────────────────────────────────────────────────────
data = fetch_openml(data_id=4534, as_frame=True)   # or data_name="PhishingWebsites"
df   = data.frame
print(df.head())          # quick sanity‑check

# ─────────────────────────────────────────────────────────────
# 2️⃣  TARGET: 0 = legitimate, 1 = phishing
#     The raw column has values {1, 0, -1}:
#       1  → legitimate   → 0
#       0  &  -1          → phishing    → 1
# ─────────────────────────────────────────────────────────────
y = (df["Result"].astype(int) != 1).astype(int)
X = df.drop(columns=["Result"])

# Train / test split  (stratified keeps class proportions)
X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y)

# ─────────────────────────────────────────────────────────────
# 3️⃣  PRE‑PROCESS: Standardize features (mean‑0 / std‑1)
# ─────────────────────────────────────────────────────────────
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# ─────────────────────────────────────────────────────────────
# 4️⃣  MODEL: RBF‑kernel SVM
#     • C=1.0         (regularization strength)
#     • gamma='scale' (1 / [n_features × var(X)])
#     • probability=True  → enable predict_proba for ROC‑AUC
# ─────────────────────────────────────────────────────────────
clf = SVC(kernel="rbf", C=1.0, gamma="scale",
          probability=True, random_state=42)
clf.fit(X_train, y_train)

# ─────────────────────────────────────────────────────────────
# 5️⃣  EVALUATION
# ─────────────────────────────────────────────────────────────
y_pred = clf.predict(X_test)
y_prob = clf.predict_proba(X_test)[:, 1]   # P(class 1)

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy : 0.956
Precision: 0.963
Recall   : 0.937
F1‑score : 0.950
ROC AUC  : 0.989
"""
```

Die SVM-model sal maatstawwe uitvoer wat ons met logistiese regressie op dieselfde taak kan vergelyk. Ons kan vind dat SVM hoë akkuraatheid en AUC behaal as die kenmerke die data goed skei. Aan die ander kant, as die datastel baie geraas of oorvleuelende klasse bevat, presteer SVM moontlik nie noemenswaardig beter as logistiese regressie nie. In die praktyk kan SVM's beter presteer wanneer daar komplekse, nie-lineêre verwantskappe tussen kenmerke en klasse is -- die RBF-kern kan geboë besluitgrense vasvang wat logistiese regressie sou miskyk. Soos met alle modelle, is sorgvuldige instelling van die `C`- (regularisering-) en kernparameters (soos `gamma` vir RBF) nodig om bias en variansie te balanseer.

</details>

#### Verskille tussen logistiese regressie en SVM

| Aspek | **Logistiese regressie** | **Support Vector Machines** |
|---|---|---|
| **Doelfunksie** | Minimaliseer **log-loss** (kruis-entropie). | Maksimaliseer die **marge** terwyl **hinge-loss** geminimaliseer word. |
| **Besluitgrens** | Vind die **beste-pas hiperreg vlak** wat _P(y\|x)_ modelleer. | Vind die **hiperreg vlak met die maksimum marge** (grootste afstand tot die naaste punte). |
| **Uitset** | **Probabilisties** – gee gekalibreerde klaswaarskynlikhede via σ(w·x + b). | **Deterministies** – gee klasetikette; waarskynlikhede verg ekstra werk (bv. Platt-skalering). |
| **Regularisering** | L2 (verstek) of L1 balanseer oorpassing en onderpassing direk. | C-parameter verreken die wydte van die marge teenoor verkeerde klassifikasies; kernparameters voeg kompleksiteit by. |
| **Kerne / nie-lineêr** | Die ingeboude vorm is **lineêr**; nie-lineariteit word deur kenmerkkonstruksie bygevoeg. | Ingeboude **kerntruuk** (RBF, poly, ens.) laat dit komplekse grense in hoë-dimens. ruimte modelleer. |
| **Skaalbaarheid** | Los 'n konvekse optimalisering in **O(nd)** op; hanteer baie groot n goed. | Opleiding kan **O(n²–n³)** geheue/tyd verg sonder gespesialiseerde oplossers; minder geskik vir enorme n. |
| **Verklaarbaarheid** | **Hoog** – gewigte wys kenmerkinvloed; kansverhouding is intuïtief. | **Laag** vir nie-lineêre kerne; ondersteuningsvektore is yl, maar nie maklik om te verduidelik nie. |
| **Sensitiwiteit vir uitskieters** | Gebruik gladde log-loss → minder sensitief. | Hinge-loss met 'n harde marge kan **sensitief** wees; sagte marge (C) versag dit. |
| **Tipiese gebruiksgevalle** | Kredietrisikotelling, mediese risiko, A/B-toetsing – waar **waarskynlikhede en verklaarbaarheid** belangrik is. | Beeld-/teksklassifikasie, bio-informatika – waar **komplekse grense** en **hoëdimensionele data** belangrik is. |

* **As jy gekalibreerde waarskynlikhede, verklaarbaarheid of werking op enorme datastelle nodig het — kies logistiese regressie.**
* **As jy 'n buigsame model nodig het wat nie-lineêre verwantskappe sonder handmatige kenmerkkonstruksie kan vasvang — kies SVM (met kerne).**
* Albei optimaliseer konvekse doelfunksies, dus is **globale minima gewaarborg**, maar SVM se kerne voeg hiperparameters en berekeningskoste by.

### Naive Bayes

Naive Bayes is 'n familie van **probabilistiese klassifiseerders** wat gebaseer is op die toepassing van Bayes se stelling met 'n sterk onafhanklikheidsaanname tussen kenmerke. Ondanks hierdie "naïewe" aanname werk Naive Bayes dikwels verbasend goed vir sekere toepassings, veral dié met teks- of kategoriese data, soos strooiposbespeuring.<sup>[[9]](#references)</sup>


#### Bayes se stelling

Bayes se stelling is die grondslag van Naive Bayes-klassifiseerders. Dit bring die voorwaardelike en marginale waarskynlikhede van ewekansige gebeurtenisse met mekaar in verband. Die formule is:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Waar:
- `P(A|B)` is die posterior-waarskynlikheid van klas `A` gegewe kenmerk `B`.
- `P(B|A)` is die waarskynlikheid van kenmerk `B` gegewe klas `A`.
- `P(A)` is die voorafwaarskynlikheid van klas `A`.
- `P(B)` is die voorafwaarskynlikheid van kenmerk `B`.

Byvoorbeeld, as ons wil klassifiseer of ’n teks deur ’n kind of ’n volwassene geskryf is, kan ons die woorde in die teks as kenmerke gebruik. Op grond van aanvanklike data sal die Naive Bayes-classifier vooraf die waarskynlikhede bereken dat elke woord in elke moontlike klas (kind of volwassene) voorkom. Wanneer ’n nuwe teks gegee word, sal dit die waarskynlikheid van elke moontlike klas gegewe die woorde in die teks bereken en die klas met die hoogste waarskynlikheid kies.

Soos jy in hierdie voorbeeld kan sien, is die Naive Bayes-classifier baie eenvoudig en vinnig, maar dit aanvaar dat die kenmerke onafhanklik is, wat nie altyd die geval is met werklike data nie.


#### Tipes Naive Bayes-classifiers

Daar is verskeie tipes Naive Bayes-classifiers, afhangend van die tipe data en die verspreiding van die kenmerke:
- **Gaussian Naive Bayes**: Aanvaar dat die kenmerke ’n Gaussian (normale) verspreiding volg. Dit is geskik vir deurlopende data.
- **Multinomial Naive Bayes**: Aanvaar dat die kenmerke ’n multinomiale verspreiding volg. Dit is geskik vir diskrete data, soos woordtellings in teksklassifikasie.
- **Bernoulli Naive Bayes**: Aanvaar dat die kenmerke binêr (0 of 1) is. Dit is geskik vir binêre data, soos die teenwoordigheid of afwesigheid van woorde in teksklassifikasie.
- **Categorical Naive Bayes**: Aanvaar dat die kenmerke kategoriese veranderlikes is. Dit is geskik vir kategoriese data, soos om vrugte op grond van hul kleur en vorm te klassifiseer.


#### **Belangrike kenmerke van Naive Bayes:**

-   **Tipe probleem:** Klassifikasie (binêr of multi-klas). Word algemeen gebruik vir teksklassifikasietake in kuberveiligheid (spam, phishing, ens.).

-   **Interpreteerbaarheid:** Medium -- dit is nie so direk interpreteerbaar soos ’n decision tree nie, maar ’n mens kan die aangeleerde waarskynlikhede ondersoek (bv. watter woorde waarskynliker in spam- as in gewone e-posse voorkom). Die model se vorm (waarskynlikhede vir elke kenmerk gegewe die klas) kan verstaan word indien nodig.

-   **Voordele:** **Baie vinnige** opleiding en voorspelling, selfs op groot datastelle (lineêr in die aantal gevalle * die aantal kenmerke). Vereis ’n betreklik klein hoeveelheid data om waarskynlikhede betroubaar te skat, veral met behoorlike smoothing. Dit is dikwels verbasend akkuraat as ’n basislyn, veral wanneer kenmerke onafhanklik bydra tot bewyse vir die klas. Werk goed met hoë-dimensionele data (bv. duisende kenmerke uit teks). Geen ingewikkelde instelwerk nodig buiten die stel van ’n smoothing-parameter nie.

-   **Beperkings:** Die onafhanklikheidsaanname kan akkuraatheid beperk as kenmerke sterk gekorreleer is. In netwerkdata kan kenmerke soos `src_bytes` en `dst_bytes` byvoorbeeld gekorreleer wees; Naive Bayes sal nie daardie interaksie vaslê nie. Namate die datagrootte baie groot word, kan meer uitdrukkingskragtige modelle (soos ensembles of neural nets) NB oortref deur kenmerkafhanklikhede aan te leer. Ook sal NB sukkel as ’n sekere kombinasie van kenmerke nodig is om ’n aanval te identifiseer (en nie net individuele kenmerke onafhanklik nie).

> [!TIP]
> *Gebruiksgevalle in kuberveiligheid:* Die klassieke gebruik is **spamopsporing** -- Naive Bayes was die kern van vroeë spamfilters, wat die frekwensie van sekere tokens (woorde, frases, IP-adresse) gebruik het om die waarskynlikheid te bereken dat ’n e-pos spam is. Dit word ook gebruik vir **phishing-e-posopsporing** en **URL-klassifikasie**, waar die teenwoordigheid van sekere sleutelwoorde of eienskappe (soos "login.php" in ’n URL, of `@` in ’n URL-pad) tot die phishing-waarskynlikheid bydra. In malware-analise kan ’n mens jou ’n Naive Bayes-classifier voorstel wat die teenwoordigheid van sekere API-aanroepe of toestemmings in sagteware gebruik om te voorspel of dit malware is. Hoewel meer gevorderde algoritmes dikwels beter presteer, bly Naive Bayes ’n goeie basislyn vanweë sy spoed en eenvoud.

<details>
<summary>Voorbeeld -- Naive Bayes vir phishing-opsporing:</summary>
Om Naive Bayes te demonstreer, sal ons Gaussian Naive Bayes op die NSL-KDD-inbraakdatastel (met binêre etikette) gebruik. Gaussian NB sal aanvaar dat elke kenmerk per klas ’n normale verspreiding volg. Dit is ’n growwe keuse aangesien baie netwerkkenmerke diskreet of sterk skeef versprei is, maar dit wys hoe ’n mens NB op deurlopende kenmerkdata sou toepas. Ons kan ook Bernoulli NB kies op ’n datastel met binêre kenmerke (soos ’n stel geaktiveerde waarskuwings), maar ons hou hier by NSL-KDD vir konsekwentheid.

```python
import pandas as pd
from sklearn.naive_bayes import GaussianNB
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1. Load NSL-KDD data
col_names = [                       # 41 features + 2 targets
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# 2. Preprocess (encode categorical features, prepare binary labels)
from sklearn.preprocessing import LabelEncoder
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    le.fit(pd.concat([df_train[col], df_test[col]], axis=0))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])
X_train = df_train.drop(columns=['class', 'difficulty_level'], errors='ignore')
y_train = df_train['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)
X_test  = df_test.drop(columns=['class', 'difficulty_level'], errors='ignore')
y_test  = df_test['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)

# 3. Train Gaussian Naive Bayes
model = GaussianNB()
model.fit(X_train, y_train)

# 4. Evaluate on test set
y_pred = model.predict(X_test)
# For ROC AUC, need probability of class 1:
y_prob = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else y_pred
print(f"Accuracy:  {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall:    {recall_score(y_test, y_pred):.3f}")
print(f"F1-score:  {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC:   {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.450
Precision: 0.937
Recall:    0.037
F1-score:  0.071
ROC AUC:   0.867
"""
```

Hierdie kode lei ’n Naive Bayes-klassifiseerder op om aanvalle op te spoor. Naive Bayes bereken dinge soos `P(service=http | Attack)` en `P(Service=http | Normal)` op grond van die opleidingsdata, met die aanname dat kenmerke onafhanklik is. Dit gebruik dan hierdie waarskynlikhede om nuwe verbindings as normaal of as aanvalle te klassifiseer op grond van die waargenome kenmerke. NB se werkverrigting op NSL-KDD is dalk nie so hoog soos dié van meer gevorderde modelle nie (omdat die aanname van onafhanklike kenmerke nie geld nie), maar dit vaar dikwels redelik goed en bied die voordeel van uiters hoë spoed. In scenario’s soos intydse e-posfiltrering of die aanvanklike triage van URL’s kan ’n Naive Bayes-model duidelik kwaadwillige gevalle vinnig met min hulpbronne uitwys.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors is een van die eenvoudigste masjienleer-algoritmes. Dit is ’n **nie-parametriese, instansiegebaseerde** metode wat voorspellings maak op grond van ooreenkomste met voorbeelde in die opleidingstel. Die idee vir klassifikasie is: om ’n nuwe datapunt te klassifiseer, vind die **k** naaste punte in die opleidingsdata (sy “naaste bure”) en ken die meerderheidklas onder daardie bure toe. “Nabyheid” word deur ’n afstandsmaatstaf bepaal, gewoonlik Euklidiese afstand vir numeriese data (ander afstande kan vir verskillende soorte kenmerke of probleme gebruik word).<sup>[[10]](#references)</sup>

K-NN vereis *geen uitdruklike opleiding nie* -- die “opleidingsfase” bestaan bloot uit die berging van die datastel. Al die werk vind tydens die navraag (voorspelling) plaas: die algoritme moet afstande vanaf die navraagpunt na alle opleidingspunte bereken om die naaste punte te vind. Dit maak die voorspellingstyd **lineêr met die aantal opleidingsteekproewe**, wat vir groot datastelle duur kan wees. Daarom is k-NN die geskikste vir kleiner datastelle of scenario’s waar jy geheue en spoed vir eenvoud kan verruil.

Ondanks sy eenvoud kan k-NN baie komplekse besluitgrense modelleer (omdat die besluitgrens in wese enige vorm kan hê wat deur die verspreiding van voorbeelde bepaal word). Dit vaar gewoonlik goed wanneer die besluitgrens baie onreëlmatig is en jy baie data het -- dit laat die data in wese “vir homself praat”. In hoë dimensies kan afstandsmaatstawwe egter minder betekenisvol raak (die vloek van dimensionaliteit), en die metode kan sukkel tensy jy ’n groot aantal steekproewe het.

*Gebruike in kuberveiligheid:* k-NN is vir anomalie-opsporing gebruik -- ’n indringingsopsporingstelsel kan byvoorbeeld ’n netwerkgebeurtenis as kwaadwillig merk as die meeste van sy naaste bure (vorige gebeurtenisse) kwaadwillig was. As normale verkeer groepe vorm en aanvalle uitskieters is, doen ’n K-NN-benadering (met k=1 of klein k) in wese **naastebuur-anomalie-opsporing**. K-NN is ook gebruik om malware-families met binêre kenmerkvektore te klassifiseer: ’n nuwe lêer kan as ’n sekere malware-familie geklassifiseer word as dit (in kenmerkruimte) baie naby aan bekende gevalle van daardie familie is. In die praktyk is k-NN nie so algemeen soos meer skaalbare algoritmes nie, maar dit is konseptueel eenvoudig en word soms as ’n basislyn of vir kleinskaalse probleme gebruik.

#### **Sleutelkenmerke van k-NN:**

-   **Soort probleem:** Klassifikasie (regressievariante bestaan ook). Dit is ’n *lui-leermetode* -- geen uitdruklike modelpassing vind plaas nie.

-   **Verstaanbaarheid:** Laag tot medium -- daar is geen globale model of bondige verduideliking nie, maar ’n mens kan resultate interpreteer deur na die naaste bure te kyk wat ’n besluit beïnvloed het (bv. “hierdie netwerkvloei is as kwaadwillig geklassifiseer omdat dit soortgelyk is aan hierdie 3 bekende kwaadwillige vloeie”). Verduidelikings kan dus op voorbeelde gebaseer wees.

-   **Voordele:** Baie eenvoudig om te implementeer en te verstaan. Maak geen aannames oor die dataverspreiding nie (nie-parametries). Kan natuurlik probleme met veelvuldige klasse hanteer. Dit is **aanpasbaar** in die sin dat besluitgrense baie kompleks kan wees en deur die dataverspreiding gevorm word.

-   **Beperkings:** Voorspellings kan stadig wees vir groot datastelle (baie afstande moet bereken word). Geheue-intensief -- dit stoor al die opleidingsdata. Werkverrigting verswak in hoëdimensionele kenmerkruimtes omdat alle punte geneig is om byna ewe ver van mekaar te wees (wat die konsep van “naaste” minder betekenisvol maak). *k* (die aantal bure) moet gepas gekies word -- ’n te klein k kan raserig wees, en ’n te groot k kan irrelevante punte van ander klasse insluit. Kenmerke moet ook gepas geskaal word, omdat afstandsberekeninge sensitief is vir skaal.

<details>
<summary>Voorbeeld -- k-NN vir Phishing-opsporing:</summary>

Ons sal weer NSL-KDD gebruik (binêre klassifikasie). Omdat k-NN rekenaarintensief is, sal ons ’n subset van die opleidingsdata gebruik om dit in hierdie demonstrasie hanteerbaar te hou. Kom ons kies byvoorbeeld 20 000 opleidingsteekproewe uit die volle 125k en gebruik k=5 bure. Ná opleiding (wat eintlik net die berging van die data behels), sal ons dit op die toetsstel evalueer. Ons sal ook kenmerke vir die afstandsberekening skaal om te verseker dat geen enkele kenmerk weens sy skaal oorheers nie.

```python
import pandas as pd
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1. Load NSL-KDD and preprocess similarly
col_names = [                       # 41 features + 2 targets
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

from sklearn.preprocessing import LabelEncoder
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    le.fit(pd.concat([df_train[col], df_test[col]], axis=0))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])
X = df_train.drop(columns=['class', 'difficulty_level'], errors='ignore')
y = df_train['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)
# Use a random subset of the training data for K-NN (to reduce computation)
X_train = X.sample(n=20000, random_state=42)
y_train = y[X_train.index]
# Use the full test set for evaluation
X_test = df_test.drop(columns=['class', 'difficulty_level'], errors='ignore')
y_test = df_test['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)

# 2. Feature scaling for distance-based model
from sklearn.preprocessing import StandardScaler
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# 3. Train k-NN classifier (store data)
model = KNeighborsClassifier(n_neighbors=5, n_jobs=-1)
model.fit(X_train, y_train)

# 4. Evaluate on test set
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:, 1]
print(f"Accuracy:  {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall:    {recall_score(y_test, y_pred):.3f}")
print(f"F1-score:  {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC:   {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.780
Precision: 0.972
Recall:    0.632
F1-score:  0.766
ROC AUC:   0.837
"""
```

Die k-NN-model sal ’n verbinding klassifiseer deur na die 5 naaste verbindings in die subset van die opleidingstel te kyk. As byvoorbeeld 4 van daardie bure aanvalle (anomalieë) is en 1 normaal is, sal die nuwe verbinding as ’n aanval geklassifiseer word. Die prestasie kan redelik wees, hoewel dit dikwels nie so hoog is soos dié van ’n goed ingestelde Random Forest of SVM op dieselfde data nie. k-NN kan egter soms uitblink wanneer die klasverspreidings baie onreëlmatig en kompleks is — dit gebruik in wese ’n geheuegebaseerde opsoekmetode. In kuberveiligheid kan k-NN (met k=1 of ’n klein k) gebruik word om bekende aanvalspatrone deur middel van voorbeelde op te spoor, of as ’n komponent in meer komplekse stelsels (bv. om data te groepeer en dit dan op grond van groeplidmaatskap te klassifiseer).
</details>

### Gradient Boosting Machines (e.g., XGBoost)

Gradient Boosting Machines is van die kragtigste algoritmes vir gestruktureerde data. **Gradient boosting** verwys na die tegniek om ’n ensemble van swak leerders (dikwels besluitnemingsbome) opeenvolgend te bou, waar elke nuwe model die foute van die vorige ensemble regstel. Anders as bagging (Random Forests), wat bome parallel bou en die resultate daarvan gemiddeld, bou boosting bome *een vir een*, en elkeen fokus meer op die gevalle wat die vorige bome verkeerd voorspel het.<sup>[[11]](#references)</sup>

Die gewildste implementasies die afgelope paar jaar is **XGBoost**, **LightGBM** en **CatBoost**, wat almal biblioteke vir gradient boosting-besluitnemingsbome (GBDT) is. Hulle was uiters suksesvol in masjienleerkompetisies en toepassings, en **behaal dikwels topprestasie op tabelvormige datastelle**. In kuberveiligheid het navorsers en praktisyns gradient-boosted bome gebruik vir take soos **malware-opsporing** (met kenmerke wat uit lêers of looptydgedrag onttrek is) en **netwerkinbraakopsporing**. ’n Gradient boosting-model kan byvoorbeeld baie swak reëls (bome) kombineer, soos "as daar baie SYN-pakkette en ’n ongewone poort is -> waarskynlik ’n skandering", tot ’n sterk saamgestelde opsporingstelsel wat baie subtiele patrone in ag neem.

Waarom is boosted bome so doeltreffend? Elke boom in die reeks word opgelei op die *residuele foute* (gradiënte) van die huidige ensemble se voorspellings. Só **"boost"** die model geleidelik die gebiede waarin dit swak presteer. Omdat besluitnemingsbome as basisleerders gebruik word, kan die finale model komplekse interaksies en nie-lineêre verwantskappe vaslê. Boosting het ook inherent ’n vorm van ingeboude regularisering: deur baie klein bome by te voeg (en ’n leertempo te gebruik om hul bydraes te skaal), veralgemeen dit dikwels goed sonder ernstige oorpassing, mits die parameters behoorlik gekies word.

#### **Key characteristics of Gradient Boosting:**

-   **Type of Problem:** Hoofsaaklik klassifikasie en regressie. In sekuriteit is dit gewoonlik klassifikasie (bv. om ’n verbinding of lêer binêr te klassifiseer). Dit hanteer binêre, multiklas- (met ’n toepaslike verliesfunksie) en selfs rangskikkingsprobleme.

-   **Interpretability:** Laag tot medium. Hoewel ’n enkele boosted boom klein is, kan ’n volledige model honderde bome bevat, wat as geheel nie vir mense interpreteerbaar is nie. Soos Random Forest kan dit egter belangrikheidtellings vir kenmerke verskaf, en nutsmiddels soos SHAP (SHapley Additive exPlanations) kan tot ’n mate gebruik word om individuele voorspellings te interpreteer.

-   **Advantages:** Dikwels die **algoritme met die beste prestasie** vir gestruktureerde/tabelvormige data. Dit kan komplekse patrone en interaksies opspoor. Dit het baie instelparameters (aantal bome, boomdiepte, leertempo, regulariseringsterme) waarmee die model se kompleksiteit aangepas en oorpassing voorkom kan word. Moderne implementasies is vir spoed geoptimaliseer (bv. XGBoost gebruik tweedegraadse gradiëntinligting en doeltreffende datastrukture). Dit is geneig om ongebalanseerde data beter te hanteer wanneer dit met toepaslike verliesfunksies gekombineer word of wanneer steekproefgewigte aangepas word.

-   **Limitations:** Dit is moeiliker om in te stel as eenvoudiger modelle; opleiding kan stadig wees as bome diep is of daar baie bome is (hoewel dit gewoonlik steeds vinniger is as om ’n vergelykbare diep neurale netwerk op dieselfde data op te lei). Die model kan oorpas as dit nie behoorlik ingestel word nie (bv. te veel diep bome met onvoldoende regularisering). Omdat dit baie hiperparameters het, kan doeltreffende gebruik van gradient boosting meer kundigheid of eksperimentering vereis. Soos met boomgebaseerde metodes hanteer dit ook nie vanself baie yl, hoë-dimensionele data so doeltreffend soos lineêre modelle of Naive Bayes nie (hoewel dit steeds toegepas kan word, bv. in teksklassifikasie, is dit dalk nie die eerste keuse sonder kenmerkingenieurswese nie).

> [!TIP]
> *Gebruiksgevalle in kuberveiligheid:* Byna oral waar ’n besluitnemingsboom of random forest gebruik kan word, kan ’n gradient boosting-model dalk beter akkuraatheid behaal. Byvoorbeeld, in **Microsoft se malware-opsporingskompetisies** is XGBoost baie gebruik op ontwerpte kenmerke van binêre lêers. Navorsing oor **netwerkinbraakopsporing** rapporteer dikwels topresultate met GBDT’s (bv. XGBoost op die CIC-IDS2017- of UNSW-NB15-datastelle). Hierdie modelle kan ’n wye verskeidenheid kenmerke (protokoltipes, frekwensie van sekere gebeurtenisse, statistiese kenmerke van verkeer, ens.) verwerk en kombineer om bedreigings op te spoor. In phishing-opsporing kan gradient boosting leksikale kenmerke van URL’s, domeinreputasiekenmerke en bladsyinhoudkenmerke kombineer om baie hoë akkuraatheid te behaal. Die ensemble-benadering help om baie randgevalle en subtiele aspekte in die data te dek.

<details>
<summary>Voorbeeld -- XGBoost vir phishing-opsporing:</summary>
Ons sal ’n gradient boosting-klassifiseerder op die phishing-datastel gebruik. Om dinge eenvoudig en selfstandig te hou, gebruik ons `sklearn.ensemble.GradientBoostingClassifier` (wat ’n stadiger maar eenvoudige implementasie is). Normaalweg kan ’n mens die `xgboost`- of `lightgbm`-biblioteke gebruik vir beter prestasie en bykomende funksies. Ons sal die model oplei en dit op soortgelyke wyse as voorheen evalueer.

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1️⃣ Load the “Phishing Websites” data directly from OpenML
data = fetch_openml(data_id=4534, as_frame=True)   # or data_name="PhishingWebsites"
df   = data.frame

# 2️⃣ Separate features/target & make sure everything is numeric
X = df.drop(columns=["Result"])
y = df["Result"].astype(int).apply(lambda v: 1 if v == 1 else 0)  # map {-1,1} → {0,1}

# (If any column is still object‑typed, coerce it to numeric.)
X = X.apply(pd.to_numeric, errors="coerce").fillna(0)

# 3️⃣ Train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X.values, y, test_size=0.20, random_state=42
)

# 4️⃣ Gradient Boosting model
model = GradientBoostingClassifier(
    n_estimators=100, learning_rate=0.1, max_depth=3, random_state=42
)
model.fit(X_train, y_train)

# 5️⃣ Evaluation
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:, 1]

print(f"Accuracy:  {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall:    {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score:  {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC:   {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.951
Precision: 0.949
Recall:    0.965
F1‑score:  0.957
ROC AUC:   0.990
"""
```

Die gradient boosting-model sal waarskynlik baie hoë akkuraatheid en AUC op hierdie phishing-datastel behaal (met behoorlike tuning kan hierdie modelle dikwels meer as 95% akkuraatheid op sulke data behaal, soos in die literatuur getoon word). Dit wys waarom GBDT's as *"die nuutste model vir tabelvormige datastelle"* beskou word -- hulle presteer dikwels beter as eenvoudiger algoritmes deur komplekse patrone vas te vang.<sup>[[11]](#references)</sup> In 'n kuberveiligheidskonteks kan dit beteken dat meer phishing-webwerwe of aanvalle opgespoor word, met minder gevalle wat gemis word. Natuurlik moet 'n mens versigtig wees vir overfitting -- ons sal gewoonlik tegnieke soos cross-validation gebruik en prestasie op 'n validasiedatastel monitor wanneer ons so 'n model vir ontplooiing ontwikkel.

</details>

### Kombinering van modelle: Ensemble Learning en Stacking

Ensemble learning is 'n strategie om **veelvuldige modelle te kombineer** om algehele prestasie te verbeter. Ons het reeds spesifieke ensemble-metodes gesien: Random Forest ('n ensemble van bome deur middel van bagging) en Gradient Boosting ('n ensemble van bome deur middel van opeenvolgende boosting). Ensembles kan egter ook op ander maniere geskep word, soos **voting ensembles** of **stacked generalization (stacking)**. Die hoofgedagte is dat verskillende modelle verskillende patrone kan vasvang of verskillende swakpunte kan hê; deur hulle te kombineer, kan ons **vir elke model se foute met die sterkpunte van 'n ander model vergoed**.<sup>[[12]](#references)</sup>

-   **Voting Ensemble:** In 'n eenvoudige voting classifier lei ons verskeie diverse modelle op (byvoorbeeld 'n logistic regression, 'n decision tree en 'n SVM) en laat ons hulle oor die finale voorspelling stem (meerderheidstem vir klassifikasie). As ons die stemme weeg (byvoorbeeld deur meer gewig aan akkurater modelle toe te ken), is dit 'n geweegde stemskema. Dit verbeter gewoonlik prestasie wanneer die individuele modelle redelik goed en onafhanklik is -- die ensemble verminder die risiko van 'n fout deur 'n individuele model, aangesien ander modelle dit dalk kan regstel. Dit is soos om 'n paneel kundiges te hê eerder as 'n enkele mening.

-   **Stacking (Stacked Ensemble):** Stacking gaan 'n stap verder. In plaas van 'n eenvoudige stem, lei dit 'n **meta-model** op om **te leer hoe om die voorspellings van basismodelle die beste te kombineer**. Jy lei byvoorbeeld 3 verskillende classifiers (basisleerders) op en voer dan hul uitsette (of waarskynlikhede) as kenmerke in 'n meta-classifier in (dikwels 'n eenvoudige model soos logistic regression), wat die optimale manier leer om hulle te kombineer. Die meta-model word op 'n validasiedatastel of deur middel van cross-validation opgelei om overfitting te voorkom. Stacking kan dikwels beter as eenvoudige voting presteer deur te leer *watter modelle in watter omstandighede meer betroubaar is*. In kuberveiligheid kan een model dalk beter wees om netwerkskanderings op te spoor, terwyl 'n ander beter is om malware beaconing op te spoor; 'n stacking-model kan leer om toepaslik op elkeen staat te maak.

Ensembles, hetsy deur voting of stacking, is geneig om **akkuraatheid** en robuustheid te verbeter. Die nadeel is groter kompleksiteit en soms minder interpreteerbaarheid (hoewel sommige ensemble-benaderings, soos 'n gemiddelde van decision trees, steeds insig kan bied, byvoorbeeld deur kenmerkbelangrikheid). In die praktyk kan die gebruik van 'n ensemble tot hoër opsporingsyfers lei as operasionele beperkings dit toelaat. Baie wenoplossings in kuberveiligheidsuitdagings (en Kaggle-kompetisies oor die algemeen) gebruik ensemble-tegnieke om die laaste bietjie prestasie te ontsluit.

<details>
<summary>Voorbeeld -- Voting Ensemble vir phishing-opsporing:</summary>
Om model stacking te illustreer, kombineer ons 'n paar van die modelle wat ons op die phishing-datastel bespreek het. Ons gebruik 'n logistic regression, 'n decision tree en 'n k-NN as basisleerders, en 'n Random Forest as meta-leerder om hul voorspellings saam te voeg. Die meta-leerder word opgelei op die uitsette van die basisleerders (deur cross-validation op die opleidingsdatastel te gebruik). Ons verwag dat die stacked-model net so goed soos, of effens beter as, die individuele modelle sal presteer.

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.ensemble import StackingClassifier, RandomForestClassifier
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, roc_auc_score)

# ──────────────────────────────────────────────
# 1️⃣  LOAD DATASET (OpenML id 4534)
# ──────────────────────────────────────────────
data = fetch_openml(data_id=4534, as_frame=True)     # “PhishingWebsites”
df   = data.frame

# Target mapping:  1 → legitimate (0),   0/‑1 → phishing (1)
y = (df["Result"].astype(int) != 1).astype(int)
X = df.drop(columns=["Result"])

# Train / test split (stratified to keep class balance)
X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y)

# ──────────────────────────────────────────────
# 2️⃣  DEFINE BASE LEARNERS
#     • LogisticRegression and k‑NN need scaling ➜ wrap them
#       in a Pipeline(StandardScaler → model) so that scaling
#       happens inside each CV fold of StackingClassifier.
# ──────────────────────────────────────────────
base_learners = [
    ('lr',  make_pipeline(StandardScaler(),
                          LogisticRegression(max_iter=1000,
                                             solver='lbfgs',
                                             random_state=42))),
    ('dt',  DecisionTreeClassifier(max_depth=5, random_state=42)),
    ('knn', make_pipeline(StandardScaler(),
                          KNeighborsClassifier(n_neighbors=5)))
]

# Meta‑learner (level‑2 model)
meta_learner = RandomForestClassifier(n_estimators=50, random_state=42)

stack_model = StackingClassifier(
    estimators      = base_learners,
    final_estimator = meta_learner,
    cv              = 5,        # 5‑fold CV to create meta‑features
    passthrough     = False     # only base learners’ predictions go to meta‑learner
)

# ──────────────────────────────────────────────
# 3️⃣  TRAIN ENSEMBLE
# ──────────────────────────────────────────────
stack_model.fit(X_train, y_train)

# ──────────────────────────────────────────────
# 4️⃣  EVALUATE
# ──────────────────────────────────────────────
y_pred = stack_model.predict(X_test)
y_prob = stack_model.predict_proba(X_test)[:, 1]   # P(phishing)

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy : 0.954
Precision: 0.951
Recall   : 0.946
F1‑score : 0.948
ROC AUC  : 0.992
"""
```
Die stacked ensemble benut die komplementêre sterk punte van die basismodelle. Logistiese regressie kan byvoorbeeld lineêre aspekte van die data hanteer, die besluitboom kan spesifieke reëlagtige interaksies vasvang, en k-NN kan uitblink in plaaslike buurtes van die kenmerkruimte. Die meta-model (hier ’n random forest) kan leer hoe om hierdie insette te weeg. Die resulterende metrieke toon dikwels ’n verbetering (al is dit gering) teenoor dié van enige enkele model. In ons phishing-voorbeeld, as logistiese regressie alleen ’n F1 van byvoorbeeld 0.95 en die boom 0.94 gehad het, kan die stack 0.96 behaal deur op te vang waar elke model fouteer.

Ensemble-metodes soos hierdie demonstreer die beginsel dat *"die kombinasie van verskeie modelle tipies tot beter veralgemening lei"*.<sup>[[12]](#references)</sup> In kuberveiligheid kan dit geïmplementeer word deur verskeie opsporingsenjins te gebruik (een kan reëlgebaseerd wees, een masjienleer gebruik en een op anomalieë gebaseer wees), gevolg deur ’n laag wat hul waarskuwings saamvoeg -- effektief ’n vorm van ensemble -- om ’n finale besluit met groter sekerheid te neem. Wanneer sulke stelsels ontplooi word, moet ’n mens die bykomende kompleksiteit in ag neem en verseker dat die ensemble nie te moeilik word om te bestuur of te verduidelik nie. Wat akkuraatheid betref, is ensembles en stacking egter kragtige hulpmiddels om modelwerkverrigting te verbeter.

</details>

Die neurale-netwerkbenaderings wat op die [deep-learning page](AI-Deep-Learning.md) beskryf word, kan hierdie klassieke modelle vir indringingsopsporing aanvul wanneer die datastel en berekeningsbegroting die bykomende kompleksiteit regverdig.<sup>[[13]](#references)</sup>

## References

- [1] [KI en masjienleer in kuberveiligheid - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Lineêre regressie, verduidelik - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistiese regressie - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Phishing-aanvalle en webwerweklassifikasie met behulp van masjienleer en veelvuldige datastelle (’n vergelykende ontleding)"](https://arxiv.org/pdf/2101.02552)
- [5] [Besluitboom - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Opsporing van Denial of Services-aanvalle met behulp van Random Forest Classifier met inligtingswins"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Werkverrigtingontleding van masjienleermodelle vir ’n indringingsopsporingstelsel met behulp van die Gini Impurity-gebaseerde Weighted Random Forest (GIWRF)-kenmerkkeuringstegniek"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Wat is ’n Support Vector Machine? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Naive Bayes-spamfiltering - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [Wat is k-Nearest Neighbors (KNN)? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT ontraaisel: Hoe LightGBM, XGBoost en CatBoost werk - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble-leer: Verbetering van modelwerkverrigting deur sterk punte te kombineer - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Hoe deep learning indringingsopsporingstelsels verbeter](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
