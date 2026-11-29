# Algoritmi nadgledanog učenja

{{#include ../banners/hacktricks-training.md}}

## Osnovne informacije

Nadgledano učenje koristi označene podatke za obučavanje modela koji mogu da predviđaju nove, prethodno neviđene ulaze. U sajber-bezbednosti se nadgledano mašinsko učenje široko primenjuje u zadacima kao što su otkrivanje upada (klasifikovanje mrežnog saobraćaja kao *normalnog* ili *napada*), otkrivanje malvera (razlikovanje zlonamernog softvera od bezopasnog), otkrivanje phishing-a (identifikovanje lažnih veb-sajtova ili imejlova) i filtriranje neželjene pošte, između ostalog.<sup>[[1]](#references)</sup> Svaki algoritam ima svoje prednosti i pogodan je za različite vrste problema (klasifikaciju ili regresiju). U nastavku predstavljamo ključne algoritme nadgledanog učenja, objašnjavamo kako funkcionišu i prikazujemo njihovu primenu na stvarnim skupovima podataka iz sajber-bezbednosti. Razmatramo i kako kombinovanje modela (ansambl učenje) često može da poboljša prediktivne performanse.

## Algoritmi

-   **Linearna regresija:** Osnovni regresioni algoritam za predviđanje numeričkih ishoda prilagođavanjem linearne jednačine podacima.

-   **Logistička regresija:** Algoritam za klasifikaciju (uprkos nazivu) koji koristi logističku funkciju za modelovanje verovatnoće binarnog ishoda.

-   **Stabla odlučivanja:** Modeli u obliku stabla koji dele podatke prema obeležjima da bi generisali predviđanja; često se koriste zbog lake interpretacije.

-   **Slučajne šume:** Ansambl stabala odlučivanja (putem bagging-a) koji poboljšava tačnost i smanjuje overfitting.

-   **Mašine potpornih vektora (SVM):** Klasifikatori maksimalne margine koji pronalaze optimalnu razdvajajuću hiperravan; za nelinearne podatke mogu da koriste kernels.

-   **Naive Bayes:** Probabilistički klasifikator zasnovan na Bayesovoj teoremi, uz pretpostavku nezavisnosti obeležja; poznato se koristi za filtriranje neželjene pošte.

-   **k najbližih suseda (k-NN):** Jednostavan klasifikator zasnovan na instancama koji dodeljuje uzorku oznaku većinske klase njegovih najbližih suseda.

-   **Gradient Boosting Machines:** Ansambl modeli (npr. XGBoost, LightGBM) koji grade snažan prediktor uzastopnim dodavanjem slabijih modela (obično stabala odlučivanja).

Svaki odeljак u nastavku sadrži poboljšan opis algoritma i **primer Python koda** koji koristi biblioteke kao što su `pandas` i `scikit-learn` (i `PyTorch` za primer neuronske mreže). Primeri koriste javno dostupne skupove podataka iz sajber-bezbednosti (kao što su NSL-KDD za otkrivanje upada i skup podataka Phishing Websites) i prate doslednu strukturu:

1.  **Učitajte skup podataka** (preuzmite ga preko URL-a ako je dostupan).

2.  **Predobradite podatke** (npr. kodirajte kategorijalna obeležja, skalirajte vrednosti, podelite podatke na skupove za obuku i testiranje).

3.  **Obučite model** na podacima za obuku.

4.  **Procenite model** na testnom skupu koristeći metrike: tačnost, preciznost, odziv, F1-meru i ROC AUC za klasifikaciju (i srednju kvadratnu grešku za regresiju).

Pogledajmo svaki algoritam:

### Linearna regresija

Linearna regresija je **regresioni** algoritam koji se koristi za predviđanje neprekidnih numeričkih vrednosti. Pretpostavlja linearnu vezu između ulaznih obeležja (nezavisnih promenljivih) i izlaza (zavisne promenljive). Model pokušava da prilagodi pravu (ili hiperravan u višim dimenzijama) koja najbolje opisuje vezu između obeležja i ciljne promenljive. To se obično postiže minimizovanjem zbira kvadrata grešaka između predviđenih i stvarnih vrednosti (metoda običnih najmanjih kvadrata).<sup>[[2]](#references)</sup>

Najjednostavniji način predstavljanja linearne regresije je pomoću prave:

```plaintext
y = mx + b
```

Gde:

- `y` je predviđena vrednost (izlaz)
- `m` je nagib prave (koeficijent)
- `x` je ulazna karakteristika
- `b` je y-presek

Cilj linearne regresije je da pronađe pravu koja najbolje odgovara podacima i minimizuje razliku između predviđenih i stvarnih vrednosti u skupu podataka. Naravno, ovo je veoma jednostavno: bila bi to prava koja razdvaja 2 kategorije, ali ako se doda više dimenzija, prava postaje složenija:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Slučajevi primene u sajber-bezbednosti:* Sama linearna regresija se ređe koristi za osnovne bezbednosne zadatke (koji često podrazumevaju klasifikaciju), ali se može primeniti za predviđanje numeričkih ishoda. Na primer, linearna regresija se može koristiti za **predviđanje obima mrežnog saobraćaja** ili **procenu broja napada u određenom vremenskom periodu** na osnovu istorijskih podataka. Takođe može da predvidi ocenu rizika ili očekivano vreme do otkrivanja napada na osnovu određenih metrika sistema. U praksi se algoritmi za klasifikaciju (kao što su logistička regresija ili stabla) češće koriste za otkrivanje upada ili malvera, ali linearna regresija predstavlja osnovu i korisna je za analize usmerene na regresiju.

#### **Ključne karakteristike linearne regresije:**

-   **Vrsta problema:** Regresija (predviđanje kontinuiranih vrednosti). Nije pogodna za direktnu klasifikaciju, osim ako se na izlaz ne primeni prag.

-   **Interpretabilnost:** Visoka -- koeficijenti su jednostavni za tumačenje i prikazuju linearni uticaj svake karakteristike.

-   **Prednosti:** Jednostavna i brza; dobra početna osnova za regresione zadatke; dobro funkcioniše kada je stvarna veza približno linearna.

-   **Ograničenja:** Ne može da obuhvati složene ili nelinearne veze (bez ručnog kreiranja karakteristika); sklona je nedovoljnom prilagođavanju ako su veze nelinearne; osetljiva je na odstupajuće vrednosti koje mogu da iskrive rezultate.

-   **Pronalaženje najbolje linije prilagođavanja:** Da bismo pronašli liniju koja se najbolje prilagođava i razdvaja moguće kategorije, koristimo metodu pod nazivom **Ordinary Least Squares (OLS)**. Ova metoda minimizuje zbir kvadrata razlika između posmatranih vrednosti i vrednosti koje predviđa linearni model.

<details>
<summary>Primer -- Predviđanje trajanja veze (regresija) u skupu podataka o upadima
</summary>
U nastavku prikazujemo linearnu regresiju koristeći skup podataka NSL-KDD o sajber-bezbednosti. Tretiraćemo ovo kao regresioni problem tako što ćemo na osnovu drugih karakteristika predviđati `duration` mrežnih veza. (U stvarnosti je `duration` jedna od karakteristika NSL-KDD-a; ovde je koristimo samo za prikaz regresije.) Učitavamo skup podataka, prethodno ga obrađujemo (kodiramo kategoričke karakteristike), obučavamo model linearne regresije i procenjujemo grešku srednje kvadratne vrednosti (MSE) i ocenu R² na testnom skupu.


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

U ovom primeru, model linearne regresije pokušava da predvidi `duration` konekcije na osnovu drugih mrežnih karakteristika. Performanse merimo srednjom kvadratnom greškom (MSE) i R². Vrednost R² bliska 1,0 ukazivala bi na to da model objašnjava većinu varijanse u `duration`, dok niska ili negativna vrednost R² ukazuje na loše uklapanje. (Nemojte se iznenaditi ako je R² ovde nizak -- predviđanje `duration` može biti teško na osnovu datih karakteristika, a linearna regresija možda neće moći da obuhvati obrasce ako su složeni.)
</details>

### Logistička regresija

Logistička regresija je algoritam za **klasifikaciju** koji modeluje verovatnoću da instanca pripada određenoj klasi (obično „pozitivnoj“ klasi). Uprkos svom nazivu, *logistička* regresija koristi se za diskretne ishode (za razliku od linearne regresije, koja se koristi za kontinuirane ishode). Posebno se koristi za **binarnu klasifikaciju** (dve klase, npr. zlonamerno ili benigno), ali se može proširiti i na probleme sa više klasa (korišćenjem softmax ili one-vs-rest pristupa).<sup>[[3]](#references)</sup>

Logistička regresija koristi logističku funkciju (poznatu i kao sigmoidna funkcija) da predviđene vrednosti preslika u verovatnoće. Imajte u vidu da je sigmoidna funkcija funkcija čije su vrednosti između 0 i 1 i koja raste u obliku slova S u skladu sa potrebama klasifikacije, što je korisno za zadatke binarne klasifikacije. Zato se svaka karakteristika svakog ulaza množi dodeljenom težinom, a rezultat se prosleđuje sigmoidnoj funkciji da bi se dobila verovatnoća:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Gde:

- `p(y=1|x)` je verovatnoća da je izlaz `y` jednak 1 za dati ulaz `x`
- `e` je osnova prirodnog logaritma
- `z` je linearna kombinacija ulaznih obeležja, obično predstavljena kao `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Imajte na umu da je i u najjednostavnijem obliku to prava linija, ali u složenijim slučajevima postaje hiperravan sa više dimenzija (po jednom za svako obeležje).

> [!TIP]
> *Primena u sajberbezbednosti:* Pošto su mnogi bezbednosni problemi u suštini odluke sa odgovorom da/ne, logistička regresija se široko koristi. Na primer, sistem za otkrivanje upada može da koristi logističku regresiju da odluči da li je mrežna veza napad, na osnovu njenih obeležja. Za otkrivanje phishinga, logistička regresija može da kombinuje obeležja veb-sajta (dužinu URL-a, prisustvo simbola "@", itd.) i izračuna verovatnoću da je u pitanju phishing. Koristila se u ranim generacijama filtera za neželjenu poštu i i dalje je snažna početna osnova za mnoge zadatke klasifikacije.

#### Logistička regresija za klasifikaciju koja nije binarna

Logistička regresija je namenjena binarnoj klasifikaciji, ali se može proširiti tako da obrađuje probleme sa više klasa pomoću tehnika kao što su **jedan naspram ostalih** (OvR) ili **softmax regresija**. Kod OvR-a, za svaku klasu se obučava poseban model logističke regresije, pri čemu se ta klasa tretira kao pozitivna, a sve ostale kao negativne. Klasa sa najvećom predviđenom verovatnoćom bira se kao konačno predviđanje. Softmax regresija uopštava logističku regresiju za više klasa tako što primenjuje softmax funkciju na izlazni sloj i daje raspodelu verovatnoća za sve klase.

#### **Ključne karakteristike logističke regresije:**

-   **Tip problema:** Klasifikacija (obično binarna). Predviđa verovatnoću pozitivne klase.

-   **Mogućnost interpretacije:** Visoka -- kao i kod linearne regresije, koeficijenti obeležja mogu da pokažu kako svako obeležje utiče na logaritamske izglede ishoda. Ova transparentnost se često ceni u bezbednosti jer pomaže da se razume koji faktori doprinose upozorenju.

-   **Prednosti:** Jednostavna je i brzo se obučava; dobro radi kada je veza između obeležja i logaritamskih izgleda ishoda linearna. Daje verovatnoće, što omogućava procenu rizika. Uz odgovarajuću regularizaciju, dobro se generalizuje i može bolje da se nosi sa multikolinearnošću od obične linearne regresije.

-   **Ograničenja:** Pretpostavlja linearnu granicu odlučivanja u prostoru obeležja (ne uspeva kada je stvarna granica složena ili nelinearna). Može da bude manje uspešna na problemima kod kojih su interakcije ili nelinearni efekti ključni, osim ako ručno ne dodate polinomska obeležja ili obeležja interakcije. Takođe, logistička regresija je manje efikasna ako klase nije moguće lako razdvojiti linearnom kombinacijom obeležja.


<details>
<summary>Primer -- Otkrivanje phishing veb-sajtova pomoću logističke regresije:</summary>

Koristićemo **Phishing Websites Dataset** (iz UCI repozitorijuma), koji sadrži izdvojena obeležja veb-sajtova (na primer, da li URL sadrži IP adresu, starost domena, prisustvo sumnjivih elemenata u HTML-u itd.) i oznaku koja pokazuje da li je sajt phishing ili legitiman.<sup>[[4]](#references)</sup> Obučićemo model logističke regresije za klasifikaciju veb-sajtova, a zatim ćemo na testnom skupu proceniti njegovu tačnost, preciznost, odziv, F1-meru i ROC AUC.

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

U ovom primeru detekcije phishinga, logistička regresija daje verovatnoću da je svaka veb-stranica phishing. Procena tačnosti, preciznosti, odziva i F1 daje nam uvid u performanse modela. Na primer, visok odziv znači da model otkriva većinu phishing stranica (što je važno za bezbednost kako bi se broj propuštenih napada sveo na minimum), dok visoka preciznost znači da ima malo lažnih uzbuna (što je važno kako bi se izbegao zamor analitičara). ROC AUC (površina ispod ROC krive) daje meru performansi nezavisnu od praga (1,0 je idealno, 0,5 nije ništa bolje od slučajnog pogađanja). Logistička regresija često daje dobre rezultate u ovakvim zadacima, ali ako je granica odlučivanja između phishing i legitimnih stranica složena, mogu biti potrebni snažniji nelinearni modeli.

</details>

### Stabla odlučivanja

Stablo odlučivanja je svestran **algoritam nadgledanog učenja** koji se može koristiti i za zadatke klasifikacije i za zadatke regresije. Ono uči hijerarhijski model u obliku stabla, zasnovan na odlukama donetim na osnovu karakteristika podataka. Svaki unutrašnji čvor stabla predstavlja test određene karakteristike, svaka grana predstavlja ishod tog testa, a svaki list predstavlja predviđenu klasu (za klasifikaciju) ili vrednost (za regresiju).<sup>[[5]](#references)</sup>

Za izgradnju stabla, algoritmi kao što je CART (Classification and Regression Tree) koriste mere poput **Gini nečistoće** ili **informacionog dobitka (entropije)** kako bi u svakom koraku odabrali najbolju karakteristiku i prag za podelu podataka. Cilj svake podele je da se podaci razvrstaju tako da se poveća homogenost ciljne promenljive u dobijenim podskupovima (kod klasifikacije, svaki čvor treba da bude što čistiji, odnosno da sadrži pretežno jednu klasu).

Stabla odlučivanja su **veoma interpretabilna** — može se pratiti put od korena do lista da bi se razumela logika na kojoj se zasniva predviđanje (npr. *"AKO je `service = telnet` I `src_bytes > 1000` I `failed_logins > 3`, ONDA klasifikovati kao napad"*). To je korisno u sajber-bezbednosti za objašnjavanje razloga zbog kog je određeno upozorenje aktivirano. Stabla mogu prirodno da obrade i numeričke i kategoričke podatke i zahtevaju malo predobrade (npr. skaliranje karakteristika nije potrebno).

Međutim, pojedinačno stablo odlučivanja lako može da preprilagodi model podacima za obuku, naročito ako je duboko (ima mnogo podela). Za sprečavanje preprilagođavanja često se koriste tehnike poput orezivanja (ograničavanje dubine stabla ili zahtevanje minimalnog broja uzoraka po listu).

Postoje 3 glavne komponente stabla odlučivanja:
- **Korenski čvor**: Vrh stabla, koji predstavlja ceo skup podataka.
- **Unutrašnji čvorovi**: Čvorovi koji predstavljaju karakteristike i odluke zasnovane na njima.
- **Listovi**: Čvorovi koji predstavljaju konačni ishod ili predviđanje.

Stablo može izgledati ovako:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Primene u sajber-bezbednosti:* Stabla odlučivanja korišćena su u sistemima za otkrivanje upada za izvođenje **pravila** za prepoznavanje napada. Na primer, rani IDS sistemi zasnovani na ID3/C4.5 generisali su pravila čitljiva ljudima za razlikovanje normalnog i zlonamernog saobraćaja. Koriste se i u analizi malware-a za odlučivanje da li je datoteka zlonamerna na osnovu njenih atributa (veličina datoteke, entropija sekcija, API pozivi itd.). Zbog svoje jasnoće, stabla odlučivanja su korisna kada je potrebna transparentnost -- analitičar može da pregleda stablo i proveri logiku otkrivanja.

#### **Ključne karakteristike stabala odlučivanja:**

-   **Tip problema:** I klasifikacija i regresija. Često se koriste za klasifikaciju napada i normalnog saobraćaja itd.

-   **Interpretabilnost:** Veoma visoka -- odluke modela mogu se vizualizovati i razumeti kao skup pravila ako-onda. To je velika prednost u bezbednosti, jer omogućava poverenje u ponašanje modela i njegovu proveru.

-   **Prednosti:** Mogu da obuhvate nelinearne odnose i interakcije između karakteristika (svaka podela može se posmatrati kao interakcija). Nije potrebno skalirati karakteristike niti kodirati kategoričke promenljive pomoću one-hot encoding-a -- stabla ih obrađuju direktno. Brzo zaključivanje (predviđanje podrazumeva samo praćenje putanje u stablu).

-   **Ograničenja:** Sklona su preprilagođavanju ako se ne kontrolišu (duboko stablo može da zapamti skup za obuku). Mogu biti nestabilna -- male promene u podacima mogu dovesti do drugačije strukture stabla. Kao pojedinačni modeli, njihova tačnost možda neće dostići tačnost naprednijih metoda (ansambli kao što su Random Forests obično postižu bolje rezultate smanjenjem varijanse).

-   **Pronalaženje najbolje podele:**
  - **Gini nečistoća**: Meri nečistoću čvora. Niža Gini nečistoća ukazuje na bolju podelu. Formula je:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Gde je `p_i` udeo instanci u klasi `i`.
  
  - **Entropija**: Meri neizvesnost u skupu podataka. Niža entropija ukazuje na bolju podelu. Formula je:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Gde je `p_i` udeo instanci u klasi `i`.
  
  - **Informacioni dobitak**: Smanjenje entropije ili Gini nečistoće nakon podele. Što je informacioni dobitak veći, to je podela bolja. Računa se ovako:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Štaviše, stablo prestaje da raste kada:
- Sve instance u čvoru pripadaju istoj klasi. To može dovesti do preprilagođavanja.
- Dostigne se maksimalna (hardkodirana) dubina stabla. Ovo je način da se spreči preprilagođavanje.
- Broj instanci u čvoru padne ispod određenog praga. Ovo je takođe način da se spreči preprilagođavanje.
- Dobitak informacija od daljih podela padne ispod određenog praga. Ovo je takođe način da se spreči preprilagođavanje.

<details>
<summary>Primer -- Stablo odlučivanja za otkrivanje upada:</summary>
Obučićemo stablo odlučivanja na skupu podataka NSL-KDD da bismo klasifikovali mrežne veze kao *normalne* ili *napad*. NSL-KDD je poboljšana verzija klasičnog skupa podataka KDD Cup 1999, sa karakteristikama kao što su tip protokola, usluga, trajanje, broj neuspelih prijava itd. i oznakom koja ukazuje na tip napada ili na „normalno“. Mapiraćemo sve tipove napada u klasu „anomalija“ (binarna klasifikacija: normalno naspram anomalije). Nakon obuke, procenićemo performanse stabla na testnom skupu.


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

U ovom primeru decision tree-a ograničili smo dubinu stabla na 10 da bismo izbegli prekomerno prilagođavanje (parametar `max_depth=10`). Metrike pokazuju koliko dobro stablo razlikuje normalan saobraćaj od napada. Visok odziv bi značio da otkriva većinu napada (što je važno za IDS), dok visoka preciznost znači malo lažnih alarma. Decision trees često postižu solidnu tačnost na strukturiranim podacima, ali jedno stablo možda neće ostvariti najbolje moguće performanse. Ipak, *interpretabilnost* modela je velika prednost -- mogli bismo da ispitamo podele stabla i vidimo, na primer, koje su karakteristike (npr. `service`, `src_bytes` itd.) najuticajnije pri označavanju veze kao zlonamerne.

</details>

### Random Forests

Random Forest je metoda **ansamblskog učenja** koja se nadovezuje na decision trees kako bi poboljšala performanse. Random forest trenira više decision trees (otuda „forest“) i kombinuje njihove izlaze da bi napravio konačno predviđanje (za klasifikaciju se obično koristi većinsko glasanje). Dve glavne ideje u random forest-u su **bagging** (bootstrap aggregating) i **nasumični odabir karakteristika**:

-   **Bagging:** Svako stablo se trenira na nasumičnom bootstrap uzorku podataka za obuku (uzorkovanom sa ponavljanjem). To unosi raznovrsnost među stabla.

-   **Nasumični odabir karakteristika:** Pri svakoj podeli stabla, za podelu se razmatra nasumični podskup karakteristika (umesto svih karakteristika). Time se stabla dodatno međusobno dekorelišu.

Usrednjavanjem rezultata većeg broja stabala, random forest smanjuje varijansu koja se može javiti kod jednog decision tree-a. Jednostavno rečeno, pojedinačna stabla mogu prekomerno da se prilagode ili da budu bučna, ali zajedničko glasanje velikog broja raznovrsnih stabala ublažava te greške. Rezultat je često model sa **većom tačnošću** i boljom sposobnošću generalizacije od jednog decision tree-a. Pored toga, random forests mogu da procene važnost karakteristika (posmatranjem prosečnog smanjenja nečistoće pri podelama na osnovu svake karakteristike).

Random forests su postali **osnovni alat u sajberbezbednosti** za zadatke kao što su otkrivanje upada, klasifikacija malvera i otkrivanje spama. Često dobro rade odmah, uz minimalno podešavanje, i mogu da obrade velike skupove karakteristika. Na primer, pri otkrivanju upada, random forest može da nadmaši pojedinačni decision tree otkrivanjem suptilnijih obrazaca napada uz manje lažno pozitivnih rezultata. Istraživanja su pokazala da random forests postižu dobre rezultate u poređenju sa drugim algoritmima pri klasifikaciji napada u skupovima podataka kao što su NSL-KDD i UNSW-NB15.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Ključne karakteristike Random Forests:**

-   **Tip problema:** Pre svega klasifikacija (koristi se i za regresiju). Veoma pogodni za visokodimenzionalne strukturirane podatke uobičajene u bezbednosnim logovima.

-   **Interpretabilnost:** Niža nego kod jednog decision tree-a -- nije lako vizuelizovati ili objasniti stotine stabala odjednom. Ipak, ocene važnosti karakteristika pružaju određeni uvid u to koji atributi najviše utiču na rezultat.

-   **Prednosti:** Uglavnom veća tačnost od modela sa jednim stablom zahvaljujući ansamblskom efektu. Otporni su na prekomerno prilagođavanje -- čak i ako se pojedinačna stabla prekomerno prilagode, ansambl bolje generalizuje. Obrađuju i numeričke i kategorijalne karakteristike i mogu donekle da upravljaju nedostajućim podacima. Takođe su relativno otporni na izdvojene vrednosti.

-   **Ograničenja:** Veličina modela može biti velika (mnogo stabala, od kojih svako može biti duboko). Predviđanja su sporija nego kod jednog stabla (jer se rezultati mnogih stabala moraju objediniti). Manje su interpretabilni -- iako su važne karakteristike poznate, tačnu logiku nije lako pratiti kao jednostavno pravilo. Ako je skup podataka izuzetno visokodimenzionalan i redak, obuka veoma velikog forest-a može zahtevati mnogo računarskih resursa.

-   **Proces obuke:**
  1. **Bootstrap uzorkovanje**: Nasumično uzorkujte podatke za obuku sa ponavljanjem da biste napravili više podskupova (bootstrap uzoraka).
  2. **Izgradnja stabala**: Za svaki bootstrap uzorak napravite decision tree, koristeći nasumični podskup karakteristika pri svakoj podeli. Time se unosi raznovrsnost među stabla.
  3. **Agregacija**: Kod klasifikacionih zadataka, konačno predviđanje se dobija većinskim glasanjem na osnovu predviđanja svih stabala. Kod regresionih zadataka, konačno predviđanje je prosek predviđanja svih stabala.

<details>
<summary>Primer -- Random Forest za otkrivanje upada (NSL-KDD):</summary>
Koristićemo isti skup podataka NSL-KDD (binarno označen kao normalan ili anomalija) i trenirati Random Forest klasifikator. Očekujemo da će random forest raditi jednako dobro ili bolje od jednog decision tree-a, zahvaljujući tome što ansamblsko usrednjavanje smanjuje varijansu. Procenićemo ga pomoću istih metrika.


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

Случајна šuma obično postiže dobre rezultate na ovom zadatku detekcije upada. Možemo primetiti poboljšanje metrika kao što su F1 ili AUC u poređenju sa pojedinačnim stablom odlučivanja, naročito u odzivu ili preciznosti, u zavisnosti od podataka. To je u skladu sa shvatanjem da *„Random Forest (RF) je klasifikator ansambla i postiže dobre rezultate u poređenju sa drugim tradicionalnim klasifikatorima u efikasnoj klasifikaciji napada.”*.<sup>[[6]](#references)</sup> U kontekstu bezbednosnih operacija, model slučajne šume mogao bi pouzdanije da označava napade i istovremeno smanji broj lažnih alarma, zahvaljujući usrednjavanju velikog broja pravila odlučivanja. Važnost atributa koju izračunava šuma može nam pokazati koje mrežne karakteristike najviše ukazuju na napade (npr. određene mrežne usluge ili neuobičajen broj paketa).

</details>

### Mašine potpornih vektora (SVM)

Mašine potpornih vektora su moćni modeli nadgledanog učenja koji se prvenstveno koriste za klasifikaciju (kao i za regresiju u obliku SVR). SVM pokušava da pronađe **optimalnu razdvajajuću hiperravan** koja maksimizuje marginu između dve klase. Položaj ove hiperravni određuje samo podskup tačaka za obuku („potporni vektori” najbliži granici). Maksimizovanjem margine (rastojanja između potpornih vektora i hiperravni), SVM-ovi obično postižu dobru sposobnost generalizacije.<sup>[[8]](#references)</sup>

Ključna prednost SVM-a je mogućnost korišćenja **funkcija jezgra** za obradu nelinearnih odnosa. Podaci se mogu implicitno transformisati u višedimenzionalni prostor atributa u kojem možda postoji linearni razdvajač. Uobičajena jezgra uključuju polinomsko jezgro, funkciju radijalne osnove (RBF) i sigmoidno jezgro. Na primer, ako se klase mrežnog saobraćaja ne mogu linearno razdvojiti u izvornom prostoru atributa, RBF jezgro može ih preslikati u prostor veće dimenzije, gde SVM pronalazi linearnu podelu (koja odgovara nelinearnoj granici u izvornom prostoru). Mogućnost izbora različitih jezgara omogućava SVM-ovima da rešavaju raznovrsne probleme.

Poznato je da SVM-ovi dobro rade u situacijama sa visokodimenzionalnim prostorima atributa (kao što su tekstualni podaci ili nizovi opcode-ova zlonamernog softvera) i kada je broj atributa veliki u odnosu na broj uzoraka. Bili su popularni u mnogim ranim primenama u sajber-bezbednosti, kao što su klasifikacija zlonamernog softvera i detekcija upada zasnovana na anomalijama tokom 2000-ih, i često su pokazivali visoku tačnost.

Međutim, SVM-ovi se ne mogu lako skalirati na veoma velike skupove podataka (složenost obuke raste brže od broja uzoraka, a potrošnja memorije može biti velika jer je možda potrebno čuvati mnogo potpornih vektora). U praksi, za zadatke poput detekcije upada u mrežu sa milionima zapisa, SVM može biti prespor ako se ne koristi pažljivo uzorkovanje ili približne metode.

#### **Ključne karakteristike SVM-a:**

-   **Vrsta problema:** Klasifikacija (binarna ili višeklasna putem pristupa jedan-naspram-jedan/jedan-naspram-ostalih) i varijante za regresiju. Često se koristi za binarnu klasifikaciju sa jasnim razdvajanjem margine.

-   **Interpretabilnost:** Srednja — SVM-ovi nisu toliko interpretabilni kao stabla odlučivanja ili logistička regresija. Iako se može utvrditi koje su tačke podataka potporni vektori i steći određena predstava o tome koji atributi mogu biti uticajni (na osnovu težina u slučaju linearnog jezgra), u praksi se SVM-ovi (naročito oni sa nelinearnim jezgrima) tretiraju kao klasifikatori crne kutije.

-   **Prednosti:** Efikasni su u visokodimenzionalnim prostorima; mogu da modeluju složene granice odlučivanja pomoću trika jezgra; otporni su na prenaučenost ako se margina maksimizuje (naročito uz odgovarajući parametar regularizacije C); dobro rade čak i kada klase nisu razdvojene velikim rastojanjem (pronalaze najbolju kompromisnu granicu).

-   **Ograničenja:** **Računski su zahtevni** za velike skupove podataka (i obuka i predviđanje se slabo skaliraju sa porastom količine podataka). Zahtevaju pažljivo podešavanje parametara jezgra i regularizacije (C, tip jezgra, gama za RBF itd.). Ne pružaju direktno izlazne verovatnoće (mada se za dobijanje verovatnoća može koristiti Plattovo skaliranje). SVM-ovi takođe mogu biti osetljivi na izbor parametara jezgra — loš izbor može dovesti do nedovoljno ili prekomerno naučenog modela.

*Primene u sajber-bezbednosti:* SVM-ovi su korišćeni za **detekciju zlonamernog softvera** (npr. klasifikaciju datoteka na osnovu izdvojenih atributa ili nizova opcode-ova), **detekciju mrežnih anomalija** (klasifikaciju saobraćaja kao normalnog ili zlonamernog) i **detekciju phishing-a** (korišćenjem karakteristika URL-ova). Na primer, SVM može da uzme atribute imejla (broj pojavljivanja određenih ključnih reči, ocene reputacije pošiljaoca itd.) i klasifikuje ga kao phishing ili legitiman. Takođe su primenjivani za **detekciju upada** na skupovima atributa kao što je KDD, često uz visoku tačnost, ali po cenu većih računarskih troškova.

<details>
<summary>Primer -- SVM za klasifikaciju zlonamernog softvera:</summary>
Ponovo ćemo koristiti skup podataka o phishing veb-sajtovima, ovog puta sa SVM-om. Pošto SVM-ovi mogu biti spori, po potrebi ćemo koristiti podskup podataka za obuku (skup podataka sadrži oko 11 hiljada instanci, što SVM može razumno dobro da obradi). Koristićemo RBF jezgro, čest izbor za nelinearne podatke, i omogućićemo procene verovatnoće za izračunavanje ROC AUC-a.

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

Model SVM će dati metrike koje možemo da uporedimo sa logističkom regresijom na istom zadatku. Možda ćemo utvrditi da SVM postiže visoku tačnost i AUC ako se klase dobro razdvajaju na osnovu obeležja. S druge strane, ako skup podataka sadrži mnogo šuma ili se klase preklapaju, SVM možda neće značajno nadmašiti logističku regresiju. U praksi, SVM može da pruži bolje rezultate kada postoje složeni, nelinearni odnosi između obeležja i klasa -- RBF kernel može da uhvati zakrivljene granice odlučivanja koje bi logistička regresija propustila. Kao i kod svih modela, potrebno je pažljivo podesiti parametar `C` (regularizacija) i parametre kernela (kao što je `gamma` za RBF) da bi se uravnotežili pristrasnost i varijansa.

</details>

#### Razlike između logističke regresije i SVM-a

| Aspekt | **Logistička regresija** | **Support Vector Machines** |
|---|---|---|
| **Funkcija cilja** | Minimizuje **log-gubitak** (unakrsnu entropiju). | Maksimizuje **marginu** uz minimizaciju **hinge-gubitka**. |
| **Granica odlučivanja** | Pronalazi **hiperravan koja najbolje odgovara podacima** i modeluje _P(y\|x)_. | Pronalazi **hiperravan s maksimalnom marginom** (najveće rastojanje do najbližih tačaka). |
| **Izlaz** | **Probabilistički** – daje kalibrisane verovatnoće klasa pomoću σ(w·x + b). | **Deterministički** – vraća oznake klasa; za verovatnoće je potreban dodatni rad (npr. Plattovo skaliranje). |
| **Regularizacija** | L2 (podrazumevano) ili L1 direktno uravnotežuju nedovoljno i prekomerno prilagođavanje. | Parametar C predstavlja kompromis između širine margine i pogrešno klasifikovanih primera; parametri kernela dodaju složenost. |
| **Kerneli / nelinearnost** | Osnovni oblik je **linearan**; nelinearnost se dodaje inženjeringom obeležja. | Ugrađeni **kernel trik** (RBF, polinomski itd.) omogućava modelovanje složenih granica u prostoru velike dimenzionalnosti. |
| **Skalabilnost** | Rešava konveksnu optimizaciju u **O(nd)**; dobro radi sa veoma velikim n. | Obuka može zahtevati **O(n²–n³)** memorije/vremena bez specijalizovanih rešavača; manje je pogodna za veoma veliko n. |
| **Mogućnost tumačenja** | **Visoka** – težine pokazuju uticaj obeležja; odnos šansi je intuitivan. | **Niska** za nelinearne kernele; vektori podrške su retki, ali ih nije lako objasniti. |
| **Osetljivost na ekstremne vrednosti** | Koristi glatki log-gubitak → manje je osetljiva. | Hinge-gubitak sa tvrdom marginom može biti **osetljiv**; meka margina (C) ublažava problem. |
| **Tipični slučajevi upotrebe** | Kreditno ocenjivanje, medicinski rizik, A/B testiranje – kada su važne **verovatnoće i mogućnost objašnjenja**. | Klasifikacija slika/teksta, bioinformatika – kada su važne **složene granice** i **visokodimenzionalni podaci**. |

* **Ako su vam potrebni kalibrisane verovatnoće, mogućnost tumačenja ili rad sa ogromnim skupovima podataka — izaberite logističku regresiju.**
* **Ako vam je potreban prilagodljiv model koji može da obuhvati nelinearne odnose bez ručnog inženjeringa obeležja — izaberite SVM (sa kernelima).**
* Oba modela optimizuju konveksne funkcije cilja, pa su **globalni minimumi zagarantovani**, ali kerneli u SVM-u dodaju hiperparametre i računsku cenu.

### Naivni Bajes

Naivni Bajes je porodica **probabilističkih klasifikatora** zasnovanih na primeni Bajesove teoreme uz snažnu pretpostavku nezavisnosti između obeležja. Uprkos ovoj „naivnoj“ pretpostavci, naivni Bajes često radi iznenađujuće dobro u određenim primenama, naročito onima koje obuhvataju tekstualne ili kategorijalne podatke, kao što je otkrivanje neželjene pošte.<sup>[[9]](#references)</sup>


#### Bajesova teorema

Bajesova teorema je osnova klasifikatora naivnog Bajesa. Ona povezuje uslovne i marginalne verovatnoće slučajnih događaja. Formula je:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Gde:
- `P(A|B)` je posteriorna verovatnoća klase `A` na osnovu osobine `B`.
- `P(B|A)` je verodostojnost osobine `B` za klasu `A`.
- `P(A)` je prethodna verovatnoća klase `A`.
- `P(B)` je prethodna verovatnoća osobine `B`.

Na primer, ako želimo da klasifikujemo da li je tekst napisalo dete ili odrasla osoba, reči u tekstu možemo koristiti kao osobine. Na osnovu početnih podataka, Naive Bayes klasifikator će prethodno izračunati verovatnoće da se svaka reč pojavi u svakoj mogućoj klasi (dete ili odrasla osoba). Kada se zada novi tekst, izračunaće verovatnoću svake moguće klase na osnovu reči u tekstu i izabrati klasu sa najvećom verovatnoćom.

Kao što možete da vidite u ovom primeru, Naive Bayes klasifikator je veoma jednostavan i brz, ali pretpostavlja da su osobine nezavisne, što nije uvek slučaj sa podacima iz stvarnog sveta.


#### Tipovi Naive Bayes klasifikatora

Postoji nekoliko tipova Naive Bayes klasifikatora, u zavisnosti od tipa podataka i raspodele osobina:
- **Gaussian Naive Bayes**: Pretpostavlja da osobine prate Gaussian (normalnu) raspodelu. Pogodan je za kontinualne podatke.
- **Multinomial Naive Bayes**: Pretpostavlja da osobine prate multinomnu raspodelu. Pogodan je za diskretne podatke, kao što je broj pojavljivanja reči u klasifikaciji teksta.
- **Bernoulli Naive Bayes**: Pretpostavlja da su osobine binarne (0 ili 1). Pogodan je za binarne podatke, kao što je prisustvo ili odsustvo reči u klasifikaciji teksta.
- **Categorical Naive Bayes**: Pretpostavlja da su osobine kategoričke promenljive. Pogodan je za kategoričke podatke, kao što je klasifikacija voća na osnovu boje i oblika.


#### **Ključne karakteristike Naive Bayes-a:**

-   **Tip problema:** Klasifikacija (binarna ili sa više klasa). Često se koristi za zadatke klasifikacije teksta u sajberbezbednosti (spam, phishing itd.).

-   **Mogućnost tumačenja:** Srednja — nije ga tako lako direktno tumačiti kao stablo odlučivanja, ali se naučene verovatnoće mogu pregledati (npr. koje će se reči najverovatnije pojaviti u spam, a koje u ham emailovima). Oblik modela (verovatnoće svake osobine za datu klasu) može se razumeti kada je to potrebno.

-   **Prednosti:** Veoma brzo treniranje i predviđanje, čak i na velikim skupovima podataka (linearno u odnosu na broj instanci * broj osobina). Za pouzdanu procenu verovatnoća potrebno mu je relativno malo podataka, naročito uz odgovarajuće izglađivanje. Često je iznenađujuće precizan kao početni model, naročito kada osobine nezavisno doprinose dokazima za određenu klasu. Dobro radi sa visokodimenzionalnim podacima (npr. hiljadama osobina dobijenih iz teksta). Nije potrebno složeno podešavanje, osim zadavanja parametra izglađivanja.

-   **Ograničenja:** Pretpostavka o nezavisnosti može da ograniči preciznost ako su osobine veoma korelisane. Na primer, u mrežnim podacima osobine kao što su `src_bytes` i `dst_bytes` mogu biti korelisane; Naive Bayes neće uhvatiti tu međusobnu povezanost. Kada skup podataka postane veoma velik, izražajniji modeli (poput ansambala ili neuronskih mreža) mogu nadmašiti NB tako što će naučiti zavisnosti između osobina. Takođe, ako je za prepoznavanje napada potrebna određena kombinacija osobina (a ne samo svaka pojedinačna osobina nezavisno), NB će imati poteškoća.

> [!TIP]
> *Primene u sajberbezbednosti:* Klasična primena je **spam detekcija** — Naive Bayes je bio osnova ranih filtera za spam, koji su koristili učestalost određenih tokena (reči, fraza, IP adresa) za izračunavanje verovatnoće da je email spam. Koristi se i za **phishing detekciju emailova** i **klasifikaciju URL-ova**, gde prisustvo određenih ključnih reči ili karakteristika (kao što je "login.php" u URL-u ili `@` u putanji URL-a) doprinosi verovatnoći da je u pitanju phishing. U analizi malware-a može se zamisliti Naive Bayes klasifikator koji koristi prisustvo određenih API poziva ili dozvola u softveru da bi predvideo da li je u pitanju malware. Iako napredniji algoritmi često postižu bolje rezultate, Naive Bayes je i dalje dobar početni model zbog brzine i jednostavnosti.

<details>
<summary>Primer -- Naive Bayes za phishing detekciju:</summary>
Da bismo demonstrirali Naive Bayes, koristićemo Gaussian Naive Bayes na skupu podataka NSL-KDD za detekciju upada (sa binarnim oznakama). Gaussian NB će tretirati svaku osobinu kao da prati normalnu raspodelu za svaku klasu. Ovo je grubi izbor jer su mnoge mrežne osobine diskretne ili imaju izrazito asimetričnu raspodelu, ali pokazuje kako se NB primenjuje na podatke sa kontinualnim osobinama. Mogli bismo da izaberemo i Bernoulli NB za skup podataka sa binarnim osobinama (kao što je skup aktiviranih upozorenja), ali ćemo se zbog doslednosti zadržati na NSL-KDD-u.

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

Ovaj kod trenira Naive Bayes klasifikator za otkrivanje napada. Naive Bayes izračunava stvari kao što su `P(service=http | Attack)` i `P(Service=http | Normal)` na osnovu podataka za treniranje, uz pretpostavku da su obeležja međusobno nezavisna. Zatim koristi ove verovatnoće da klasifikuje nove konekcije kao normalne ili kao napade, na osnovu uočenih obeležja. Performanse NB-a na NSL-KDD-u možda neće biti tako dobre kao kod naprednijih modela (jer je pretpostavka o nezavisnosti obeležja narušena), ali su često solidne, a prednost je izuzetno velika brzina. U scenarijima kao što su filtriranje e-pošte u realnom vremenu ili početna trijaža URL-ova, Naive Bayes model može brzo da označi očigledno zlonamerne slučajeve uz malu potrošnju resursa.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors je jedan od najjednostavnijih algoritama mašinskog učenja. To je **neparametarska metoda zasnovana na instancama** koja predviđanja zasniva na sličnosti sa primerima iz skupa za treniranje. Ideja klasifikacije je sledeća: da bi klasifikovao novu tačku podataka, algoritam pronalazi **k** najbližih tačaka u podacima za treniranje (njene „najbliže susede“) i dodeljuje joj klasu koja je najzastupljenija među tim susedima. „Bliskost“ se određuje metrikom rastojanja, obično Euklidskim rastojanjem za numeričke podatke (za različite tipove obeležja ili probleme mogu se koristiti i druge metrike rastojanja).<sup>[[10]](#references)</sup>

K-NN ne zahteva *eksplicitno treniranje* -- faza „treniranja“ svodi se na čuvanje skupa podataka. Sav posao se obavlja tokom upita (predviđanja): algoritam mora da izračuna rastojanja od tačke upita do svih tačaka za treniranje kako bi pronašao najbliže. Zbog toga je vreme predviđanja **linearno u odnosu na broj uzoraka za treniranje**, što može biti skupo za velike skupove podataka. Zbog toga je k-NN najpogodniji za manje skupove podataka ili scenarije u kojima možete da napravite kompromis između memorije i brzine, s jedne strane, i jednostavnosti, s druge.

Uprkos jednostavnosti, k-NN može da modeluje veoma složene granice odlučivanja (pošto granica odlučivanja u suštini može imati bilo koji oblik koji određuje raspodela primera). Dobre rezultate obično postiže kada je granica odlučivanja veoma nepravilna i kada ima mnogo podataka -- u suštini, prepušta podacima da „govore sami za sebe“. Međutim, u visokodimenzionalnim prostorima metrike rastojanja mogu postati manje smislene (prokletstvo dimenzionalnosti), pa se ova metoda može suočiti s poteškoćama ako nema ogroman broj uzoraka.

*Primene u sajberbezbednosti:* k-NN se koristi za detekciju anomalija -- na primer, sistem za detekciju upada može da označi mrežni događaj kao zlonameran ako je većina njegovih najbližih suseda (prethodnih događaja) bila zlonamerna. Ako se normalan saobraćaj grupiše u klastere, a napadi predstavljaju izdvojene tačke, K-NN pristup (sa k=1 ili malim k) u suštini omogućava **detekciju anomalija pomoću najbližeg suseda**. K-NN se koristio i za klasifikaciju porodica malware-a pomoću binarnih vektora obeležja: nova datoteka može da se klasifikuje kao pripadnik određene porodice malware-a ako je veoma bliska (u prostoru obeležja) poznatim primerima te porodice. U praksi se k-NN ne koristi toliko često kao skalabilniji algoritmi, ali je konceptualno jednostavan i ponekad se koristi kao početni reper ili za probleme manjeg obima.

#### **Ključne karakteristike k-NN-a:**

-   **Tip problema:** Klasifikacija (postoje i varijante za regresiju). To je metoda *lenjog učenja* -- ne postoji eksplicitno prilagođavanje modela.

-   **Interpretabilnost:** Niska do srednja -- ne postoji globalni model niti sažeto objašnjenje, ali se rezultati mogu tumačiti pregledom najbližih suseda koji su uticali na odluku (npr. „ovaj mrežni tok je klasifikovan kao zlonameran jer je sličan ovim trima poznatim zlonamernim tokovima“). Dakle, objašnjenja mogu biti zasnovana na primerima.

-   **Prednosti:** Veoma je jednostavan za implementaciju i razumevanje. Ne pravi pretpostavke o raspodeli podataka (neparametarski je). Prirodno podržava probleme sa više klasa. **Prilagodljiv** je u smislu da granice odlučivanja mogu biti veoma složene i oblikovane raspodelom podataka.

-   **Ograničenja:** Predviđanje može biti sporo za velike skupove podataka (mora da izračuna veliki broj rastojanja). Zahteva mnogo memorije -- čuva sve podatke za treniranje. Performanse opadaju u visokodimenzionalnim prostorima obeležja jer sve tačke imaju tendenciju da budu gotovo jednako udaljene (zbog čega pojam „najbližeg“ postaje manje smislen). Potrebno je pravilno izabrati *k* (broj suseda) -- premalo k može dovesti do šumovitih rezultata, a preveliko k može obuhvatiti nerelevantne tačke iz drugih klasa. Takođe, obeležja treba pravilno skalirati jer su proračuni rastojanja osetljivi na skalu.

<details>
<summary>Primer -- k-NN za otkrivanje phishing napada:</summary>

Ponovo ćemo koristiti NSL-KDD (binarna klasifikacija). Pošto je k-NN računarski zahtevan, koristićemo podskup podataka za treniranje kako bi ovaj prikaz ostao izvodljiv. Uzećemo, recimo, 20.000 uzoraka za treniranje od ukupno 125.000 i koristićemo k=5 suseda. Nakon treniranja (što se zapravo svodi na čuvanje podataka), procenićemo rezultate na testnom skupu. Takođe ćemo skalirati obeležja za izračunavanje rastojanja kako bismo sprečili da jedno obeležje dominira zbog svoje skale.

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

Model k-NN će klasifikovati vezu tako što će pogledati 5 najbližih veza u podskupu skupa za obuku. Ako su, na primer, 4 od tih suseda napadi (anomalije), a 1 je normalan, nova veza će biti klasifikovana kao napad. Performanse mogu biti solidne, mada često nisu toliko dobre kao kod dobro podešenih modela Random Forest ili SVM na istim podacima. Međutim, k-NN ponekad može da se istakne kada su raspodele klasa veoma nepravilne i složene — praktično funkcionišući kao pretraga zasnovana na memoriji. U sajberbezbednosti, k-NN (sa k=1 ili malim k) može da se koristi za otkrivanje poznatih obrazaca napada na osnovu primera ili kao komponenta složenijih sistema (npr. za grupisanje, a zatim klasifikaciju na osnovu pripadnosti grupi).
</details>

### Mašine za gradijentno pojačavanje (npr., XGBoost)

Mašine za gradijentno pojačavanje spadaju među najmoćnije algoritme za strukturirane podatke. **Gradijentno pojačavanje** označava tehniku sekvencijalne izgradnje ansambla slabih modela (često stabala odlučivanja), pri čemu svaki novi model ispravlja greške prethodnog ansambla. Za razliku od bagginga (Random Forest), gde se stabla grade paralelno i zatim usrednjavaju, boosting gradi stabla *jedno po jedno*, pri čemu se svako više usredsređuje na primere koje su prethodna stabla pogrešno predvidela.<sup>[[11]](#references)</sup>

Najpopularnije implementacije poslednjih godina su **XGBoost**, **LightGBM** i **CatBoost**; sve su to biblioteke za gradijentno pojačavanje stablima odlučivanja (GBDT). Izuzetno su uspešne na takmičenjima i u primenama mašinskog učenja, često **postižući vrhunske rezultate na tabelarnim skupovima podataka**. U sajberbezbednosti, istraživači i stručnjaci koristili su stabla pojačana gradijentom za zadatke kao što su **otkrivanje malware-a** (pomoću obeležja izdvojenih iz datoteka ili ponašanja tokom izvršavanja) i **otkrivanje upada u mrežu**. Na primer, model gradijentnog pojačavanja može da kombinuje mnoga slaba pravila (stabla), poput „ako ima mnogo SYN paketa i neuobičajen port -> verovatno je u pitanju skeniranje“, u snažan objedinjeni detektor koji uzima u obzir mnoge suptilne obrasce.

Zašto su stabla pojačana gradijentom toliko efikasna? Svako stablo u nizu obučava se na *preostalim greškama* (gradijentima) predviđanja trenutnog ansambla. Na taj način model postepeno **„pojačava“** oblasti u kojima je slab. Korišćenje stabala odlučivanja kao osnovnih modela omogućava konačnom modelu da obuhvati složene interakcije i nelinearne odnose. Pored toga, boosting po prirodi ima oblik ugrađene regularizacije: dodavanjem mnogih malih stabala (i korišćenjem stope učenja za skaliranje njihovih doprinosa), često dobro generalizuje bez preteranog prilagođavanja, pod uslovom da su izabrani odgovarajući parametri.

#### **Ključne karakteristike gradijentnog pojačavanja:**

-   **Tip problema:** Pre svega klasifikacija i regresija. U oblasti bezbednosti, obično se koristi klasifikacija (npr. binarna klasifikacija veze ili datoteke). Podržava binarne i višeklasne probleme (uz odgovarajuću funkciju gubitka), pa čak i probleme rangiranja.

-   **Interpretabilnost:** Niska do srednja. Iako je jedno stablo pojačano gradijentom malo, ceo model može imati stotine stabala i nije razumljiv ljudima kao celina. Međutim, kao i Random Forest, može da pruži ocene važnosti obeležja, a alati poput SHAP-a (SHapley Additive exPlanations) mogu donekle da se koriste za tumačenje pojedinačnih predviđanja.

-   **Prednosti:** Često je **algoritam sa najboljim performansama** za strukturirane/tabelarne podatke. Može da otkrije složene obrasce i interakcije. Nudi mnogo parametara za podešavanje (broj stabala, dubina stabala, stopa učenja, termini regularizacije) kojima se može prilagoditi složenost modela i sprečiti preterano prilagođavanje. Savremene implementacije su optimizovane za brzinu (npr. XGBoost koristi informacije o gradijentima drugog reda i efikasne strukture podataka). Obično bolje obrađuje neuravnotežene podatke kada se kombinuje sa odgovarajućim funkcijama gubitka ili podešavanjem težina uzoraka.

-   **Ograničenja:** Podešavanje je složenije nego kod jednostavnijih modela; obuka može biti spora ako su stabla duboka ili ih ima mnogo (mada je obično i dalje brža od obuke uporedive duboke neuronske mreže na istim podacima). Model može da se previše prilagodi ako nije dobro podešen (npr. previše dubokih stabala uz nedovoljnu regularizaciju). Zbog velikog broja hiperparametara, efikasno korišćenje gradijentnog pojačavanja može zahtevati više stručnosti ili eksperimentisanja. Takođe, kao i metode zasnovane na stablima, ne obrađuje inherentno veoma retke visokodimenzionalne podatke tako efikasno kao linearni modeli ili Naive Bayes (iako se i dalje može primeniti, npr. u klasifikaciji teksta, ali možda nije prvi izbor bez inženjeringa obeležja).

> [!TIP]
> *Primene u sajberbezbednosti:* Gotovo svuda gde bi se moglo koristiti stablo odlučivanja ili random forest, model gradijentnog pojačavanja mogao bi da postigne veću tačnost. Na primer, na takmičenjima za **Microsoftovo otkrivanje malware-a** često se intenzivno koristio XGBoost nad inženjerski obrađenim obeležjima iz binarnih datoteka. Istraživanja **otkrivanja upada u mrežu** često beleže najbolje rezultate pomoću GBDT modela (npr. XGBoost na skupovima podataka CIC-IDS2017 ili UNSW-NB15). Ovi modeli mogu da koriste širok raspon obeležja (tipove protokola, učestalost određenih događaja, statistička obeležja saobraćaja itd.) i da ih kombinuju radi otkrivanja pretnji. Pri otkrivanju phishinga, gradijentno pojačavanje može da kombinuje leksička obeležja URL-ova, obeležja reputacije domena i obeležja sadržaja stranice, čime postiže veoma visoku tačnost. Pristup ansambla pomaže u obuhvatanju mnogih rubnih slučajeva i suptilnosti u podacima.

<details>
<summary>Primer -- XGBoost za otkrivanje phishinga:</summary>
Koristićemo klasifikator gradijentnog pojačavanja na skupu podataka za phishing. Radi jednostavnosti i samostalnosti primera, koristićemo `sklearn.ensemble.GradientBoostingClassifier` (koji je sporija, ali jednostavna implementacija). Uobičajeno bi se koristile biblioteke `xgboost` ili `lightgbm` radi boljih performansi i dodatnih mogućnosti. Obučićemo model i proceniti ga na sličan način kao ranije.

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

Model Gradient Boosting će verovatno postići veoma visoku tačnost i AUC na ovom phishing skupu podataka (uz pravilno podešavanje, ovi modeli često mogu da premaše 95% tačnosti na takvim podacima, kao što je prikazano u literaturi). Ovo pokazuje zašto se GBDT modeli smatraju *„najnaprednijim modelom za tabelarne skupove podataka“* — često nadmašuju jednostavnije algoritme jer mogu da prepoznaju složene obrasce.<sup>[[11]](#references)</sup> U kontekstu sajber bezbednosti, to bi moglo da znači otkrivanje većeg broja phishing sajtova ili napada uz manje propuštenih slučajeva. Naravno, treba biti oprezan zbog preprilagođavanja — prilikom razvoja takvog modela za primenu obično bismo koristili tehnike kao što je unakrsna validacija i pratili performanse na validacionom skupu.

</details>

### Kombinovanje modela: Ensemble Learning i Stacking

Ensemble learning je strategija **kombinovanja više modela** radi poboljšanja ukupnih performansi. Već smo videli konkretne ensemble metode: Random Forest (ensemble stabala pomoću bagginga) i Gradient Boosting (ensemble stabala pomoću sekvencijalnog boosting-a). Međutim, ensemble modeli mogu da se kreiraju i na druge načine, na primer pomoću **voting ensemble** pristupa ili **stacked generalization (stacking)**. Osnovna ideja je da različiti modeli mogu da prepoznaju različite obrasce ili imaju različite slabosti; njihovim kombinovanjem možemo da **nadoknadimo greške svakog modela prednostima drugog**.<sup>[[12]](#references)</sup>

-   **Voting Ensemble:** Kod jednostavnog voting classifier-a, treniramo više različitih modela (recimo, logistic regression, decision tree i SVM) i oni glasaju za konačno predviđanje (većinski glas za klasifikaciju). Ako glasove ponderišemo (npr. veću težinu damo tačnijim modelima), dobijamo ponderisano glasanje. Ovo obično poboljšava performanse kada su pojedinačni modeli dovoljno dobri i nezavisni — ensemble smanjuje rizik od greške pojedinačnog modela jer je drugi modeli mogu ispraviti. To je kao da imamo panel stručnjaka umesto samo jednog mišljenja.

-   **Stacking (Stacked Ensemble):** Stacking ide korak dalje. Umesto jednostavnog glasanja, trenira **meta-model** da **nauči kako najbolje da kombinuje predviđanja** osnovnih modela. Na primer, treniramo 3 različita classifier-a (base learner-a), a zatim njihove izlaze (ili verovatnoće) prosleđujemo meta-classifier-u (često jednostavnom modelu kao što je logistic regression), koji uči kako da ih optimalno kombinuje. Meta-model se trenira na validacionom skupu ili pomoću unakrsne validacije kako bi se izbeglo preprilagođavanje. Stacking često može da nadmaši jednostavno glasanje jer uči *kojim modelima više verovati u datim okolnostima*. U sajber bezbednosti, jedan model može biti bolji u otkrivanju mrežnih skeniranja, dok drugi bolje otkriva malware beaconing; stacking model bi mogao da nauči kada treba da se osloni na svaki od njih.

Ensemble modeli, bilo da se zasnivaju na glasanju ili na stacking-u, obično **poboljšavaju tačnost** i robusnost. Nedostatak su povećana složenost i ponekad slabija interpretabilnost (iako neki ensemble pristupi, kao što je prosek decision tree modela, i dalje mogu da pruže određeni uvid, npr. kroz važnost karakteristika). U praksi, ako operativna ograničenja to dozvoljavaju, korišćenje ensemble modela može da dovede do viših stopa detekcije. Mnoga pobednička rešenja na sajber-bezbednosnim izazovima (i na Kaggle takmičenjima uopšte) koriste ensemble tehnike da bi izvukla i poslednji delić performansi.

<details>
<summary>Primer -- Voting Ensemble za otkrivanje phishinga:</summary>
Da bismo ilustrovali stacking modela, kombinovaćemo neke od modela o kojima smo govorili na phishing skupu podataka. Koristićemo logistic regression, decision tree i k-NN kao osnovne learner-e, a Random Forest kao meta-learner za objedinjavanje njihovih predviđanja. Meta-learner će se trenirati na izlazima osnovnih learner-a (uz unakrsnu validaciju na trening skupu). Očekujemo da će stacked model imati iste ili neznatno bolje performanse od pojedinačnih modela.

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
Stekovani ansambl koristi komplementarne prednosti osnovnih modela. Na primer, logistic regression može da obradi linearne aspekte podataka, decision tree može da prepozna specifične interakcije nalik pravilima, a k-NN može da bude naročito dobar u lokalnim oblastima prostora obeležja. Metamodel (ovde random forest) može da nauči kako da odmeri ove ulaze. Dobijene metrike često pokazuju poboljšanje (makar i blago) u odnosu na metrike bilo kog pojedinačnog modela. U našem primeru phishing napada, ako je F1 vrednost logistic regression modela bila, recimo, 0.95, a stabla 0.94, stekovani ansambl mogao bi da dostigne 0.96 tako što bi nadoknadio greške svakog od modela.

Metode ansambla kao što je ova ilustruju načelo da *„kombinovanje više modela obično dovodi do bolje generalizacije“*.<sup>[[12]](#references)</sup> U sajber-bezbednosti, ovo se može primeniti korišćenjem više mehanizama za detekciju (jedan može da se zasniva na pravilima, drugi na mašinskom učenju, a treći na anomalijama), uz sloj koji objedinjuje njihova upozorenja -- što je praktično oblik ansambla -- kako bi doneo konačnu odluku sa većom pouzdanošću. Prilikom uvođenja takvih sistema, treba uzeti u obzir dodatnu složenost i obezbediti da ansambl ne postane pretežak za upravljanje ili objašnjavanje. Međutim, sa stanovišta tačnosti, ansambli i stacking predstavljaju moćne alate za poboljšanje performansi modela.

</details>

Pristupi zasnovani na neuronskim mrežama, opisani na stranici [deep-learning page](AI-Deep-Learning.md), mogu da dopune ove klasične modele za detekciju upada kada skup podataka i budžet za računarske resurse opravdavaju dodatnu složenost.<sup>[[13]](#references)</sup>

## References

- [1] [Veštačka inteligencija i mašinsko učenje u sajber-bezbednosti - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Objašnjenje linearne regresije - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistička regresija - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - „Klasifikacija phishing napada i veb-sajtova korišćenjem mašinskog učenja i više skupova podataka (uporedna analiza)”](https://arxiv.org/pdf/2101.02552)
- [5] [Stablo odlučivanja - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - „Detekcija napada uskraćivanja usluge korišćenjem klasifikatora Random Forest sa informacijskom dobiti”](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - „Analiza performansi modela mašinskog učenja za sistem za detekciju upada korišćenjem tehnike izbora obeležja Gini Impurity-based Weighted Random Forest (GIWRF)”](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Šta je Support Vector Machine? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Filtriranje neželjene pošte pomoću Naive Bayes metode - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [Šta je k-Nearest Neighbors (KNN)? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT bez misterije: kako funkcionišu LightGBM, XGBoost i CatBoost - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ansambl učenja: poboljšanje performansi modela kombinovanjem prednosti - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Kako duboko učenje unapređuje sisteme za detekciju upada](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
