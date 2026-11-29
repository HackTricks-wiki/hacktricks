# Algorytmy uczenia nadzorowanego

{{#include ../banners/hacktricks-training.md}}

## Podstawowe informacje

Uczenie nadzorowane wykorzystuje oznakowane dane do trenowania modeli, które mogą przewidywać wyniki dla nowych, wcześniej niewidzianych danych wejściowych. W cyberbezpieczeństwie uczenie maszynowe nadzorowane jest szeroko stosowane w takich zadaniach jak wykrywanie włamań (klasyfikowanie ruchu sieciowego jako *normalnego* lub *atakującego*), wykrywanie malware (odróżnianie złośliwego oprogramowania od nieszkodliwego), wykrywanie phishingu (identyfikowanie fałszywych stron internetowych lub wiadomości e-mail) oraz filtrowanie spamu.<sup>[[1]](#references)</sup> Każdy algorytm ma swoje mocne strony i sprawdza się w różnych typach problemów (klasyfikacja lub regresja). Poniżej omawiamy najważniejsze algorytmy uczenia nadzorowanego, wyjaśniamy, jak działają, i pokazujemy ich zastosowanie na rzeczywistych zbiorach danych z zakresu cyberbezpieczeństwa. Omawiamy też, jak łączenie modeli (uczenie zespołowe) często może poprawić skuteczność predykcji.

## Algorytmy

-   **Regresja liniowa:** Podstawowy algorytm regresji, który przewiduje wartości liczbowe przez dopasowanie do danych równania liniowego.

-   **Regresja logistyczna:** Algorytm klasyfikacji (mimo nazwy), który wykorzystuje funkcję logistyczną do modelowania prawdopodobieństwa wyniku binarnego.

-   **Drzewa decyzyjne:** Modele o strukturze drzewa, które dzielą dane na podstawie cech, aby dokonywać predykcji; często stosowane ze względu na łatwość interpretacji.

-   **Lasy losowe:** Zespół drzew decyzyjnych (z wykorzystaniem baggingu), który zwiększa dokładność i ogranicza przeuczenie.

-   **Maszyny wektorów nośnych (SVM):** Klasyfikatory maksymalizujące margines, które znajdują optymalną hiperpłaszczyznę rozdzielającą; mogą wykorzystywać jądra do pracy z danymi nieliniowymi.

-   **Naiwny Bayes:** Klasyfikator probabilistyczny oparty na twierdzeniu Bayesa i założeniu niezależności cech, znany z zastosowania w filtrowaniu spamu.

-   **k najbliższych sąsiadów (k-NN):** Prosty klasyfikator „oparty na instancjach”, który przypisuje próbce etykietę na podstawie klasy większościowej jej najbliższych sąsiadów.

-   **Algorytmy gradient boosting:** Modele zespołowe (np. XGBoost, LightGBM), które budują silny predyktor, sekwencyjnie dodając słabsze modele (zwykle drzewa decyzyjne).

Każda z poniższych sekcji zawiera ulepszony opis algorytmu i **przykład kodu w Pythonie** wykorzystujący biblioteki takie jak `pandas` i `scikit-learn` (oraz `PyTorch` w przykładzie z siecią neuronową). Przykłady korzystają z publicznie dostępnych zbiorów danych dotyczących cyberbezpieczeństwa (takich jak NSL-KDD do wykrywania włamań i zbiór danych dotyczący stron phishingowych) oraz mają spójną strukturę:

1.  **Wczytaj zbiór danych** (pobierz go przez URL, jeśli jest dostępny).

2.  **Wstępnie przetwórz dane** (np. zakoduj cechy kategoryczne, przeskaluj wartości, podziel dane na zbiory treningowy i testowy).

3.  **Wytrenuj model** na danych treningowych.

4.  **Oceń model** na zbiorze testowym, korzystając z metryk: accuracy, precision, recall, F1-score i ROC AUC w przypadku klasyfikacji (oraz błędu średniokwadratowego w przypadku regresji).

Przyjrzyjmy się poszczególnym algorytmom:

### Regresja liniowa

Regresja liniowa to algorytm **regresji** służący do przewidywania ciągłych wartości liczbowych. Zakłada liniową zależność między cechami wejściowymi (zmiennymi niezależnymi) a wynikiem (zmienną zależną). Model próbuje dopasować prostą (lub hiperpłaszczyznę w wyższych wymiarach), która najlepiej opisuje zależność między cechami a wartością docelową. Zwykle osiąga się to przez minimalizowanie sumy kwadratów różnic między wartościami przewidywanymi a rzeczywistymi (metoda zwykłych najmniejszych kwadratów).<sup>[[2]](#references)</sup>

Najprościej można przedstawić regresję liniową za pomocą prostej:

```plaintext
y = mx + b
```

Gdzie:

- `y` to przewidywana wartość (wynik)
- `m` to nachylenie prostej (współczynnik)
- `x` to cecha wejściowa
- `b` to punkt przecięcia z osią y

Celem regresji liniowej jest znalezienie najlepiej dopasowanej prostej, która minimalizuje różnicę między przewidywanymi wartościami a rzeczywistymi wartościami w zbiorze danych. Oczywiście, to bardzo proste — byłaby to prosta oddzielająca 2 kategorie, ale po dodaniu większej liczby wymiarów prosta staje się bardziej złożona:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Zastosowania w cyberbezpieczeństwie:* Sama regresja liniowa jest rzadziej stosowana do podstawowych zadań z zakresu bezpieczeństwa (które często polegają na klasyfikacji), ale można jej użyć do przewidywania wartości liczbowych. Można na przykład wykorzystać regresję liniową do **przewidywania natężenia ruchu sieciowego** lub **szacowania liczby ataków w danym okresie** na podstawie danych historycznych. Może też przewidywać poziom ryzyka lub oczekiwany czas do wykrycia ataku na podstawie określonych parametrów systemu. W praktyce do wykrywania włamań lub malware częściej używa się algorytmów klasyfikacji (takich jak regresja logistyczna lub drzewa), ale regresja liniowa stanowi podstawę i jest przydatna w analizach ukierunkowanych na regresję.

#### **Kluczowe cechy regresji liniowej:**

-   **Rodzaj problemu:** Regresja (przewidywanie wartości ciągłych). Nie nadaje się do bezpośredniej klasyfikacji, chyba że do wyniku zastosuje się próg.

-   **Interpretowalność:** Wysoka -- współczynniki są proste do interpretacji i pokazują liniowy wpływ każdej cechy.

-   **Zalety:** Prosta i szybka; stanowi dobry punkt odniesienia dla zadań regresji; sprawdza się, gdy rzeczywista zależność jest w przybliżeniu liniowa.

-   **Ograniczenia:** Nie odwzorowuje złożonych ani nieliniowych zależności (bez ręcznego projektowania cech); może prowadzić do niedouczenia, gdy zależności są nieliniowe; jest wrażliwa na wartości odstające, które mogą zniekształcać wyniki.

-   **Wyznaczanie najlepszego dopasowania:** Aby znaleźć najlepiej dopasowaną linię oddzielającą możliwe kategorie, stosujemy metodę zwaną **zwykłą metodą najmniejszych kwadratów (OLS)**. Metoda ta minimalizuje sumę kwadratów różnic między wartościami obserwowanymi a wartościami przewidywanymi przez model liniowy.

<details>
<summary>Przykład -- przewidywanie czasu trwania połączenia (regresja) w zbiorze danych o włamaniach
</summary>
Poniżej pokazujemy regresję liniową na przykładzie zbioru danych NSL-KDD z zakresu cyberbezpieczeństwa. Potraktujemy to jako problem regresji, przewidując `duration` połączeń sieciowych na podstawie innych cech. (W rzeczywistości `duration` jest jedną z cech zbioru NSL-KDD; używamy jej tutaj wyłącznie, aby zilustrować regresję). Wczytujemy zbiór danych, wstępnie go przetwarzamy (kodujemy cechy kategorialne), trenujemy model regresji liniowej i oceniamy błąd średniokwadratowy (MSE) oraz wynik R² na zbiorze testowym.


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

W tym przykładzie model regresji liniowej próbuje przewidzieć `duration` połączenia na podstawie innych cech sieci. Wydajność mierzymy za pomocą błędu średniokwadratowego (MSE) i R². Wartość R² bliska 1,0 oznaczałaby, że model wyjaśnia większość wariancji `duration`, natomiast niska lub ujemna wartość R² wskazuje na słabe dopasowanie. (Nie zdziw się, jeśli wartość R² będzie tutaj niska — przewidywanie `duration` na podstawie podanych cech może być trudne, a regresja liniowa może nie uchwycić wzorców, jeśli są złożone.)
</details>

### Regresja logistyczna

Regresja logistyczna to algorytm **klasyfikacji**, który modeluje prawdopodobieństwo, że dana instancja należy do określonej klasy (zazwyczaj klasy „pozytywnej”). Mimo swojej nazwy regresja *logistyczna* służy do przewidywania wyników dyskretnych (w przeciwieństwie do regresji liniowej, która jest przeznaczona do wyników ciągłych). Stosuje się ją zwłaszcza do **klasyfikacji binarnej** (dwóch klas, np. złośliwej i nieszkodliwej), ale można ją rozszerzyć na problemy wieloklasowe (za pomocą softmax lub podejścia one-vs-rest).<sup>[[3]](#references)</sup>

Regresja logistyczna wykorzystuje funkcję logistyczną (znaną również jako funkcja sigmoid) do przekształcania przewidywanych wartości w prawdopodobieństwa. Funkcja sigmoid przyjmuje wartości z przedziału od 0 do 1 i rośnie po krzywej w kształcie litery S, zgodnie z potrzebami klasyfikacji, co sprawia, że jest przydatna w zadaniach klasyfikacji binarnej. Dlatego każda cecha każdego wejścia jest mnożona przez przypisaną jej wagę, a wynik jest przekazywany do funkcji sigmoid, która zwraca prawdopodobieństwo:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Where:

- `p(y=1|x)` to prawdopodobieństwo, że wyjściowa wartość `y` wynosi 1 przy wejściu `x`
- `e` to podstawa logarytmu naturalnego
- `z` to liniowa kombinacja cech wejściowych, zwykle zapisywana jako `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Zauważ, że w najprostszej postaci jest to linia prosta, ale w bardziej złożonych przypadkach staje się hiperpłaszczyzną o wielu wymiarach (po jednym na każdą cechę).

> [!TIP]
> *Zastosowania w cyberbezpieczeństwie:* Wiele problemów związanych z bezpieczeństwem sprowadza się do decyzji tak/nie, dlatego regresja logistyczna jest szeroko stosowana. Na przykład system wykrywania włamań może używać regresji logistycznej do określenia, czy połączenie sieciowe jest atakiem, na podstawie jego cech. W wykrywaniu phishingu regresja logistyczna może połączyć cechy strony internetowej (długość URL-a, obecność symbolu „@” itp.), aby obliczyć prawdopodobieństwo phishingu. Była używana we wczesnych filtrach antyspamowych i nadal stanowi mocny model bazowy dla wielu zadań klasyfikacyjnych.

#### Regresja logistyczna w klasyfikacji niebinarnej

Regresja logistyczna jest przeznaczona do klasyfikacji binarnej, ale można ją rozszerzyć na problemy wieloklasowe za pomocą technik takich jak **one-vs-rest** (OvR) lub **regresja softmax**. W OvR dla każdej klasy trenuje się osobny model regresji logistycznej, traktując ją jako klasę pozytywną, a wszystkie pozostałe jako negatywne. Klasa z najwyższym przewidywanym prawdopodobieństwem jest wybierana jako wynik końcowy. Regresja softmax uogólnia regresję logistyczną na wiele klas, stosując funkcję softmax do warstwy wyjściowej i zwracając rozkład prawdopodobieństwa dla wszystkich klas.

#### **Kluczowe cechy regresji logistycznej:**

-   **Typ problemu:** Klasyfikacja (zwykle binarna). Model przewiduje prawdopodobieństwo klasy pozytywnej.

-   **Interpretowalność:** Wysoka — podobnie jak w regresji liniowej, współczynniki cech mogą wskazywać, jak poszczególne cechy wpływają na logarytm ilorazu szans wyniku. Ta przejrzystość jest często ceniona w bezpieczeństwie, ponieważ pomaga zrozumieć, które czynniki przyczyniają się do wygenerowania alertu.

-   **Zalety:** Prosta i szybka w trenowaniu; dobrze działa, gdy zależność między cechami a logarytmem ilorazu szans wyniku jest liniowa. Zwraca prawdopodobieństwa, umożliwiając ocenę ryzyka. Przy odpowiedniej regularyzacji dobrze uogólnia i lepiej radzi sobie ze współliniowością niż zwykła regresja liniowa.

-   **Ograniczenia:** Zakłada liniową granicę decyzyjną w przestrzeni cech (nie sprawdza się, gdy rzeczywista granica jest złożona lub nieliniowa). Może działać gorzej w problemach, w których kluczowe są interakcje lub efekty nieliniowe, chyba że ręcznie dodasz cechy wielomianowe lub interakcyjne. Regresja logistyczna jest też mniej skuteczna, gdy klas nie da się łatwo rozdzielić liniową kombinacją cech.


<details>
<summary>Przykład — wykrywanie phishingowych stron internetowych za pomocą regresji logistycznej:</summary>

Użyjemy **Phishing Websites Dataset** (z repozytorium UCI), który zawiera wyodrębnione cechy stron internetowych (na przykład informację, czy URL zawiera adres IP, wiek domeny, obecność podejrzanych elementów w HTML itp.) oraz etykietę wskazującą, czy strona jest phishingowa, czy legalna.<sup>[[4]](#references)</sup> Trenujemy model regresji logistycznej do klasyfikowania stron internetowych, a następnie oceniamy jego dokładność, precyzję, czułość, wynik F1 i ROC AUC na zbiorze testowym.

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

W tym przykładzie wykrywania phishingu regresja logistyczna oblicza prawdopodobieństwo, że każda witryna jest phishingowa. Ocena dokładności, precyzji, czułości i miary F1 pozwala nam ocenić skuteczność modelu. Na przykład wysoka czułość oznaczałaby, że model wykrywa większość witryn phishingowych (co jest ważne dla bezpieczeństwa, aby ograniczyć liczbę przeoczonych ataków), a wysoka precyzja oznacza, że generuje niewiele fałszywych alarmów (co jest ważne, by uniknąć zmęczenia analityków). ROC AUC (pole pod krzywą ROC) to miara skuteczności niezależna od progu (1.0 oznacza wynik idealny, a 0.5 — nie lepszy niż losowy). Regresja logistyczna często dobrze sprawdza się w takich zadaniach, ale jeśli granica decyzyjna między witrynami phishingowymi a legalnymi jest złożona, mogą być potrzebne bardziej zaawansowane modele nieliniowe.

</details>

### Drzewa decyzyjne

Drzewo decyzyjne to wszechstronny **algorytm uczenia nadzorowanego**, który można stosować zarówno do zadań klasyfikacji, jak i regresji. Uczy się hierarchicznego modelu przypominającego drzewo, który przedstawia decyzje podejmowane na podstawie cech danych. Każdy węzeł wewnętrzny drzewa reprezentuje test określonej cechy, każda gałąź — wynik tego testu, a każdy węzeł liściowy — przewidywaną klasę (w przypadku klasyfikacji) lub wartość (w przypadku regresji).<sup>[[5]](#references)</sup>

Do budowania drzewa algorytmy takie jak CART (Classification and Regression Tree) wykorzystują miary, takie jak **nieczystość Giniego** lub **przyrost informacji (entropia)**, aby na każdym etapie wybrać najlepszą cechę i próg podziału danych. Celem każdego podziału jest rozdzielenie danych tak, by zwiększyć jednorodność zmiennej docelowej w powstałych podzbiorach (w przypadku klasyfikacji dąży się do tego, by każdy węzeł był jak najbardziej jednorodny i zawierał głównie jedną klasę).

Drzewa decyzyjne są **wysoce interpretowalne** — można prześledzić ścieżkę od korzenia do liścia, aby zrozumieć logikę stojącą za przewidywaniem (np. *„JEŚLI `service = telnet` ORAZ `src_bytes > 1000` ORAZ `failed_logins > 3`, TO zaklasyfikuj jako atak”*). Jest to przydatne w cyberbezpieczeństwie, ponieważ pozwala wyjaśnić, dlaczego wygenerowano dany alert. Drzewa mogą naturalnie obsługiwać zarówno dane liczbowe, jak i kategoryczne, a także wymagają niewielkiego wstępnego przetwarzania (np. nie jest potrzebne skalowanie cech).

Pojedyncze drzewo decyzyjne może jednak łatwo dopasować się zbyt mocno do danych treningowych, zwłaszcza gdy jest głęboko rozbudowane (ma wiele podziałów). Aby zapobiegać nadmiernemu dopasowaniu, często stosuje się techniki takie jak przycinanie (ograniczanie głębokości drzewa lub wymaganie minimalnej liczby próbek w każdym liściu).

Drzewo decyzyjne składa się z 3 głównych elementów:
- **Węzeł korzeniowy**: Górny węzeł drzewa, reprezentujący cały zbiór danych.
- **Węzły wewnętrzne**: Węzły reprezentujące cechy i decyzje oparte na tych cechach.
- **Węzły liściowe**: Węzły reprezentujące końcowy wynik lub przewidywanie.

Drzewo może wyglądać następująco:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Zastosowania w cyberbezpieczeństwie:* Drzewa decyzyjne wykorzystywano w systemach wykrywania włamań do wyprowadzania **reguł** identyfikujących ataki. Na przykład wczesne systemy IDS oparte na ID3/C4.5 generowały czytelne dla człowieka reguły odróżniające normalny ruch od złośliwego. Stosuje się je również w analizie malware do określania, czy plik jest złośliwy, na podstawie jego atrybutów (rozmiaru pliku, entropii sekcji, wywołań API itp.). Przejrzystość drzew decyzyjnych sprawia, że są przydatne, gdy wymagana jest transparentność — analityk może sprawdzić drzewo, aby zweryfikować logikę wykrywania.

#### **Kluczowe cechy drzew decyzyjnych:**

-   **Rodzaj problemu:** Zarówno klasyfikacja, jak i regresja. Często używane do klasyfikowania ruchu jako atak lub normalny itp.

-   **Interpretowalność:** Bardzo wysoka — decyzje modelu można przedstawić wizualnie i zrozumieć jako zbiór reguł warunkowych. To istotna zaleta w obszarze bezpieczeństwa, ułatwiająca zaufanie do modelu i weryfikację jego działania.

-   **Zalety:** Mogą odwzorowywać nieliniowe zależności i interakcje między cechami (każdy podział można traktować jako interakcję). Nie ma potrzeby skalowania cech ani kodowania zmiennych kategorycznych metodą one-hot — drzewa obsługują je natywnie. Szybkie wnioskowanie (predykcja polega na przejściu ścieżki w drzewie).

-   **Ograniczenia:** Podatne na przeuczenie, jeśli nie są odpowiednio kontrolowane (głębokie drzewo może zapamiętać zbiór treningowy). Mogą być niestabilne — niewielkie zmiany w danych mogą prowadzić do innej struktury drzewa. Jako pojedyncze modele mogą być mniej dokładne niż bardziej zaawansowane metody (zespoły, takie jak Random Forests, zwykle osiągają lepsze wyniki dzięki ograniczeniu wariancji).

-   **Znajdowanie najlepszego podziału:**
  - **Nieczystość Giniego**: Mierzy nieczystość węzła. Niższa wartość nieczystości Giniego oznacza lepszy podział. Wzór to:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Gdzie `p_i` to proporcja instancji w klasie `i`.
  
  - **Entropia**: Mierzy niepewność w zbiorze danych. Niższa entropia oznacza lepszy podział. Wzór:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Gdzie `p_i` jest odsetkiem przypadków w klasie `i`.
  
  - **Przyrost informacji**: Zmniejszenie entropii lub nieczystości Gini po podziale. Im większy przyrost informacji, tym lepszy podział. Oblicza się go następująco:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Ponadto drzewo kończy się, gdy:
- Wszystkie instancje w węźle należą do tej samej klasy. Może to prowadzić do overfittingu.
- Zostanie osiągnięta maksymalna (zakodowana na stałe) głębokość drzewa. To sposób na zapobieganie overfittingowi.
- Liczba instancji w węźle spadnie poniżej określonego progu. To również sposób na zapobieganie overfittingowi.
- Przyrost informacji wynikający z dalszych podziałów spadnie poniżej określonego progu. To również sposób na zapobieganie overfittingowi.

<details>
<summary>Przykład -- Drzewo decyzyjne do wykrywania włamań:</summary>
Wytrenujemy drzewo decyzyjne na zbiorze danych NSL-KDD, aby klasyfikować połączenia sieciowe jako *normalne* lub *atak*. NSL-KDD to ulepszona wersja klasycznego zbioru danych KDD Cup 1999, zawierającego takie cechy jak typ protokołu, usługa, czas trwania, liczba nieudanych logowań itd., oraz etykietę wskazującą typ ataku lub „normalne”. Przyporządkujemy wszystkie typy ataków do klasy „anomalia” (klasyfikacja binarna: normalne vs anomalia). Po treningu ocenimy skuteczność drzewa na zbiorze testowym.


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

W tym przykładzie drzewa decyzyjnego ograniczyliśmy głębokość drzewa do 10, aby uniknąć skrajnego przeuczenia (parametr `max_depth=10`). Metryki pokazują, jak dobrze drzewo rozróżnia normalny ruch od ruchu będącego atakiem. Wysoka czułość oznaczałaby, że wykrywa większość ataków (co jest ważne dla IDS), a wysoka precyzja — że liczba fałszywych alarmów jest niewielka. Drzewa decyzyjne często osiągają przyzwoitą dokładność na danych strukturalnych, ale pojedyncze drzewo może nie zapewniać najlepszej możliwej skuteczności. Niemniej jednak dużą zaletą modelu jest jego *interpretowalność* — możemy przeanalizować podziały w drzewie, aby sprawdzić na przykład, które cechy (np. `service`, `src_bytes` itd.) mają największy wpływ na oznaczenie połączenia jako złośliwego.

</details>

### Lasy losowe

Las losowy to metoda **uczenia zespołowego**, która bazuje na drzewach decyzyjnych, aby poprawić skuteczność. Las losowy trenuje wiele drzew decyzyjnych (stąd „las”) i łączy ich wyniki, aby uzyskać ostateczną predykcję (w przypadku klasyfikacji zazwyczaj przez głosowanie większościowe). Dwie główne idee leżące u podstaw lasu losowego to **bagging** (agregacja bootstrapowa) oraz **losowość cech**:

-   **Bagging:** Każde drzewo jest trenowane na losowej próbce bootstrapowej danych treningowych (losowanej ze zwracaniem). Wprowadza to różnorodność między drzewami.

-   **Losowość cech:** Przy każdym podziale w drzewie do rozważenia wybierany jest losowy podzbiór cech (zamiast wszystkich cech). To dodatkowo zmniejsza korelację między drzewami.

Uśrednianie wyników wielu drzew ogranicza wariancję, którą może wykazywać pojedyncze drzewo decyzyjne. Mówiąc prościej, pojedyncze drzewa mogą się przeuczać lub generować zaszumione wyniki, ale głosowanie dużej liczby zróżnicowanych drzew pozwala ograniczyć te błędy. W rezultacie często otrzymujemy model o **wyższej dokładności** i lepszej zdolności generalizacji niż pojedyncze drzewo decyzyjne. Ponadto lasy losowe mogą dostarczać szacunków ważności cech (na podstawie tego, o ile każdy podział według danej cechy średnio zmniejsza nieczystość).

Lasy losowe stały się **podstawowym narzędziem w cyberbezpieczeństwie** w takich zadaniach jak wykrywanie włamań, klasyfikacja malware i wykrywanie spamu. Często dobrze działają od razu, przy minimalnym dostrajaniu, i mogą obsługiwać duże zestawy cech. Na przykład w wykrywaniu włamań las losowy może przewyższać pojedyncze drzewo decyzyjne, wykrywając bardziej subtelne wzorce ataków przy mniejszej liczbie fałszywych trafień. Badania wykazały, że lasy losowe dobrze wypadają w porównaniu z innymi algorytmami przy klasyfikowaniu ataków w zbiorach danych takich jak NSL-KDD i UNSW-NB15.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Kluczowe cechy lasów losowych:**

-   **Typ problemu:** Głównie klasyfikacja (stosowane również do regresji). Bardzo dobrze sprawdzają się w przypadku wielowymiarowych danych strukturalnych, typowych dla dzienników bezpieczeństwa.

-   **Interpretowalność:** Niższa niż w przypadku pojedynczego drzewa decyzyjnego — nie da się łatwo zwizualizować ani objaśnić setek drzew naraz. Jednak wyniki dotyczące ważności cech dają pewien wgląd w to, które atrybuty mają największy wpływ.

-   **Zalety:** Zazwyczaj wyższa dokładność niż w modelach opartych na pojedynczym drzewie dzięki efektowi zespołowemu. Odporność na przeuczenie — nawet jeśli pojedyncze drzewa się przeuczają, cały zespół lepiej uogólnia. Obsługuje cechy numeryczne i kategoryczne oraz w pewnym stopniu radzi sobie z brakującymi danymi. Jest również stosunkowo odporny na wartości odstające.

-   **Ograniczenia:** Model może być duży (wiele drzew, z których każde może być głębokie). Predykcje są wolniejsze niż w przypadku pojedynczego drzewa (ponieważ trzeba agregować wyniki wielu drzew). Mniejsza interpretowalność — wiadomo, które cechy są ważne, ale dokładna logika nie jest łatwa do prześledzenia w postaci prostych reguł. Jeśli zbiór danych jest skrajnie wielowymiarowy i rzadki, trenowanie bardzo dużego lasu może wymagać znacznych zasobów obliczeniowych.

-   **Proces treningu:**
  1. **Losowanie bootstrapowe**: Losowo losuj ze zwracaniem dane treningowe, aby utworzyć wiele podzbiorów (próbek bootstrapowych).
  2. **Budowa drzew**: Dla każdej próbki bootstrapowej zbuduj drzewo decyzyjne, używając losowego podzbioru cech przy każdym podziale. Wprowadza to różnorodność między drzewami.
  3. **Agregacja**: W zadaniach klasyfikacji ostateczna predykcja powstaje przez głosowanie większościowe na podstawie predykcji wszystkich drzew. W zadaniach regresji ostateczna predykcja jest średnią predykcji wszystkich drzew.

<details>
<summary>Przykład -- Las losowy do wykrywania włamań (NSL-KDD):</summary>
Użyjemy tego samego zbioru danych NSL-KDD (z etykietami binarnymi: normalny ruch lub anomalia) i wytrenujemy klasyfikator lasu losowego. Oczekujemy, że las losowy osiągnie wyniki co najmniej tak dobre jak pojedyncze drzewo decyzyjne, a być może lepsze, ponieważ uśrednianie zespołowe ogranicza wariancję. Ocenimy go za pomocą tych samych metryk.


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

Las losowy zazwyczaj osiąga dobre wyniki w tym zadaniu wykrywania włamań. Możemy zaobserwować poprawę takich miar jak F1 lub AUC w porównaniu z pojedynczym drzewem decyzyjnym, zwłaszcza w przypadku czułości lub precyzji — zależnie od danych. Jest to zgodne z poglądem, że *„Random Forest (RF) to klasyfikator zespołowy, który dobrze wypada na tle innych tradycyjnych klasyfikatorów w skutecznym klasyfikowaniu ataków”*.<sup>[[6]](#references)</sup> W kontekście operacji bezpieczeństwa model lasu losowego może bardziej niezawodnie wykrywać ataki i ograniczać liczbę fałszywych alarmów dzięki uśrednianiu wielu reguł decyzyjnych. Ważność cech wyznaczona przez las może wskazać, które cechy sieciowe najlepiej świadczą o atakach (np. określone usługi sieciowe lub nietypowe liczby pakietów).

</details>

### Support Vector Machines (SVM)

Support Vector Machines to potężne modele uczenia nadzorowanego, używane przede wszystkim do klasyfikacji (a także do regresji jako SVR). SVM próbuje znaleźć **optymalną hiperpłaszczyznę separującą**, która maksymalizuje margines między dwiema klasami. Położenie tej hiperpłaszczyzny wyznacza tylko podzbiór punktów treningowych (tzw. „wektory nośne”, znajdujące się najbliżej granicy). Maksymalizując margines (odległość między wektorami nośnymi a hiperpłaszczyzną), SVM zazwyczaj dobrze uogólnia wyniki.<sup>[[8]](#references)</sup>

Kluczową zaletą SVM jest możliwość używania **funkcji jądrowych** do obsługi nieliniowych zależności. Dane można niejawnie przekształcić do wyższej wymiarowości, w której może istnieć liniowa granica separująca. Popularne jądra to wielomianowe, radialne jądro bazowe (RBF) i sigmoidalne. Na przykład, jeśli klasy ruchu sieciowego nie są liniowo separowalne w pierwotnej przestrzeni cech, jądro RBF może odwzorować je w przestrzeni o wyższej wymiarowości, w której SVM znajdzie podział liniowy (odpowiadający nieliniowej granicy w pierwotnej przestrzeni). Możliwość wyboru różnych jąder pozwala SVM rozwiązywać rozmaite problemy.

SVM dobrze sprawdzają się w sytuacjach, w których przestrzeń cech ma wysoką wymiarowość (np. dane tekstowe lub sekwencje opcode’ów malware) oraz gdy liczba cech jest duża w stosunku do liczby próbek. Były popularne we wczesnych zastosowaniach cyberbezpieczeństwa, takich jak klasyfikacja malware i wykrywanie włamań oparte na anomaliach w latach 2000., często osiągając wysoką dokładność.

SVM nie skalują się jednak łatwo do bardzo dużych zbiorów danych (złożoność trenowania rośnie szybciej niż liniowo wraz z liczbą próbek, a zużycie pamięci może być wysokie, ponieważ model może wymagać przechowywania wielu wektorów nośnych). W praktyce, w zadaniach takich jak wykrywanie włamań do sieci na podstawie milionów rekordów, SVM mogą działać zbyt wolno bez starannego próbkowania podzbioru danych lub użycia metod przybliżonych.

#### **Kluczowe cechy SVM:**

-   **Rodzaj problemu:** Klasyfikacja (binarna lub wieloklasowa za pomocą strategii one-vs-one/one-vs-rest) oraz warianty regresyjne. Często używane do klasyfikacji binarnej z wyraźnym marginesem separacji.

-   **Interpretowalność:** Średnia — SVM są mniej interpretowalne niż drzewa decyzyjne czy regresja logistyczna. Można wprawdzie wskazać punkty danych będące wektorami nośnymi i zorientować się, które cechy mogą mieć znaczenie (na podstawie wag w przypadku liniowego jądra), ale w praktyce SVM (zwłaszcza z nieliniowymi jądrami) traktuje się jako klasyfikatory typu black box.

-   **Zalety:** Skuteczne w przestrzeniach o wysokiej wymiarowości; mogą modelować złożone granice decyzyjne za pomocą sztuczki jądrowej; odporne na przeuczenie, jeśli margines jest maksymalizowany (zwłaszcza przy odpowiednio dobranym parametrze regularyzacji C); działają dobrze nawet wtedy, gdy klasy nie są oddzielone dużą odległością (znajdują najlepszą kompromisową granicę).

-   **Ograniczenia:** **Wysoka złożoność obliczeniowa** w przypadku dużych zbiorów danych (zarówno trenowanie, jak i predykcja słabo skalują się wraz ze wzrostem ilości danych). Wymagają starannego doboru parametrów jądra i regularyzacji (C, rodzaju jądra, gamma dla RBF itp.). Nie zapewniają bezpośrednio wyników probabilistycznych (można jednak użyć skalowania Platta, aby uzyskać prawdopodobieństwa). SVM mogą być też wrażliwe na dobór parametrów jądra — niewłaściwy dobór może prowadzić do niedouczenia lub przeuczenia.

*Zastosowania w cyberbezpieczeństwie:* SVM są używane do **wykrywania malware** (np. klasyfikowania plików na podstawie wyodrębnionych cech lub sekwencji opcode’ów), **wykrywania anomalii w sieci** (klasyfikowania ruchu jako normalnego lub złośliwego) oraz **wykrywania phishingu** (na podstawie cech URL-i). Na przykład SVM może analizować cechy wiadomości e-mail (liczbę wystąpień określonych słów kluczowych, oceny reputacji nadawcy itp.) i klasyfikować ją jako phishing lub wiadomość prawidłową. SVM stosowano również do **wykrywania włamań** na zbiorach cech takich jak KDD, często osiągając wysoką dokładność kosztem większego nakładu obliczeniowego.

<details>
<summary>Przykład -- SVM do klasyfikacji malware:</summary>
Ponownie użyjemy zbioru danych o witrynach phishingowych, tym razem z SVM. Ponieważ SVM mogą działać wolno, w razie potrzeby użyjemy podzbioru danych do trenowania (zbiór obejmuje około 11 tys. instancji, co SVM powinny obsłużyć bez większych problemów). Użyjemy jądra RBF, które jest popularnym wyborem w przypadku danych nieliniowych, i włączymy szacowanie prawdopodobieństw, aby obliczyć ROC AUC.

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

Model SVM zwróci metryki, które możemy porównać z regresją logistyczną dla tego samego zadania. Możemy stwierdzić, że SVM osiąga wysoką dokładność i wartość AUC, jeśli cechy dobrze rozdzielają dane. Z drugiej strony, jeśli zbiór danych zawiera dużo szumu lub nakładające się klasy, SVM może nie przewyższać znacząco regresji logistycznej. W praktyce SVM może dawać lepsze wyniki, gdy między cechami a klasą występują złożone, nieliniowe zależności — jądro RBF potrafi uchwycić zakrzywione granice decyzyjne, których regresja logistyczna nie wykryłaby. Podobnie jak w przypadku wszystkich modeli, należy starannie dostroić parametr `C` (regularyzacja) i parametry jądra (takie jak `gamma` dla RBF), aby zrównoważyć obciążenie i wariancję.

</details>

#### Różnice między regresją logistyczną a SVM

| Aspekt | **Regresja logistyczna** | **Support Vector Machines** |
|---|---|---|
| **Funkcja celu** | Minimalizuje **log-loss** (entropię krzyżową). | Maksymalizuje **margines**, jednocześnie minimalizując **hinge-loss**. |
| **Granica decyzyjna** | Wyznacza **najlepiej dopasowaną hiperpłaszczyznę**, która modeluje _P(y\|x)_. | Wyznacza **hiperpłaszczyznę o maksymalnym marginesie** (największy odstęp od najbliższych punktów). |
| **Wynik** | **Probabilistyczny** – zwraca skalibrowane prawdopodobieństwa klas za pomocą σ(w·x + b). | **Deterministyczny** – zwraca etykiety klas; uzyskanie prawdopodobieństw wymaga dodatkowych działań (np. skalowania Platta). |
| **Regularyzacja** | L2 (domyślnie) lub L1, bezpośrednio równoważy niedopasowanie i przeuczenie. | Parametr C określa kompromis między szerokością marginesu a błędną klasyfikacją; parametry jądra zwiększają złożoność. |
| **Jądra / nieliniowość** | Wbudowana postać jest **liniowa**; nieliniowość można dodać przez inżynierię cech. | Wbudowana **sztuczka jądra** (RBF, poly itp.) umożliwia modelowanie złożonych granic w przestrzeni o wysokim wymiarze. |
| **Skalowalność** | Rozwiązuje wypukłe zadanie optymalizacji w **O(nd)**; dobrze radzi sobie z bardzo dużym n. | Trenowanie może wymagać **O(n²–n³)** czasu i pamięci bez wyspecjalizowanych solverów; gorzej sprawdza się przy bardzo dużym n. |
| **Interpretowalność** | **Wysoka** – wagi pokazują wpływ cech; iloraz szans jest intuicyjny. | **Niska** w przypadku nieliniowych jąder; wektory nośne są rzadkie, ale trudno je wyjaśnić. |
| **Wrażliwość na wartości odstające** | Stosuje gładką funkcję log-loss → jest mniej wrażliwa. | Hinge-loss z twardym marginesem może być **wrażliwa**; miękki margines (C) ogranicza ten problem. |
| **Typowe zastosowania** | Ocena zdolności kredytowej, ryzyko medyczne, testy A/B – gdy ważne są **prawdopodobieństwa i możliwość wyjaśnienia**. | Klasyfikacja obrazów/tekstu, bioinformatyka – gdy ważne są **złożone granice** i **dane o wysokim wymiarze**. |

* **Jeśli potrzebujesz skalibrowanych prawdopodobieństw, interpretowalności lub pracy na ogromnych zbiorach danych — wybierz regresję logistyczną.**
* **Jeśli potrzebujesz elastycznego modelu, który potrafi uchwycić nieliniowe zależności bez ręcznej inżynierii cech — wybierz SVM (z jądrami).**
* Obie metody optymalizują funkcje wypukłe, więc **gwarantowane jest znalezienie minimum globalnego**, ale jądra SVM zwiększają liczbę hiperparametrów i koszt obliczeniowy.

### Naiwny Bayes

Naiwny Bayes to rodzina **klasyfikatorów probabilistycznych** opartych na zastosowaniu twierdzenia Bayesa przy założeniu silnej niezależności cech. Mimo tego „naiwnego” założenia naiwny Bayes często zaskakująco dobrze sprawdza się w niektórych zastosowaniach, zwłaszcza związanych z tekstem lub danymi kategorialnymi, takich jak wykrywanie spamu.<sup>[[9]](#references)</sup>


#### Twierdzenie Bayesa

Twierdzenie Bayesa stanowi podstawę klasyfikatorów naiwnych Bayesa. Wiąże prawdopodobieństwa warunkowe i brzegowe zdarzeń losowych. Wzór ma postać:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Gdzie:
- `P(A|B)` to prawdopodobieństwo a posteriori klasy `A` przy danej cesze `B`.
- `P(B|A)` to wiarygodność cechy `B` przy danej klasie `A`.
- `P(A)` to prawdopodobieństwo a priori klasy `A`.
- `P(B)` to prawdopodobieństwo a priori cechy `B`.

Na przykład, jeśli chcemy sklasyfikować tekst jako napisany przez dziecko lub osobę dorosłą, możemy użyć słów w tekście jako cech. Na podstawie wstępnych danych klasyfikator Naive Bayes wcześniej obliczy prawdopodobieństwa wystąpienia poszczególnych słów w każdej potencjalnej klasie (dziecko lub osoba dorosła). Gdy otrzyma nowy tekst, obliczy prawdopodobieństwo każdej potencjalnej klasy na podstawie słów w tekście i wybierze klasę o najwyższym prawdopodobieństwie.

Jak widać na tym przykładzie, klasyfikator Naive Bayes jest bardzo prosty i szybki, ale zakłada, że cechy są niezależne, co nie zawsze ma miejsce w rzeczywistych danych.


#### Typy klasyfikatorów Naive Bayes

Istnieje kilka typów klasyfikatorów Naive Bayes, zależnie od rodzaju danych i rozkładu cech:
- **Gaussian Naive Bayes**: Zakłada, że cechy mają rozkład Gaussa (normalny). Nadaje się do danych ciągłych.
- **Multinomial Naive Bayes**: Zakłada, że cechy mają rozkład wielomianowy. Nadaje się do danych dyskretnych, takich jak liczba wystąpień słów w klasyfikacji tekstu.
- **Bernoulli Naive Bayes**: Zakłada, że cechy są binarne (0 lub 1). Nadaje się do danych binarnych, takich jak obecność lub brak słów w klasyfikacji tekstu.
- **Categorical Naive Bayes**: Zakłada, że cechy są zmiennymi kategorialnymi. Nadaje się do danych kategorialnych, takich jak klasyfikowanie owoców na podstawie ich koloru i kształtu.


#### **Kluczowe cechy Naive Bayes:**

-   **Typ problemu:** Klasyfikacja (binarna lub wieloklasowa). Często stosowany w zadaniach klasyfikacji tekstu w cyberbezpieczeństwie (spam, phishing itp.).

-   **Interpretowalność:** Średnia — model nie jest tak bezpośrednio interpretowalny jak drzewo decyzyjne, ale można analizować wyuczone prawdopodobieństwa (np. sprawdzić, które słowa najczęściej występują w wiadomościach spamowych w porównaniu z wiadomościami niebędącymi spamem). W razie potrzeby można zrozumieć postać modelu (prawdopodobieństwa każdej cechy przy danej klasie).

-   **Zalety:** **Bardzo szybkie** trenowanie i predykcja, nawet w przypadku dużych zbiorów danych (czas liniowy względem liczby instancji * liczby cech). Do wiarygodnego oszacowania prawdopodobieństw wymaga stosunkowo niewielkiej ilości danych, szczególnie przy odpowiednim wygładzaniu. Często zaskakująco dobrze sprawdza się jako model bazowy, zwłaszcza gdy cechy niezależnie dostarczają dowodów na przynależność do klasy. Dobrze działa z danymi o dużej liczbie wymiarów (np. tysiącami cech pochodzących z tekstu). Nie wymaga skomplikowanego dostrajania poza ustawieniem parametru wygładzania.

-   **Ograniczenia:** Założenie o niezależności może ograniczać dokładność, jeśli cechy są silnie skorelowane. Na przykład w danych sieciowych cechy takie jak `src_bytes` i `dst_bytes` mogą być skorelowane; Naive Bayes nie uwzględni tych zależności. Wraz ze znacznym wzrostem ilości danych bardziej ekspresywne modele (takie jak zespoły modeli lub sieci neuronowe) mogą przewyższyć NB, ucząc się zależności między cechami. Ponadto NB będzie mieć trudności, jeśli do identyfikacji ataku potrzebna jest konkretna kombinacja cech, a nie niezależna analiza poszczególnych cech.

> [!TIP]
> *Zastosowania w cyberbezpieczeństwie:* Klasycznym zastosowaniem jest **wykrywanie spamu** — Naive Bayes stanowił podstawę wczesnych filtrów antyspamowych, które wykorzystywały częstość występowania określonych tokenów (słów, fraz, adresów IP) do obliczania prawdopodobieństwa, że wiadomość e-mail jest spamem. Stosuje się go również do **wykrywania wiadomości phishingowych** i **klasyfikacji URL-i**, gdzie obecność określonych słów kluczowych lub cech (takich jak „login.php” w URL-u lub `@` w ścieżce URL-a) wpływa na prawdopodobieństwo phishingu. W analizie malware można wyobrazić sobie klasyfikator Naive Bayes, który wykorzystuje obecność określonych wywołań API lub uprawnień w oprogramowaniu do przewidywania, czy jest ono malware. Choć bardziej zaawansowane algorytmy często działają lepiej, Naive Bayes pozostaje dobrym modelem bazowym ze względu na szybkość i prostotę.

<details>
<summary>Przykład — Naive Bayes do wykrywania phishingu:</summary>
Aby zademonstrować działanie Naive Bayes, użyjemy Gaussian Naive Bayes na zbiorze danych NSL-KDD dotyczącym włamań (z etykietami binarnymi). Gaussian NB będzie traktować każdą cechę jako mającą rozkład normalny w obrębie danej klasy. To przybliżony wybór, ponieważ wiele cech sieciowych jest dyskretnych lub ma silnie skośny rozkład, ale pokazuje, jak zastosować NB do danych z cechami ciągłymi. Można też wybrać Bernoulli NB dla zbioru danych z cechami binarnymi (takiego jak zbiór uruchomionych alertów), ale dla zachowania ciągłości pozostaniemy przy NSL-KDD.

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

Ten kod trenuje klasyfikator Naive Bayes do wykrywania ataków. Naive Bayes oblicza takie wartości jak `P(service=http | Attack)` i `P(Service=http | Normal)` na podstawie danych treningowych, zakładając niezależność cech. Następnie wykorzystuje te prawdopodobieństwa, aby klasyfikować nowe połączenia jako normalne lub będące atakiem na podstawie zaobserwowanych cech. Skuteczność NB na NSL-KDD może nie być tak wysoka jak w przypadku bardziej zaawansowanych modeli (ponieważ założenie o niezależności cech nie jest spełnione), ale często jest przyzwoita, a dodatkową zaletą jest bardzo duża szybkość. W zastosowaniach takich jak filtrowanie e-maili w czasie rzeczywistym czy wstępna selekcja URL-i model Naive Bayes może szybko oznaczać oczywiście złośliwe przypadki przy niskim zużyciu zasobów.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors to jeden z najprostszych algorytmów machine learning. Jest to **nieparametryczna metoda oparta na instancjach**, która dokonuje predykcji na podstawie podobieństwa do przykładów ze zbioru treningowego. W klasyfikacji pomysł jest następujący: aby sklasyfikować nowy punkt danych, znajdź **k** najbliższych punktów w danych treningowych („najbliższych sąsiadów”) i przypisz mu najczęściej występującą klasę wśród tych sąsiadów. „Bliskość” określa się za pomocą miary odległości, zwykle odległości euklidesowej dla danych numerycznych (w przypadku różnych typów cech lub problemów można stosować inne miary odległości).<sup>[[10]](#references)</sup>

k-NN nie wymaga *jawnego trenowania* -- faza „treningu” polega jedynie na zapisaniu zbioru danych. Cała praca odbywa się podczas zapytania (predykcji): algorytm musi obliczyć odległości od punktu zapytania do wszystkich punktów treningowych, aby znaleźć najbliższe z nich. Oznacza to, że czas predykcji rośnie **liniowo wraz z liczbą próbek treningowych**, co może być kosztowne w przypadku dużych zbiorów danych. Dlatego k-NN najlepiej sprawdza się w przypadku mniejszych zbiorów danych lub w sytuacjach, w których prostota jest warta większego zużycia pamięci i dłuższego czasu działania.

Mimo prostoty k-NN może modelować bardzo złożone granice decyzyjne (ponieważ granica decyzyjna może w praktyce mieć dowolny kształt wyznaczony przez rozkład przykładów). Dobrze sprawdza się, gdy granica decyzyjna jest bardzo nieregularna, a danych jest dużo -- algorytm zasadniczo pozwala danym „mówić samym za siebie”. Jednak przy dużej liczbie wymiarów miary odległości mogą tracić znaczenie (przekleństwo wymiarowości), a metoda może mieć trudności, jeśli nie dysponuje ogromną liczbą próbek.

*Zastosowania w cyberbezpieczeństwie:* k-NN stosowano do wykrywania anomalii -- na przykład system wykrywania włamań może oznaczyć zdarzenie sieciowe jako złośliwe, jeśli większość jego najbliższych sąsiadów (wcześniejszych zdarzeń) była złośliwa. Jeśli normalny ruch tworzy klastry, a ataki są wartościami odstającymi, podejście K-NN (z k=1 lub małym k) w praktyce realizuje **wykrywanie anomalii metodą najbliższego sąsiada**. K-NN wykorzystywano też do klasyfikowania rodzin malware na podstawie binarnych wektorów cech: nowy plik może zostać przypisany do określonej rodziny malware, jeśli jest bardzo podobny (w przestrzeni cech) do znanych przykładów tej rodziny. W praktyce k-NN nie jest tak powszechny jak bardziej skalowalne algorytmy, ale jest koncepcyjnie prosty i bywa używany jako model bazowy lub w problemach o niewielkiej skali.

#### **Kluczowe cechy k-NN:**

-   **Typ problemu:** Klasyfikacja (istnieją też warianty do regresji). To metoda *leniwego uczenia się* -- nie dopasowuje jawnie modelu.

-   **Interpretowalność:** Niska do średniej -- nie ma globalnego modelu ani zwięzłego wyjaśnienia, ale wyniki można interpretować, analizując najbliższych sąsiadów, którzy wpłynęli na decyzję (np. „ten przepływ sieciowy sklasyfikowano jako złośliwy, ponieważ jest podobny do tych 3 znanych złośliwych przepływów”). Wyjaśnienia mogą więc opierać się na przykładach.

-   **Zalety:** Bardzo prosty w implementacji i zrozumieniu. Nie przyjmuje założeń dotyczących rozkładu danych (jest nieparametryczny). Naturalnie obsługuje problemy wieloklasowe. Jest **adaptacyjny** w tym sensie, że granice decyzyjne mogą być bardzo złożone i kształtowane przez rozkład danych.

-   **Ograniczenia:** Predykcja może być powolna w przypadku dużych zbiorów danych (trzeba obliczyć wiele odległości). Jest pamięciożerny -- przechowuje wszystkie dane treningowe. Skuteczność spada w przestrzeniach cech o dużej liczbie wymiarów, ponieważ wszystkie punkty stają się niemal jednakowo odległe (przez co pojęcie „najbliższego” traci znaczenie). Trzeba odpowiednio dobrać *k* (liczbę sąsiadów) -- zbyt małe k może prowadzić do zaszumionych wyników, a zbyt duże k może uwzględniać nieistotne punkty z innych klas. Cechy należy też odpowiednio skalować, ponieważ obliczenia odległości są wrażliwe na skalę.

<details>
<summary>Przykład -- k-NN do wykrywania phishingu:</summary>

Ponownie użyjemy NSL-KDD (klasyfikacja binarna). Ponieważ k-NN wymaga dużych nakładów obliczeniowych, w tej demonstracji użyjemy podzbioru danych treningowych, aby obliczenia były wykonalne. Wybierzemy na przykład 20 000 próbek treningowych z pełnego zbioru liczącego 125 tys. próbek i użyjemy k=5 sąsiadów. Po treningu (który w praktyce polega jedynie na zapisaniu danych) ocenimy model na zbiorze testowym. Przeskalujemy też cechy na potrzeby obliczania odległości, aby żadna pojedyncza cecha nie dominowała z powodu skali.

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

Model k-NN sklasyfikuje połączenie, sprawdzając 5 najbliższych połączeń z podzbioru zbioru treningowego. Jeśli na przykład 4 z tych sąsiadów to ataki (anomalia), a 1 jest normalny, nowe połączenie zostanie sklasyfikowane jako atak. Wyniki mogą być zadowalające, choć często nie dorównują dobrze dostrojonemu modelowi Random Forest lub SVM na tych samych danych. k-NN może jednak czasami sprawdzać się świetnie, gdy rozkłady klas są bardzo nieregularne i złożone — działa wtedy jak wyszukiwanie oparte na pamięci. W cyberbezpieczeństwie k-NN (z k=1 lub małym k) można stosować do wykrywania znanych wzorców ataków na podstawie przykładów albo jako komponent bardziej złożonych systemów (np. do grupowania, a następnie klasyfikowania na podstawie przynależności do klastra).
</details>

### Maszyny Gradient Boosting (np. XGBoost)

Maszyny Gradient Boosting należą do najpotężniejszych algorytmów do danych strukturalnych. **Gradient boosting** to technika sekwencyjnego tworzenia zespołu słabych modeli (często drzew decyzyjnych), w której każdy nowy model koryguje błędy poprzedniego zespołu. W przeciwieństwie do baggingu (Random Forest), w którym drzewa są budowane równolegle, a następnie uśredniane, boosting tworzy drzewa *jedno po drugim* — każde skupia się bardziej na przypadkach błędnie przewidzianych przez poprzednie drzewa.<sup>[[11]](#references)</sup>

Najpopularniejsze w ostatnich latach implementacje to **XGBoost**, **LightGBM** i **CatBoost** — biblioteki gradient boosting decision tree (GBDT). Odniosły ogromny sukces w konkursach i zastosowaniach związanych z machine learning, często **osiągając najnowocześniejsze wyniki na zbiorach danych tabelarycznych**. W cyberbezpieczeństwie naukowcy i praktycy wykorzystują drzewa gradient boosting do zadań takich jak **wykrywanie malware** (na podstawie cech wyodrębnionych z plików lub zachowania w czasie działania) oraz **wykrywanie włamań do sieci**. Na przykład model gradient boosting może połączyć wiele słabych reguł (drzew), takich jak „wiele pakietów SYN i nietypowy port -> prawdopodobny skan”, w silny, złożony detektor uwzględniający wiele subtelnych wzorców.

Dlaczego drzewa boostingowe są tak skuteczne? Każde kolejne drzewo jest trenowane na *błędach resztowych* (gradientach) predykcji bieżącego zespołu. Dzięki temu model stopniowo **„wzmacnia”** obszary, w których jest słaby. Wykorzystanie drzew decyzyjnych jako modeli bazowych pozwala modelowi końcowemu uchwycić złożone interakcje i nieliniowe zależności. Boosting ma też wbudowaną formę regularyzacji: dodając wiele niewielkich drzew i stosując współczynnik uczenia do skalowania ich wkładu, często dobrze uogólnia bez nadmiernego przeuczenia, jeśli dobierze się odpowiednie parametry.

#### **Najważniejsze cechy Gradient Boosting:**

-   **Typ problemu:** Głównie klasyfikacja i regresja. W obszarze bezpieczeństwa zwykle klasyfikacja (np. binarna klasyfikacja połączenia lub pliku). Obsługuje klasyfikację binarną, wieloklasową (przy użyciu odpowiedniej funkcji straty), a także problemy rankingowe.

-   **Interpretowalność:** Niska do średniej. Pojedyncze drzewo boostingowe jest małe, ale pełny model może zawierać setki drzew, przez co nie da się go interpretować jako całości. Podobnie jak Random Forest, może jednak zwracać wyniki ważności cech, a narzędzia takie jak SHAP (SHapley Additive exPlanations) pozwalają do pewnego stopnia interpretować poszczególne predykcje.

-   **Zalety:** Często **najlepiej działający** algorytm dla danych strukturalnych/tabelarycznych. Wykrywa złożone wzorce i interakcje. Oferuje wiele parametrów do dostrajania (liczba drzew, ich głębokość, współczynnik uczenia, składniki regularyzacji), które pozwalają dopasować złożoność modelu i zapobiegać przeuczeniu. Nowoczesne implementacje są zoptymalizowane pod kątem szybkości (np. XGBoost wykorzystuje informacje o gradientach drugiego rzędu i wydajne struktury danych). Zwykle lepiej radzi sobie z niezrównoważonymi danymi w połączeniu z odpowiednimi funkcjami straty lub po dostosowaniu wag próbek.

-   **Ograniczenia:** Trudniejsze do dostrojenia niż prostsze modele; trenowanie może być powolne, jeśli drzewa są głębokie lub jest ich dużo (choć zazwyczaj i tak przebiega szybciej niż trenowanie porównywalnej głębokiej sieci neuronowej na tych samych danych). Model może się przeuczyć, jeśli nie zostanie odpowiednio dostrojony (np. gdy użyje się zbyt wielu głębokich drzew przy niewystarczającej regularyzacji). Ze względu na dużą liczbę hiperparametrów skuteczne wykorzystanie gradient boosting może wymagać większej wiedzy lub eksperymentowania. Podobnie jak metody oparte na drzewach, nie obsługuje z natury bardzo rzadkich danych o wysokim wymiarze tak wydajnie jak modele liniowe lub Naive Bayes (można go jednak stosować, np. do klasyfikacji tekstu, choć bez inżynierii cech może nie być pierwszym wyborem).

> [!TIP]
> *Zastosowania w cyberbezpieczeństwie:* Niemal wszędzie tam, gdzie można zastosować drzewo decyzyjne lub Random Forest, model gradient boosting może zapewnić lepszą dokładność. Na przykład w konkursach **wykrywania malware firmy Microsoft** powszechnie wykorzystywano XGBoost na cechach opracowanych na podstawie plików binarnych. W badaniach nad **wykrywaniem włamań do sieci** często odnotowuje się najlepsze wyniki dla GBDT (np. XGBoost na zbiorach danych CIC-IDS2017 lub UNSW-NB15). Modele te mogą korzystać z szerokiego zakresu cech (typy protokołów, częstotliwość określonych zdarzeń, cechy statystyczne ruchu itp.) i łączyć je w celu wykrywania zagrożeń. Wykrywając phishing, gradient boosting może łączyć cechy leksykalne adresów URL, dane o reputacji domen i cechy treści stron, aby osiągnąć bardzo wysoką dokładność. Podejście zespołowe pomaga uwzględnić wiele przypadków brzegowych i subtelności w danych.

<details>
<summary>Przykład -- XGBoost do wykrywania phishingu:</summary>
Użyjemy klasyfikatora gradient boosting na zbiorze danych dotyczącym phishingu. Dla uproszczenia i samowystarczalności skorzystamy z `sklearn.ensemble.GradientBoostingClassifier` (prostszej implementacji, która działa wolniej). Zwykle można użyć bibliotek `xgboost` lub `lightgbm`, zapewniających lepszą wydajność i dodatkowe funkcje. Wytrenujemy model i ocenimy go podobnie jak wcześniej.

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

Model gradient boosting prawdopodobnie osiągnie bardzo wysoką dokładność i wartość AUC na tym zbiorze danych phishingowych (właściwie dostrojone modele tego typu często osiągają w takich przypadkach dokładność przekraczającą 95%, co pokazują badania naukowe). To pokazuje, dlaczego GBDT są uznawane za *„najnowocześniejszy model do zbiorów danych tabelarycznych”* -- często przewyższają prostsze algorytmy, ponieważ wychwytują złożone wzorce.<sup>[[11]](#references)</sup> W kontekście cyberbezpieczeństwa może to oznaczać wykrywanie większej liczby witryn phishingowych lub ataków przy mniejszej liczbie przeoczeń. Oczywiście należy uważać na przeuczenie -- podczas tworzenia takiego modelu z myślą o wdrożeniu zazwyczaj stosuje się techniki takie jak walidacja krzyżowa i monitoruje jego skuteczność na zbiorze walidacyjnym.

</details>

### Łączenie modeli: uczenie zespołowe i stacking

Uczenie zespołowe to strategia **łączenia wielu modeli** w celu poprawy ogólnej skuteczności. Poznaliśmy już konkretne metody zespołowe: Random Forest (zespół drzew tworzony metodą baggingu) oraz Gradient Boosting (zespół drzew tworzony przez sekwencyjny boosting). Zespoły można jednak tworzyć także na inne sposoby, na przykład za pomocą **głosowania** lub **stacked generalization (stackingu)**. Główna idea polega na tym, że różne modele mogą wychwytywać różne wzorce lub mieć różne słabe strony; łącząc je, możemy **niwelować błędy każdego modelu za pomocą mocnych stron pozostałych**.<sup>[[12]](#references)</sup>

-   **Zespół głosujący:** W prostym klasyfikatorze głosującym trenujemy kilka różnych modeli (na przykład regresję logistyczną, drzewo decyzyjne i SVM), a następnie głosują one nad ostateczną predykcją (w przypadku klasyfikacji decyduje większość głosów). Jeśli przypiszemy głosom wagi (na przykład większą wagę dokładniejszym modelom), otrzymamy głosowanie ważone. Zwykle poprawia ono skuteczność, gdy poszczególne modele są wystarczająco dobre i niezależne -- zespół zmniejsza ryzyko błędu pojedynczego modelu, ponieważ pozostałe mogą go skorygować. To tak, jakby zasięgnąć opinii panelu ekspertów zamiast jednej osoby.

-   **Stacking (zespół stacked):** Stacking idzie o krok dalej. Zamiast prostego głosowania trenuje **meta-model**, który **uczy się, jak najlepiej łączyć predykcje** modeli bazowych. Na przykład trenujemy 3 różne klasyfikatory (modele bazowe), a następnie przekazujemy ich wyniki (lub prawdopodobieństwa) jako cechy do meta-klasyfikatora (często prostego modelu, takiego jak regresja logistyczna), który uczy się, jak optymalnie je łączyć. Meta-model jest trenowany na zbiorze walidacyjnym lub z użyciem walidacji krzyżowej, aby uniknąć przeuczenia. Stacking często może przewyższać proste głosowanie, ponieważ uczy się, *którym modelom bardziej ufać w określonych sytuacjach*. W cyberbezpieczeństwie jeden model może lepiej wykrywać skanowanie sieci, a inny sygnalizowanie przez malware; model stackingowy może nauczyć się odpowiednio polegać na każdym z nich.

Zespoły, niezależnie od tego, czy wykorzystują głosowanie, czy stacking, zwykle **zwiększają dokładność** i odporność. Ich wadą jest większa złożoność i czasami mniejsza interpretowalność (choć niektóre podejścia zespołowe, takie jak uśrednianie drzew decyzyjnych, nadal mogą dostarczać pewnych informacji, na przykład o ważności cech). W praktyce, jeśli pozwalają na to ograniczenia operacyjne, użycie zespołu może zwiększyć skuteczność wykrywania. Wiele zwycięskich rozwiązań w konkursach z zakresu cyberbezpieczeństwa (i ogólnie w konkursach Kaggle) wykorzystuje techniki zespołowe, aby uzyskać jeszcze lepsze wyniki.

<details>
<summary>Przykład -- zespół głosujący do wykrywania phishingu:</summary>
Aby zilustrować stacking modeli, połączmy kilka modeli, które omówiliśmy na przykładzie zbioru danych phishingowych. Jako modele bazowe wykorzystamy regresję logistyczną, drzewo decyzyjne i k-NN, a jako meta-modelu użyjemy Random Forest do agregowania ich predykcji. Meta-model będzie trenowany na wynikach modeli bazowych (z użyciem walidacji krzyżowej na zbiorze treningowym). Spodziewamy się, że model stackingowy osiągnie wyniki porównywalne z pojedynczymi modelami lub nieco lepsze.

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
Stacked ensemble wykorzystuje uzupełniające się zalety modeli bazowych. Na przykład regresja logistyczna może obsługiwać liniowe aspekty danych, drzewo decyzyjne może wychwytywać określone interakcje przypominające reguły, a k-NN może sprawdzać się w lokalnych sąsiedztwach przestrzeni cech. Meta-model (tutaj las losowy) może nauczyć się, jak ważyć te dane wejściowe. Uzyskane metryki często wskazują na poprawę (nawet niewielką) w porównaniu z metrykami dowolnego pojedynczego modelu. W naszym przykładzie phishingu, jeśli sama regresja logistyczna uzyskałaby na przykład wynik F1 równy 0,95, a drzewo 0,94, stack mógłby osiągnąć 0,96, wychwytując błędy popełniane przez każdy z modeli.

Metody ensemble takie jak ta pokazują zasadę, że *„łączenie wielu modeli zazwyczaj prowadzi do lepszej generalizacji”*.<sup>[[12]](#references)</sup> W cybersecurity można to wdrożyć, wykorzystując wiele silników detekcji (jeden może opierać się na regułach, inny na machine learning, a kolejny na wykrywaniu anomalii), a następnie warstwę agregującą ich alerty -- w praktyce jest to forma ensemble -- aby podjąć ostateczną decyzję z większą pewnością. Wdrażając takie systemy, należy uwzględnić dodatkową złożoność i zadbać o to, by ensemble nie stał się zbyt trudny w zarządzaniu ani wyjaśnianiu. Jednak pod względem dokładności ensemble i stacking to skuteczne narzędzia poprawiające wydajność modeli.

</details>

Podejścia oparte na sieciach neuronowych opisane na [stronie dotyczącej deep learning](AI-Deep-Learning.md) mogą uzupełniać te klasyczne modele w systemach wykrywania włamań, gdy zbiór danych i budżet obliczeniowy uzasadniają dodatkową złożoność.<sup>[[13]](#references)</sup>

## References

- [1] [AI i machine learning w cybersecurity - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Regresja liniowa — wyjaśnienie - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Regresja logistyczna - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Klasyfikacja ataków phishingowych i stron internetowych przy użyciu machine learning i wielu zbiorów danych (analiza porównawcza)"](https://arxiv.org/pdf/2101.02552)
- [5] [Drzewo decyzyjne - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Wykrywanie ataków typu denial of service przy użyciu klasyfikatora Random Forest z Information Gain"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Analiza wydajności modeli machine learning dla systemu wykrywania włamań z wykorzystaniem techniki selekcji cech Gini Impurity-based Weighted Random Forest (GIWRF)"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Czym jest Support Vector Machine? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Filtrowanie spamu metodą Naive Bayes - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [Czym są k-Nearest Neighbors (KNN)? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT bez tajemnic: jak działają LightGBM, XGBoost i CatBoost - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble learning: poprawa wydajności modeli przez łączenie ich mocnych stron - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Jak deep learning usprawnia systemy wykrywania włamań](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
