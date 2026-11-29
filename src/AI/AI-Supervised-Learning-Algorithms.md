# Überwachte Lernalgorithmen

{{#include ../banners/hacktricks-training.md}}

## Grundlegende Informationen

Beim überwachten Lernen werden gelabelte Daten verwendet, um Modelle zu trainieren, die Vorhersagen für neue, bisher unbekannte Eingaben treffen können. In der Cybersicherheit wird überwachtes Machine Learning häufig für Aufgaben wie Intrusion Detection (Klassifizierung von Netzwerkverkehr als *normal* oder *Angriff*), Malware-Erkennung (Unterscheidung zwischen schädlicher und gutartiger Software), Phishing-Erkennung (Identifizierung betrügerischer Websites oder E-Mails) und Spamfilterung eingesetzt.<sup>[[1]](#references)</sup> Jeder Algorithmus hat seine Stärken und eignet sich für unterschiedliche Problemtypen (Klassifizierung oder Regression). Im Folgenden betrachten wir wichtige überwachte Lernalgorithmen, erklären ihre Funktionsweise und demonstrieren ihren Einsatz mit realen Cybersicherheitsdatensätzen. Außerdem erörtern wir, wie die Kombination von Modellen (Ensemble Learning) die Vorhersageleistung häufig verbessern kann.

## Algorithmen

-   **Linear Regression:** Ein grundlegender Regressionsalgorithmus zur Vorhersage numerischer Ergebnisse, indem eine lineare Gleichung an die Daten angepasst wird.

-   **Logistic Regression:** Ein Klassifizierungsalgorithmus, der (trotz seines Namens) eine logistische Funktion verwendet, um die Wahrscheinlichkeit eines binären Ergebnisses zu modellieren.

-   **Decision Trees:** Baumstrukturierte Modelle, die Daten anhand von Merkmalen aufteilen, um Vorhersagen zu treffen; sie werden häufig wegen ihrer Interpretierbarkeit eingesetzt.

-   **Random Forests:** Ein Ensemble aus Decision Trees (mittels Bagging), das die Genauigkeit verbessert und Overfitting reduziert.

-   **Support Vector Machines (SVM):** Klassifikatoren mit maximalem Abstand, die die optimale trennende Hyperebene finden; für nichtlineare Daten können sie Kernel verwenden.

-   **Naive Bayes:** Ein probabilistischer Klassifikator, der auf dem Satz von Bayes basiert und die Unabhängigkeit der Merkmale voraussetzt; er wird bekanntlich bei der Spamfilterung eingesetzt.

-   **k-Nearest Neighbors (k-NN):** Ein einfacher „instanzbasierter“ Klassifikator, der ein Sample anhand der Mehrheitsklasse seiner nächsten Nachbarn klassifiziert.

-   **Gradient Boosting Machines:** Ensemble-Modelle (z. B. XGBoost, LightGBM), die durch das schrittweise Hinzufügen schwächerer Lerner (typischerweise Decision Trees) einen leistungsstarken Prädiktor erstellen.

Jeder Abschnitt unten enthält eine verbesserte Beschreibung des Algorithmus und ein **Python-Codebeispiel** mit Bibliotheken wie `pandas` und `scikit-learn` (und `PyTorch` für das Beispiel mit dem neuronalen Netzwerk). Die Beispiele verwenden öffentlich verfügbare Cybersicherheitsdatensätze (wie NSL-KDD für Intrusion Detection und einen Phishing-Websites-Datensatz) und folgen einem einheitlichen Aufbau:

1.  **Datensatz laden** (sofern verfügbar, per URL herunterladen).

2.  **Daten vorverarbeiten** (z. B. kategorische Merkmale kodieren, Werte skalieren und in Trainings- und Testdaten aufteilen).

3.  **Modell trainieren** anhand der Trainingsdaten.

4.  **Bewerten** anhand eines Testsatzes mit folgenden Metriken: Accuracy, Precision, Recall, F1-Score und ROC AUC für die Klassifizierung (und Mean Squared Error für die Regression).

Sehen wir uns die einzelnen Algorithmen genauer an:

### Linear Regression

Linear Regression ist ein **Regressionsalgorithmus**, der zur Vorhersage kontinuierlicher numerischer Werte dient. Er geht von einem linearen Zusammenhang zwischen den Eingabemerkmalen (unabhängigen Variablen) und der Ausgabe (abhängigen Variable) aus. Das Modell versucht, eine Gerade (oder eine Hyperebene bei höheren Dimensionen) anzupassen, die den Zusammenhang zwischen den Merkmalen und dem Zielwert am besten beschreibt. Dies geschieht in der Regel durch Minimierung der Summe der quadrierten Fehler zwischen den vorhergesagten und den tatsächlichen Werten (Methode der kleinsten Quadrate).<sup>[[2]](#references)</sup>

Die einfachste Form, Linear Regression darzustellen, ist eine Gerade:

```plaintext
y = mx + b
```

Wobei:

- `y` der vorhergesagte Wert (Ausgabe) ist
- `m` die Steigung der Linie (Koeffizient) ist
- `x` das Eingabemerkmal ist
- `b` der y-Achsenabschnitt ist

Das Ziel der linearen Regression ist es, die bestmögliche Linie zu finden, die den Unterschied zwischen den vorhergesagten Werten und den tatsächlichen Werten im Datensatz minimiert. Natürlich ist das sehr einfach: Es wäre eine gerade Linie, die zwei Kategorien trennt. Werden jedoch weitere Dimensionen hinzugefügt, wird die Linie komplexer:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Anwendungsfälle in der Cybersicherheit:* Lineare Regression wird für zentrale Sicherheitsaufgaben, bei denen es oft um Klassifikation geht, eher selten eingesetzt, kann aber zur Vorhersage numerischer Ergebnisse verwendet werden. So könnte man beispielsweise mithilfe linearer Regression **das Volumen des Netzwerkverkehrs vorhersagen** oder **die Anzahl der Angriffe in einem bestimmten Zeitraum schätzen**, basierend auf historischen Daten. Sie könnte auch einen Risikowert oder die erwartete Zeit bis zur Erkennung eines Angriffs anhand bestimmter Systemmetriken vorhersagen. In der Praxis werden zur Erkennung von Angriffen oder Malware häufiger Klassifikationsalgorithmen wie logistische Regression oder Entscheidungsbäume eingesetzt. Lineare Regression bildet jedoch eine Grundlage und ist für regressionsorientierte Analysen nützlich.

#### **Wichtige Merkmale der linearen Regression:**

-   **Art des Problems:** Regression (Vorhersage kontinuierlicher Werte). Ohne Anwendung eines Schwellenwerts auf die Ausgabe nicht für die direkte Klassifikation geeignet.

-   **Interpretierbarkeit:** Hoch -- Koeffizienten sind leicht zu interpretieren und zeigen den linearen Effekt jedes Merkmals.

-   **Vorteile:** Einfach und schnell; eine gute Ausgangsbasis für Regressionsaufgaben; funktioniert gut, wenn der tatsächliche Zusammenhang annähernd linear ist.

-   **Einschränkungen:** Kann komplexe oder nichtlineare Zusammenhänge ohne manuelle Feature-Erstellung nicht erfassen; neigt bei nichtlinearen Zusammenhängen zu Underfitting; ist empfindlich gegenüber Ausreißern, die die Ergebnisse verzerren können.

-   **Bestimmung der optimalen Anpassung:** Um die am besten passende Linie zu finden, die die möglichen Kategorien voneinander trennt, verwenden wir eine Methode namens **Ordinary Least Squares (OLS)**. Diese Methode minimiert die Summe der quadrierten Differenzen zwischen den beobachteten Werten und den vom linearen Modell vorhergesagten Werten.

<details>
<summary>Beispiel -- Vorhersage der Verbindungsdauer (Regression) in einem Intrusion-Datensatz
</summary>
Im Folgenden zeigen wir lineare Regression anhand des NSL-KDD-Cybersicherheitsdatensatzes. Wir behandeln dies als Regressionsproblem und sagen die `duration` von Netzwerkverbindungen anhand anderer Merkmale voraus. (Tatsächlich ist `duration` ein Merkmal von NSL-KDD; wir verwenden es hier nur zur Veranschaulichung der Regression.) Wir laden den Datensatz, verarbeiten ihn vor (kodieren kategoriale Merkmale), trainieren ein lineares Regressionsmodell und bewerten den Mean Squared Error (MSE) sowie den R²-Wert auf einem Testdatensatz.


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

In diesem Beispiel versucht das lineare Regressionsmodell, die Verbindungs-`duration` anhand anderer Netzwerkmerkmale vorherzusagen. Wir messen die Leistung mit dem Mean Squared Error (MSE) und R². Ein R²-Wert nahe 1,0 würde bedeuten, dass das Modell den größten Teil der Varianz von `duration` erklärt, während ein niedriger oder negativer R²-Wert auf eine schlechte Anpassung hindeutet. (Sei nicht überrascht, wenn R² hier niedrig ist – die Vorhersage von `duration` anhand der gegebenen Merkmale könnte schwierig sein, und die lineare Regression erfasst möglicherweise keine komplexen Muster.)
</details>

### Logistische Regression

Die logistische Regression ist ein **Klassifikations**algorithmus, der die Wahrscheinlichkeit modelliert, dass eine Instanz zu einer bestimmten Klasse gehört (typischerweise zur „positiven“ Klasse). Trotz ihres Namens wird die *logistische* Regression für diskrete Ergebnisse verwendet (anders als die lineare Regression, die für kontinuierliche Ergebnisse gedacht ist). Sie wird insbesondere für die **binäre Klassifikation** (zwei Klassen, z. B. bösartig vs. gutartig) eingesetzt, lässt sich aber auch auf Mehrklassenprobleme erweitern (mithilfe von Softmax- oder One-vs-Rest-Ansätzen).<sup>[[3]](#references)</sup>

Die logistische Regression verwendet die logistische Funktion (auch Sigmoidfunktion genannt), um vorhergesagte Werte auf Wahrscheinlichkeiten abzubilden. Die Sigmoidfunktion liefert Werte zwischen 0 und 1 und wächst entsprechend den Anforderungen der Klassifikation in einer S-förmigen Kurve. Das ist für binäre Klassifikationsaufgaben nützlich. Daher wird jedes Merkmal jeder Eingabe mit seinem zugewiesenen Gewicht multipliziert und das Ergebnis durch die Sigmoidfunktion geleitet, um eine Wahrscheinlichkeit zu erhalten:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Where:

- `p(y=1|x)` ist die Wahrscheinlichkeit, dass die Ausgabe `y` bei der Eingabe `x` den Wert 1 hat
- `e` ist die Basis des natürlichen Logarithmus
- `z` ist eine lineare Kombination der Eingabemerkmale, typischerweise dargestellt als `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Beachten Sie, dass es auch hier in der einfachsten Form eine Gerade ist, in komplexeren Fällen jedoch zu einer Hyperebene mit mehreren Dimensionen wird (eine pro Merkmal).

> [!TIP]
> *Anwendungsfälle in der Cybersicherheit:* Da viele Sicherheitsprobleme im Wesentlichen Ja/Nein-Entscheidungen sind, wird die logistische Regression häufig eingesetzt. Ein Intrusion-Detection-System könnte beispielsweise anhand von Merkmalen einer Netzwerkverbindung mithilfe logistischer Regression entscheiden, ob es sich um einen Angriff handelt. Bei der Phishing-Erkennung kann die logistische Regression Merkmale einer Website (URL-Länge, Vorhandensein des Symbols „@“ usw.) zu einer Wahrscheinlichkeit dafür kombinieren, dass es sich um Phishing handelt. Sie wurde in Spam-Filtern der ersten Generation eingesetzt und ist nach wie vor eine starke Baseline für viele Klassifizierungsaufgaben.

#### Logistische Regression für nicht-binäre Klassifizierung

Die logistische Regression ist für die binäre Klassifizierung konzipiert, kann aber mit Techniken wie **one-vs-rest** (OvR) oder **softmax regression** auf Mehrklassenprobleme erweitert werden. Bei OvR wird für jede Klasse ein separates logistisches Regressionsmodell trainiert, das diese als positive Klasse den übrigen Klassen gegenüberstellt. Die Klasse mit der höchsten vorhergesagten Wahrscheinlichkeit wird als endgültige Vorhersage ausgewählt. Softmax regression verallgemeinert die logistische Regression auf mehrere Klassen, indem die Softmax-Funktion auf die Ausgabeschicht angewendet wird und so eine Wahrscheinlichkeitsverteilung über alle Klassen erzeugt.

#### **Wichtige Eigenschaften der logistischen Regression:**

-   **Problemtyp:** Klassifizierung (normalerweise binär). Sie sagt die Wahrscheinlichkeit der positiven Klasse voraus.

-   **Interpretierbarkeit:** Hoch -- wie bei der linearen Regression können die Merkmalskoeffizienten anzeigen, wie jedes Merkmal die Log-Odds des Ergebnisses beeinflusst. Diese Transparenz wird im Sicherheitsbereich oft geschätzt, um zu verstehen, welche Faktoren zu einem Alarm beitragen.

-   **Vorteile:** Einfach und schnell zu trainieren; funktioniert gut, wenn der Zusammenhang zwischen den Merkmalen und den Log-Odds des Ergebnisses linear ist. Liefert Wahrscheinlichkeiten und ermöglicht dadurch eine Risikobewertung. Bei geeigneter Regularisierung generalisiert sie gut und kann Multikollinearität besser handhaben als eine einfache lineare Regression.

-   **Einschränkungen:** Nimmt eine lineare Entscheidungsgrenze im Merkmalsraum an (versagt, wenn die tatsächliche Grenze komplex/nichtlinear ist). Bei Problemen, bei denen Wechselwirkungen oder nichtlineare Effekte entscheidend sind, kann ihre Leistung geringer sein, sofern nicht manuell polynomialen oder Interaktionsmerkmale hinzugefügt werden. Außerdem ist die logistische Regression weniger effektiv, wenn sich die Klassen nicht einfach durch eine lineare Kombination von Merkmalen trennen lassen.


<details>
<summary>Beispiel -- Phishing-Website-Erkennung mit logistischer Regression:</summary>

Wir verwenden einen **Phishing Websites Dataset** (aus dem UCI-Repository), der extrahierte Merkmale von Websites enthält (etwa, ob die URL eine IP-Adresse enthält, das Alter der Domain, das Vorhandensein verdächtiger Elemente im HTML usw.) sowie eine Kennzeichnung, die angibt, ob es sich um eine Phishing- oder legitime Website handelt.<sup>[[4]](#references)</sup> Wir trainieren ein logistisches Regressionsmodell zur Klassifizierung von Websites und bewerten anschließend seine Accuracy, Precision, Recall, den F1-Score und die ROC AUC auf einer Testaufteilung.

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

In diesem Beispiel zur Erkennung von phishing erzeugt die logistische Regression für jede Website eine Wahrscheinlichkeit, mit der es sich um eine phishing-Website handelt. Durch die Bewertung von Accuracy, Precision, Recall und F1 erhalten wir einen Eindruck von der Leistung des Modells. Ein hoher Recall würde beispielsweise bedeuten, dass die meisten phishing-Websites erkannt werden (wichtig für die Sicherheit, um möglichst wenige Angriffe zu übersehen), während eine hohe Precision bedeutet, dass es nur wenige Fehlalarme gibt (wichtig, um eine Ermüdung der Analysten zu vermeiden). Die ROC AUC (Area Under the ROC Curve) liefert ein schwellenwertunabhängiges Maß für die Leistung (1.0 ist ideal, 0.5 ist nicht besser als Zufall). Die logistische Regression erbringt bei solchen Aufgaben oft gute Ergebnisse. Ist die Entscheidungsgrenze zwischen phishing- und legitimen Websites jedoch komplex, sind möglicherweise leistungsfähigere nichtlineare Modelle erforderlich.

</details>

### Entscheidungsbäume

Ein Entscheidungsbaum ist ein vielseitiger **überwachter Lernalgorithmus**, der sowohl für Klassifikations- als auch für Regressionsaufgaben verwendet werden kann. Er lernt ein hierarchisches, baumartiges Entscheidungsmodell auf Grundlage der Merkmale der Daten. Jeder innere Knoten des Baums steht für einen Test eines bestimmten Merkmals, jeder Zweig für ein Ergebnis dieses Tests und jedes Blatt für eine vorhergesagte Klasse (bei der Klassifikation) oder einen vorhergesagten Wert (bei der Regression).<sup>[[5]](#references)</sup>

Zum Erstellen eines Baums verwenden Algorithmen wie CART (Classification and Regression Tree) Maße wie **Gini-Unreinheit** oder **Informationsgewinn (Entropie)**, um bei jedem Schritt das beste Merkmal und den besten Schwellenwert für die Aufteilung der Daten auszuwählen. Bei jeder Aufteilung sollen die Daten so partitioniert werden, dass die Zielvariable in den resultierenden Teilmengen homogener wird (bei der Klassifikation soll jeder Knoten möglichst rein sein und überwiegend nur eine Klasse enthalten).

Entscheidungsbäume sind **sehr gut interpretierbar** -- man kann dem Pfad von der Wurzel bis zum Blatt folgen, um die Logik hinter einer Vorhersage nachzuvollziehen (z. B. *"IF `service = telnet` AND `src_bytes > 1000` AND `failed_logins > 3` THEN classify as attack"*). Das ist in der Cybersicherheit wertvoll, um zu erklären, warum ein bestimmter Alarm ausgelöst wurde. Bäume können sowohl numerische als auch kategoriale Daten auf natürliche Weise verarbeiten und erfordern nur wenig Vorverarbeitung (z. B. ist keine Skalierung der Merkmale erforderlich).

Ein einzelner Entscheidungsbaum kann jedoch leicht an die Trainingsdaten überangepasst werden, insbesondere wenn er tief wächst (viele Aufteilungen). Techniken wie das Beschneiden (Begrenzen der Baumtiefe oder Festlegen einer Mindestanzahl von Stichproben pro Blatt) werden häufig eingesetzt, um eine Überanpassung zu verhindern.

Ein Entscheidungsbaum besteht aus 3 Hauptkomponenten:
- **Wurzelknoten**: Der oberste Knoten des Baums, der den gesamten Datensatz repräsentiert.
- **Innere Knoten**: Knoten, die Merkmale und darauf basierende Entscheidungen repräsentieren.
- **Blattknoten**: Knoten, die das endgültige Ergebnis oder die Vorhersage repräsentieren.

Ein Baum könnte beispielsweise so aussehen:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Anwendungsfälle in der Cybersicherheit:* Entscheidungsbäume werden in Intrusion-Detection-Systemen verwendet, um **Regeln** zur Erkennung von Angriffen abzuleiten. Frühe IDS auf Basis von ID3/C4.5 generierten beispielsweise menschenlesbare Regeln, um normalen von bösartigem Datenverkehr zu unterscheiden. Sie kommen auch bei der Malware-Analyse zum Einsatz, um anhand von Merkmalen einer Datei (Dateigröße, Abschnittsentropie, API-Aufrufe usw.) zu entscheiden, ob sie bösartig ist. Durch ihre Verständlichkeit sind Entscheidungsbäume nützlich, wenn Transparenz erforderlich ist – ein Analyst kann den Baum untersuchen, um die Erkennungslogik zu überprüfen.

#### **Wichtige Merkmale von Entscheidungsbäumen:**

-   **Problemtyp:** Sowohl Klassifikation als auch Regression. Häufig für die Klassifikation von Angriffen und normalem Datenverkehr usw. verwendet.

-   **Interpretierbarkeit:** Sehr hoch – die Entscheidungen des Modells lassen sich visualisieren und als eine Reihe von Wenn-dann-Regeln verstehen. Dies ist in der Sicherheit ein großer Vorteil, wenn es um Vertrauen und die Überprüfung des Modellverhaltens geht.

-   **Vorteile:** Können nichtlineare Beziehungen und Interaktionen zwischen Merkmalen erfassen (jede Aufteilung kann als Interaktion betrachtet werden). Merkmale müssen weder skaliert noch One-Hot-codiert werden – Bäume verarbeiten sie nativ. Schnelle Inferenz (bei der Vorhersage wird lediglich ein Pfad im Baum durchlaufen).

-   **Einschränkungen:** Neigen zu Overfitting, wenn sie nicht kontrolliert werden (ein tiefer Baum kann sich den Trainingsdatensatz einprägen). Sie können instabil sein – kleine Änderungen an den Daten können zu einer anderen Baumstruktur führen. Als einzelne Modelle ist ihre Genauigkeit möglicherweise nicht mit der fortgeschrittenerer Methoden vergleichbar (Ensembles wie Random Forests erzielen in der Regel bessere Ergebnisse, da sie die Varianz verringern).

-   **Ermittlung der besten Aufteilung:**
  - **Gini-Unreinheit**: Misst die Unreinheit eines Knotens. Eine niedrigere Gini-Unreinheit weist auf eine bessere Aufteilung hin. Die Formel lautet:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Dabei ist `p_i` der Anteil der Instanzen in Klasse `i`.
  
  - **Entropie**: Misst die Unsicherheit im Datensatz. Eine niedrigere Entropie weist auf eine bessere Aufteilung hin. Die Formel lautet:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Dabei ist `p_i` der Anteil der Instanzen in Klasse `i`.
  
  - **Informationsgewinn**: Die Verringerung der Entropie oder der Gini-Unreinheit nach einer Aufteilung. Je höher der Informationsgewinn, desto besser die Aufteilung. Er wird wie folgt berechnet:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Außerdem endet ein Baum, wenn:
- Alle Instanzen in einem Knoten derselben Klasse angehören. Dies kann zu Overfitting führen.
- Die maximale (fest codierte) Tiefe des Baums erreicht ist. So lässt sich Overfitting verhindern.
- Die Anzahl der Instanzen in einem Knoten unter einem bestimmten Schwellenwert liegt. Auch so lässt sich Overfitting verhindern.
- Der Informationsgewinn durch weitere Aufteilungen unter einem bestimmten Schwellenwert liegt. Auch so lässt sich Overfitting verhindern.

<details>
<summary>Beispiel -- Entscheidungsbaum zur Intrusion Detection:</summary>
Wir trainieren einen Entscheidungsbaum mit dem NSL-KDD-Datensatz, um Netzwerkverbindungen als *normal* oder *Angriff* zu klassifizieren. NSL-KDD ist eine verbesserte Version des klassischen KDD-Cup-1999-Datensatzes. Er enthält Merkmale wie Protokolltyp, Dienst, Dauer und Anzahl fehlgeschlagener Logins sowie ein Label, das den Angriffstyp oder „normal“ angibt. Wir ordnen alle Angriffstypen der Klasse „Anomalie“ zu (binäre Klassifikation: normal vs. Anomalie). Nach dem Training bewerten wir die Leistung des Baums anhand des Testdatensatzes.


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

In diesem Beispiel eines Entscheidungsbaums haben wir die Baumtiefe auf 10 begrenzt, um extremes Overfitting zu vermeiden (der Parameter `max_depth=10`). Die Metriken zeigen, wie gut der Baum normalen von Angriffsdatenverkehr unterscheidet. Ein hoher Recall würde bedeuten, dass er die meisten Angriffe erkennt (wichtig für ein IDS), während eine hohe Precision wenige Fehlalarme bedeutet. Entscheidungsbäume erzielen bei strukturierten Daten oft eine ordentliche Genauigkeit, aber ein einzelner Baum erreicht möglicherweise nicht die bestmögliche Leistung. Dennoch ist die *Interpretierbarkeit* des Modells ein großer Vorteil -- wir könnten die Aufteilungen des Baums untersuchen, um beispielsweise zu sehen, welche Merkmale (z. B. `service`, `src_bytes` usw.) den größten Einfluss darauf haben, eine Verbindung als bösartig einzustufen.

</details>

### Random Forests

Random Forest ist eine **Ensemble-Learning**-Methode, die auf Entscheidungsbäumen aufbaut, um die Leistung zu verbessern. Ein Random Forest trainiert mehrere Entscheidungsbäume (daher „Forest“) und kombiniert ihre Ausgaben zu einer abschließenden Vorhersage (bei Klassifikationsaufgaben typischerweise durch Mehrheitsentscheid). Die beiden Hauptideen eines Random Forests sind **Bagging** (Bootstrap Aggregating) und **zufällige Merkmalsauswahl**:

-   **Bagging:** Jeder Baum wird mit einer zufälligen Bootstrap-Stichprobe der Trainingsdaten trainiert (Stichprobenziehung mit Zurücklegen). Dadurch unterscheiden sich die Bäume stärker voneinander.

-   **Zufällige Merkmalsauswahl:** Bei jeder Aufteilung eines Baums wird eine zufällige Teilmenge der Merkmale für die Aufteilung berücksichtigt (anstatt alle Merkmale). Dadurch werden die Bäume zusätzlich voneinander entkoppelt.

Durch die Mittelung der Ergebnisse vieler Bäume verringert der Random Forest die Varianz, die ein einzelner Entscheidungsbaum aufweisen kann. Einfach ausgedrückt: Einzelne Bäume können overfitten oder verrauschte Ergebnisse liefern, aber die Abstimmung einer großen Anzahl verschiedener Bäume glättet diese Fehler. Das Ergebnis ist oft ein Modell mit **höherer Genauigkeit** und besserer Generalisierung als ein einzelner Entscheidungsbaum. Außerdem können Random Forests die Merkmalswichtigkeit schätzen (indem sie ermitteln, wie stark die Aufteilung anhand jedes Merkmals die Unreinheit im Durchschnitt reduziert).

Random Forests haben sich in der **Cybersicherheit** für Aufgaben wie Intrusion Detection, Malware-Klassifizierung und Spam-Erkennung als bewährtes Verfahren etabliert. Sie liefern oft schon ohne aufwendige Optimierung gute Ergebnisse und können große Merkmalsmengen verarbeiten. Bei der Intrusion Detection kann ein Random Forest beispielsweise einen einzelnen Entscheidungsbaum übertreffen, indem er subtilere Angriffsmuster erkennt und weniger False Positives erzeugt. Studien haben gezeigt, dass Random Forests bei der Klassifizierung von Angriffen in Datensätzen wie NSL-KDD und UNSW-NB15 im Vergleich zu anderen Algorithmen gute Ergebnisse erzielen.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Wichtige Merkmale von Random Forests:**

-   **Problemtyp:** Vorwiegend Klassifikation (wird auch für Regression verwendet). Sehr gut geeignet für hochdimensionale strukturierte Daten, wie sie häufig in Sicherheitsprotokollen vorkommen.

-   **Interpretierbarkeit:** Geringer als bei einem einzelnen Entscheidungsbaum -- Hunderte von Bäumen lassen sich nicht ohne Weiteres auf einmal visualisieren oder erklären. Merkmalswichtigkeitswerte geben jedoch einen gewissen Einblick darin, welche Attribute den größten Einfluss haben.

-   **Vorteile:** Dank des Ensemble-Effekts im Allgemeinen höhere Genauigkeit als Modelle mit nur einem Baum. Robust gegenüber Overfitting -- selbst wenn einzelne Bäume overfitten, generalisiert das Ensemble besser. Verarbeitet sowohl numerische als auch kategoriale Merkmale und kann bis zu einem gewissen Grad mit fehlenden Daten umgehen. Außerdem ist es relativ robust gegenüber Ausreißern.

-   **Einschränkungen:** Das Modell kann groß sein (viele Bäume, die jeweils tief sein können). Vorhersagen sind langsamer als bei einem einzelnen Baum (da die Ergebnisse vieler Bäume aggregiert werden müssen). Weniger interpretierbar -- zwar sind wichtige Merkmale bekannt, aber die genaue Logik lässt sich nicht ohne Weiteres als einfache Regel nachvollziehen. Wenn der Datensatz extrem hochdimensional und dünn besetzt ist, kann das Training eines sehr großen Forests rechenintensiv sein.

-   **Trainingsprozess:**
  1. **Bootstrap-Stichprobenziehung**: Die Trainingsdaten werden zufällig mit Zurücklegen gezogen, um mehrere Teilmengen (Bootstrap-Stichproben) zu erstellen.
  2. **Baumkonstruktion**: Für jede Bootstrap-Stichprobe wird ein Entscheidungsbaum erstellt, wobei bei jeder Aufteilung eine zufällige Teilmenge der Merkmale verwendet wird. Dadurch unterscheiden sich die Bäume stärker voneinander.
  3. **Aggregation**: Bei Klassifikationsaufgaben wird die abschließende Vorhersage durch Mehrheitsentscheid unter den Vorhersagen aller Bäume getroffen. Bei Regressionsaufgaben ist die abschließende Vorhersage der Durchschnitt der Vorhersagen aller Bäume.

<details>
<summary>Beispiel -- Random Forest für Intrusion Detection (NSL-KDD):</summary>
Wir verwenden denselben NSL-KDD-Datensatz (binär als normal oder Anomalie gekennzeichnet) und trainieren einen Random-Forest-Klassifikator. Wir erwarten, dass der Random Forest dank der Ensemble-Mittelung, die die Varianz verringert, mindestens so gut wie der einzelne Entscheidungsbaum abschneidet. Wir bewerten ihn anhand derselben Metriken.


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

Der Random Forest erzielt bei dieser Aufgabe zur Intrusion Detection typischerweise starke Ergebnisse. Im Vergleich zum einzelnen Decision Tree können wir möglicherweise eine Verbesserung bei Kennzahlen wie F1 oder AUC beobachten, insbesondere bei Recall oder Precision, abhängig von den Daten. Dies entspricht der Erkenntnis, dass *„Random Forest (RF) ein Ensemble-Klassifikator ist und im Vergleich zu anderen traditionellen Klassifikatoren bei der effektiven Klassifizierung von Angriffen gut abschneidet.“*.<sup>[[6]](#references)</sup> Im Kontext des Security Operations kann ein Random-Forest-Modell Angriffe möglicherweise zuverlässiger kennzeichnen und gleichzeitig Fehlalarme reduzieren, da es viele Entscheidungsregeln mittelt. Die Feature Importance des Forest kann Aufschluss darüber geben, welche Netzwerkmerkmale besonders aussagekräftig für Angriffe sind (z. B. bestimmte Netzwerkdienste oder ungewöhnliche Paketanzahlen).

</details>

### Support Vector Machines (SVM)

Support Vector Machines sind leistungsstarke überwachende Lernmodelle, die hauptsächlich zur Klassifizierung (und auch zur Regression als SVR) eingesetzt werden. Eine SVM versucht, die **optimale trennende Hyperebene** zu finden, die den Abstand zwischen zwei Klassen maximiert. Nur eine Teilmenge der Trainingspunkte (die „Support Vectors“, die der Grenze am nächsten liegen) bestimmt die Position dieser Hyperebene. Indem sie den Abstand maximieren (die Distanz zwischen den Support Vectors und der Hyperebene), erzielen SVMs in der Regel eine gute Generalisierung.<sup>[[8]](#references)</sup>

Entscheidend für die Leistungsfähigkeit von SVMs ist die Möglichkeit, **Kernel-Funktionen** zu verwenden, um nichtlineare Zusammenhänge zu verarbeiten. Die Daten können implizit in einen höherdimensionalen Merkmalsraum transformiert werden, in dem möglicherweise eine lineare Trennfläche existiert. Zu den gängigen Kernels gehören Polynomial-, Radial-Basis-Function- (RBF-) und Sigmoid-Kernels. Wenn Netzwerkverkehrsklassen beispielsweise im ursprünglichen Merkmalsraum nicht linear trennbar sind, kann ein RBF-Kernel sie in eine höhere Dimension abbilden, in der die SVM eine lineare Trennung findet (die im ursprünglichen Raum einer nichtlinearen Grenze entspricht). Durch die Möglichkeit, verschiedene Kernels auszuwählen, können SVMs eine Vielzahl von Problemen bewältigen.

SVMs erzielen bekanntermaßen gute Ergebnisse bei hochdimensionalen Merkmalsräumen (etwa bei Textdaten oder Malware-Opcode-Sequenzen) und in Fällen, in denen die Anzahl der Merkmale im Verhältnis zur Anzahl der Stichproben groß ist. In vielen frühen Cybersecurity-Anwendungen, etwa bei der Malware-Klassifizierung und der anomaliebasierten Intrusion Detection in den 2000er-Jahren, waren sie beliebt und erreichten häufig eine hohe Genauigkeit.

SVMs lassen sich jedoch nur schwer auf sehr große Datensätze skalieren (die Trainingskomplexität wächst überproportional mit der Anzahl der Stichproben, und der Speicherbedarf kann hoch sein, da möglicherweise viele Support Vectors gespeichert werden müssen). In der Praxis kann eine SVM bei Aufgaben wie der Netzwerk-Intrusion-Detection mit Millionen von Datensätzen zu langsam sein, wenn nicht sorgfältig Stichproben gezogen oder Näherungsverfahren verwendet werden.

#### **Key characteristics of SVM:**

-   **Problemtyp:** Klassifizierung (binär oder multiklassig über One-vs-One/One-vs-Rest) und Regressionsvarianten. Wird häufig für die binäre Klassifizierung mit klarer Abstandstrennung verwendet.

-   **Interpretierbarkeit:** Mittel -- SVMs sind nicht so gut interpretierbar wie Decision Trees oder logistische Regression. Zwar lassen sich die Datenpunkte identifizieren, die als Support Vectors dienen, und es lässt sich teilweise erkennen, welche Merkmale einflussreich sein könnten (anhand der Gewichte beim linearen Kernel), in der Praxis werden SVMs (insbesondere mit nichtlinearen Kernels) jedoch als Black-Box-Klassifikatoren behandelt.

-   **Vorteile:** Effektiv in hochdimensionalen Räumen; kann mit dem Kernel-Trick komplexe Entscheidungsgrenzen modellieren; robust gegenüber Overfitting, wenn der Abstand maximiert wird (insbesondere mit einem passenden Regularisierungsparameter C); funktioniert auch dann gut, wenn die Klassen nicht weit voneinander entfernt sind (findet einen bestmöglichen Kompromiss für die Grenze).

-   **Einschränkungen:** **Rechenintensiv** bei großen Datensätzen (Training und Vorhersage skalieren mit zunehmender Datenmenge schlecht). Kernel- und Regularisierungsparameter (C, Kernel-Typ, Gamma für RBF usw.) müssen sorgfältig abgestimmt werden. Liefert nicht direkt probabilistische Ausgaben (mit Platt Scaling lassen sich jedoch Wahrscheinlichkeiten berechnen). Außerdem können SVMs empfindlich auf die Wahl der Kernel-Parameter reagieren -- eine ungeeignete Wahl kann zu Underfitting oder Overfitting führen.

*Einsatzgebiete in der Cybersecurity:* SVMs wurden für die **Malware-Erkennung** (z. B. die Klassifizierung von Dateien anhand extrahierter Merkmale oder Opcode-Sequenzen), die **Netzwerk-Anomalieerkennung** (Klassifizierung des Datenverkehrs als normal oder bösartig) und die **Phishing-Erkennung** (anhand von URL-Merkmalen) verwendet. Eine SVM könnte beispielsweise Merkmale einer E-Mail (Anzahl bestimmter Schlüsselwörter, Reputationswerte des Absenders usw.) verarbeiten und sie als Phishing oder legitim klassifizieren. Sie wurden auch auf Merkmalsdatensätze wie KDD für die **Intrusion Detection** angewendet und erreichten häufig eine hohe Genauigkeit, allerdings auf Kosten des Rechenaufwands.

<details>
<summary>Beispiel -- SVM zur Malware-Klassifizierung:</summary>
Wir verwenden erneut den Datensatz zu Phishing-Websites, diesmal mit einer SVM. Da SVMs langsam sein können, verwenden wir bei Bedarf eine Teilmenge der Daten für das Training (der Datensatz umfasst etwa 11.000 Instanzen, was für eine SVM noch gut zu bewältigen ist). Wir verwenden einen RBF-Kernel, der häufig für nichtlineare Daten eingesetzt wird, und aktivieren Wahrscheinlichkeitsschätzungen, um die ROC AUC zu berechnen.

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

Das SVM-Modell gibt Metriken aus, die wir mit der logistischen Regression für dieselbe Aufgabe vergleichen können. Wir könnten feststellen, dass SVM eine hohe Accuracy und AUC erzielt, wenn sich die Daten anhand der Features gut trennen lassen. Umgekehrt übertrifft SVM die logistische Regression möglicherweise nicht wesentlich, wenn der Datensatz viele verrauschte Daten oder überlappende Klassen enthält. In der Praxis können SVMs bessere Ergebnisse liefern, wenn komplexe, nichtlineare Beziehungen zwischen Features und Klassen bestehen – der RBF-Kernel kann gekrümmte Entscheidungsgrenzen erfassen, die der logistischen Regression entgehen würden. Wie bei allen Modellen müssen `C` (Regularisierung) und Kernelparameter (wie `gamma` für RBF) sorgfältig abgestimmt werden, um Bias und Varianz auszubalancieren.

</details>

#### Unterschiede zwischen logistischer Regression und SVM

| Aspekt | **Logistische Regression** | **Support Vector Machines** |
|---|---|---|
| **Zielfunktion** | Minimiert **Log-Loss** (Kreuzentropie). | Maximiert den **Margin** und minimiert dabei den **Hinge-Loss**. |
| **Entscheidungsgrenze** | Bestimmt die **bestangepasste Hyperebene**, die _P(y\|x)_ modelliert. | Bestimmt die **Hyperebene mit maximalem Margin** (größter Abstand zu den nächstgelegenen Punkten). |
| **Ausgabe** | **Probabilistisch** – liefert kalibrierte Klassenwahrscheinlichkeiten über σ(w·x + b). | **Deterministisch** – gibt Klassenlabels zurück; Wahrscheinlichkeiten erfordern zusätzliche Schritte (z. B. Platt Scaling). |
| **Regularisierung** | L2 (Standard) oder L1; gleicht Underfitting und Overfitting direkt aus. | Der Parameter C gleicht die Margin-Breite gegen Fehlklassifizierungen ab; Kernelparameter erhöhen die Komplexität. |
| **Kernels / Nichtlinearität** | Die native Form ist **linear**; Nichtlinearität wird durch Feature Engineering hinzugefügt. | Der integrierte **Kernel-Trick** (RBF, Poly usw.) ermöglicht die Modellierung komplexer Grenzen in hochdimensionalen Räumen. |
| **Skalierbarkeit** | Löst eine konvexe Optimierung in **O(nd)**; eignet sich gut für sehr große n. | Das Training kann ohne spezialisierte Solver **O(n²–n³)** an Speicher/Zeit erfordern; weniger geeignet für sehr große n. |
| **Interpretierbarkeit** | **Hoch** – Gewichte zeigen den Einfluss der Features; das Odds Ratio ist intuitiv verständlich. | Bei nichtlinearen Kernels **niedrig**; Support Vectors sind spärlich, aber nicht leicht zu erklären. |
| **Empfindlichkeit gegenüber Ausreißern** | Verwendet einen glatten Log-Loss → weniger empfindlich. | Hinge-Loss mit hartem Margin kann **empfindlich** sein; Soft-Margin (C) wirkt dem entgegen. |
| **Typische Anwendungsfälle** | Kreditbewertung, medizinische Risiken, A/B-Tests – wenn **Wahrscheinlichkeiten und Erklärbarkeit** wichtig sind. | Bild-/Textklassifizierung, Bioinformatik – wenn **komplexe Grenzen** und **hochdimensionale Daten** wichtig sind. |

* **Wenn du kalibrierte Wahrscheinlichkeiten oder Interpretierbarkeit benötigst oder mit riesigen Datensätzen arbeitest – wähle die logistische Regression.**
* **Wenn du ein flexibles Modell benötigst, das nichtlineare Beziehungen ohne manuelles Feature Engineering erfassen kann – wähle SVM (mit Kernels).**
* Beide optimieren konvexe Zielfunktionen, daher sind **globale Minima garantiert**. Die Kernel von SVM bringen jedoch zusätzliche Hyperparameter und Rechenaufwand mit sich.

### Naive Bayes

Naive Bayes ist eine Familie **probabilistischer Klassifikatoren**, die auf der Anwendung des Satzes von Bayes unter der starken Annahme der Unabhängigkeit zwischen Features basiert. Trotz dieser „naiven“ Annahme funktioniert Naive Bayes bei bestimmten Anwendungen oft überraschend gut, insbesondere bei solchen mit Text- oder kategorialen Daten, wie etwa der Spam-Erkennung.<sup>[[9]](#references)</sup>


#### Satz von Bayes

Der Satz von Bayes ist die Grundlage für Naive-Bayes-Klassifikatoren. Er stellt einen Zusammenhang zwischen den bedingten und den marginalen Wahrscheinlichkeiten zufälliger Ereignisse her. Die Formel lautet:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Wobei:
- `P(A|B)` die Posterior-Wahrscheinlichkeit der Klasse `A` angesichts des Merkmals `B` ist.
- `P(B|A)` die Likelihood des Merkmals `B` angesichts der Klasse `A` ist.
- `P(A)` die Prior-Wahrscheinlichkeit der Klasse `A` ist.
- `P(B)` die Prior-Wahrscheinlichkeit des Merkmals `B` ist.

Wenn wir beispielsweise klassifizieren möchten, ob ein Text von einem Kind oder einem Erwachsenen geschrieben wurde, können wir die Wörter im Text als Merkmale verwenden. Auf Grundlage einiger Anfangsdaten berechnet der Naive-Bayes-Klassifikator im Voraus die Wahrscheinlichkeiten dafür, dass jedes Wort zu einer der möglichen Klassen (Kind oder Erwachsener) gehört. Wird ein neuer Text eingegeben, berechnet er für jede mögliche Klasse die Wahrscheinlichkeit angesichts der Wörter im Text und wählt die Klasse mit der höchsten Wahrscheinlichkeit aus.

Wie dieses Beispiel zeigt, ist der Naive-Bayes-Klassifikator sehr einfach und schnell. Er setzt jedoch voraus, dass die Merkmale unabhängig sind, was bei realen Daten nicht immer der Fall ist.


#### Arten von Naive-Bayes-Klassifikatoren

Es gibt verschiedene Arten von Naive-Bayes-Klassifikatoren, abhängig vom Datentyp und der Verteilung der Merkmale:
- **Gaussian Naive Bayes**: Nimmt an, dass die Merkmale einer Gaußschen (Normal-)Verteilung folgen. Eignet sich für kontinuierliche Daten.
- **Multinomial Naive Bayes**: Nimmt an, dass die Merkmale einer Multinomialverteilung folgen. Eignet sich für diskrete Daten, etwa Wortanzahlen bei der Textklassifikation.
- **Bernoulli Naive Bayes**: Nimmt an, dass die Merkmale binär (0 oder 1) sind. Eignet sich für binäre Daten, etwa das Vorhandensein oder Fehlen von Wörtern bei der Textklassifikation.
- **Categorical Naive Bayes**: Nimmt an, dass die Merkmale kategoriale Variablen sind. Eignet sich für kategoriale Daten, etwa zur Klassifizierung von Früchten anhand ihrer Farbe und Form.


#### **Wichtige Merkmale von Naive Bayes:**

-   **Problemtyp:** Klassifikation (binär oder multiklassig). Wird häufig für Textklassifikationsaufgaben in der Cybersicherheit verwendet (Spam, Phishing usw.).

-   **Interpretierbarkeit:** Mittel -- das Modell ist nicht so direkt interpretierbar wie ein Entscheidungsbaum, aber man kann die erlernten Wahrscheinlichkeiten untersuchen (z. B. welche Wörter bei Spam- bzw. Ham-E-Mails am wahrscheinlichsten vorkommen). Bei Bedarf lässt sich die Modellform (Wahrscheinlichkeiten für jedes Merkmal angesichts der Klasse) nachvollziehen.

-   **Vorteile:** **Sehr schnelles** Training und schnelle Vorhersagen, selbst bei großen Datensätzen (linear zur Anzahl der Instanzen * Anzahl der Merkmale). Benötigt vergleichsweise wenige Daten, um Wahrscheinlichkeiten zuverlässig zu schätzen, besonders bei geeigneter Glättung. Als Baseline ist der Klassifikator oft überraschend genau, vor allem wenn die Merkmale unabhängig Evidenz für die Klasse liefern. Funktioniert gut mit hochdimensionalen Daten (z. B. Tausenden von Merkmalen aus Text). Außer dem Festlegen eines Glättungsparameters ist keine komplexe Abstimmung erforderlich.

-   **Einschränkungen:** Die Unabhängigkeitsannahme kann die Genauigkeit einschränken, wenn Merkmale stark korreliert sind. In Netzwerkdaten könnten beispielsweise Merkmale wie `src_bytes` und `dst_bytes` korreliert sein; Naive Bayes erfasst diese Wechselwirkung nicht. Bei sehr großen Datenmengen können ausdrucksstärkere Modelle (wie Ensembles oder neuronale Netze) NB übertreffen, indem sie Abhängigkeiten zwischen Merkmalen lernen. Wenn außerdem eine bestimmte Merkmalskombination nötig ist, um einen Angriff zu erkennen (statt dass einzelne Merkmale unabhängig voneinander ausschlaggebend sind), stößt NB an seine Grenzen.

> [!TIP]
> *Einsatzmöglichkeiten in der Cybersicherheit:* Der klassische Anwendungsfall ist die **Spam-Erkennung** -- Naive Bayes bildete die Grundlage früher Spamfilter. Dabei wurden die Häufigkeiten bestimmter Tokens (Wörter, Phrasen, IP-Adressen) verwendet, um die Wahrscheinlichkeit zu berechnen, dass eine E-Mail Spam ist. Der Klassifikator wird auch zur **Erkennung von Phishing-E-Mails** und zur **URL-Klassifizierung** eingesetzt, wobei das Vorhandensein bestimmter Schlüsselwörter oder Merkmale (wie "login.php" in einer URL oder `@` in einem URL-Pfad) zur Phishing-Wahrscheinlichkeit beitragen. Bei der Malware-Analyse könnte man sich einen Naive-Bayes-Klassifikator vorstellen, der anhand bestimmter API-Aufrufe oder Berechtigungen in Software vorhersagt, ob es sich um Malware handelt. Obwohl fortschrittlichere Algorithmen oft bessere Ergebnisse erzielen, bleibt Naive Bayes dank seiner Geschwindigkeit und Einfachheit eine gute Baseline.

<details>
<summary>Beispiel -- Naive Bayes zur Phishing-Erkennung:</summary>
Zur Veranschaulichung von Naive Bayes verwenden wir Gaussian Naive Bayes mit dem NSL-KDD-Einbruchserkennungsdatensatz (mit binären Labels). Gaussian NB behandelt jedes Merkmal so, als folge es je Klasse einer Normalverteilung. Das ist eine grobe Wahl, da viele Netzwerkmerkmale diskret oder stark schief verteilt sind. Sie zeigt aber, wie NB auf kontinuierliche Merkmalsdaten angewendet werden kann. Alternativ könnten wir Bernoulli NB auf einem Datensatz mit binären Merkmalen verwenden (etwa einer Menge ausgelöster Alerts). Hier bleiben wir jedoch zur Kontinuität bei NSL-KDD.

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

Dieser Code trainiert einen Naive-Bayes-Klassifikator, um Angriffe zu erkennen. Naive Bayes berechnet anhand der Trainingsdaten Wahrscheinlichkeiten wie `P(service=http | Attack)` und `P(Service=http | Normal)` und nimmt dabei an, dass die Merkmale unabhängig voneinander sind. Anschließend verwendet das Modell diese Wahrscheinlichkeiten, um neue Verbindungen anhand der beobachteten Merkmale entweder als normal oder als Angriff einzustufen. Die Leistung von NB auf NSL-KDD ist möglicherweise nicht so hoch wie die fortgeschrittenerer Modelle (da die Unabhängigkeit der Merkmale nicht gegeben ist), aber sie ist oft ordentlich und bietet den Vorteil einer extrem hohen Geschwindigkeit. In Szenarien wie der Echtzeit-E-Mail-Filterung oder der ersten Triage von URLs kann ein Naive-Bayes-Modell offensichtlich schädliche Fälle schnell und mit geringem Ressourcenverbrauch markieren.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors ist einer der einfachsten Algorithmen für maschinelles Lernen. Es handelt sich um ein **nichtparametrisches, instanzbasiertes** Verfahren, das Vorhersagen anhand der Ähnlichkeit mit Beispielen im Trainingssatz trifft. Die Idee bei der Klassifikation ist: Um einen neuen Datenpunkt zu klassifizieren, sucht man die **k** nächstgelegenen Punkte in den Trainingsdaten (seine „nächsten Nachbarn“) und weist ihm die Mehrheitsklasse dieser Nachbarn zu. Die „Nähe“ wird durch ein Distanzmaß definiert, typischerweise die euklidische Distanz bei numerischen Daten (für andere Merkmals- oder Problemtypen können auch andere Distanzen verwendet werden).<sup>[[10]](#references)</sup>

k-NN erfordert *kein explizites Training* -- in der „Trainingsphase“ wird lediglich der Datensatz gespeichert. Die gesamte Arbeit findet während der Abfrage (Vorhersage) statt: Der Algorithmus muss die Distanzen vom Abfragepunkt zu allen Trainingspunkten berechnen, um die nächstgelegenen zu finden. Dadurch ist die Vorhersagezeit **linear zur Anzahl der Trainingsbeispiele**, was bei großen Datensätzen kostspielig sein kann. Daher eignet sich k-NN am besten für kleinere Datensätze oder Szenarien, in denen man für Einfachheit Abstriche bei Speicherbedarf und Geschwindigkeit in Kauf nehmen kann.

Trotz seiner Einfachheit kann k-NN sehr komplexe Entscheidungsgrenzen modellieren (da die Entscheidungsgrenze praktisch jede Form annehmen kann, die durch die Verteilung der Beispiele vorgegeben ist). Es funktioniert tendenziell gut, wenn die Entscheidungsgrenze sehr unregelmäßig ist und viele Daten vorhanden sind -- sozusagen, indem man die Daten „für sich sprechen lässt“. In hohen Dimensionen können Distanzmaße jedoch an Aussagekraft verlieren (Fluch der Dimensionalität), und das Verfahren kann Schwierigkeiten haben, sofern nicht sehr viele Beispiele vorliegen.

*Anwendungsfälle in der Cybersicherheit:* k-NN wurde für die Anomalieerkennung eingesetzt -- beispielsweise könnte ein Intrusion-Detection-System ein Netzwerkereignis als schädlich einstufen, wenn die meisten seiner nächsten Nachbarn (frühere Ereignisse) schädlich waren. Wenn normaler Traffic Cluster bildet und Angriffe Ausreißer sind, ermöglicht ein K-NN-Verfahren (mit k=1 oder einem kleinen k) im Grunde eine **Anomalieerkennung anhand des nächsten Nachbarn**. k-NN wurde auch zur Klassifizierung von Malware-Familien anhand binärer Merkmalsvektoren eingesetzt: Eine neue Datei könnte einer bestimmten Malware-Familie zugeordnet werden, wenn sie im Merkmalsraum bekannten Instanzen dieser Familie sehr nahekommt. In der Praxis ist k-NN nicht so verbreitet wie besser skalierbare Algorithmen, aber das Verfahren ist konzeptionell einfach und wird manchmal als Baseline oder für kleinere Probleme verwendet.

#### **Wichtige Eigenschaften von k-NN:**

-   **Problemtyp:** Klassifikation (es gibt auch Varianten für Regression). Es handelt sich um ein *Lazy-Learning*-Verfahren -- es wird kein explizites Modell angepasst.

-   **Interpretierbarkeit:** Niedrig bis mittel -- es gibt kein globales Modell und keine prägnante Erklärung, aber man kann Ergebnisse interpretieren, indem man die nächsten Nachbarn betrachtet, die eine Entscheidung beeinflusst haben (z. B. „Dieser Netzwerkfluss wurde als schädlich eingestuft, weil er diesen 3 bekannten schädlichen Flows ähnelt“). Erklärungen können sich also auf Beispiele stützen.

-   **Vorteile:** Sehr einfach zu implementieren und zu verstehen. Macht keine Annahmen über die Datenverteilung (nichtparametrisch). Kann Mehrklassenprobleme auf natürliche Weise verarbeiten. Das Verfahren ist **adaptiv**, da Entscheidungsgrenzen sehr komplex sein und durch die Datenverteilung geformt werden können.

-   **Einschränkungen:** Bei großen Datensätzen können Vorhersagen langsam sein (es müssen viele Distanzen berechnet werden). Hoher Speicherbedarf -- alle Trainingsdaten werden gespeichert. Die Leistung nimmt in hochdimensionalen Merkmalsräumen ab, da alle Punkte dazu tendieren, nahezu gleich weit voneinander entfernt zu sein (wodurch der Begriff „nächster“ an Bedeutung verliert). *k* (die Anzahl der Nachbarn) muss passend gewählt werden -- ein zu kleines k kann verrauschte Ergebnisse liefern, ein zu großes k kann irrelevante Punkte anderer Klassen einbeziehen. Außerdem sollten die Merkmale angemessen skaliert werden, da Distanzberechnungen empfindlich auf Skalierung reagieren.

<details>
<summary>Beispiel -- k-NN zur Phishing-Erkennung:</summary>

Wir verwenden erneut NSL-KDD (binäre Klassifikation). Da k-NN rechenintensiv ist, verwenden wir eine Teilmenge der Trainingsdaten, damit die Demonstration überschaubar bleibt. Wir wählen beispielsweise 20.000 Trainingsbeispiele aus den insgesamt 125.000 und verwenden k=5 Nachbarn. Nach dem Training (bei dem die Daten lediglich gespeichert werden) bewerten wir das Modell anhand des Testdatensatzes. Außerdem skalieren wir die Merkmale für die Distanzberechnung, damit kein einzelnes Merkmal aufgrund seiner Skalierung dominiert.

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

Das k-NN-Modell klassifiziert eine Verbindung, indem es sich die 5 nächstgelegenen Verbindungen in der Teilmenge des Trainingsdatensatzes ansieht. Wenn beispielsweise 4 dieser Nachbarn Angriffe (Anomalien) und 1 normal ist, wird die neue Verbindung als Angriff klassifiziert. Die Leistung könnte angemessen sein, liegt jedoch oft nicht so hoch wie bei einem gut abgestimmten Random Forest oder SVM auf denselben Daten. k-NN kann sich jedoch manchmal besonders bewähren, wenn die Klassenverteilungen sehr unregelmäßig und komplex sind – indem es im Grunde eine speicherbasierte Suche verwendet. In der Cybersicherheit könnte k-NN (mit k=1 oder einem kleinen k) zur Erkennung bekannter Angriffsmuster anhand von Beispielen oder als Komponente in komplexeren Systemen eingesetzt werden (z. B. zum Clustering und anschließenden Klassifizieren anhand der Clusterzugehörigkeit).
</details>

### Gradient-Boosting-Maschinen (z. B. XGBoost)

Gradient-Boosting-Maschinen gehören zu den leistungsstärksten Algorithmen für strukturierte Daten. **Gradient Boosting** bezeichnet die Technik, ein Ensemble aus schwachen Lernern (oft Entscheidungsbäumen) sequenziell aufzubauen, wobei jedes neue Modell die Fehler des vorherigen Ensembles korrigiert. Anders als beim Bagging (Random Forests), bei dem Bäume parallel erstellt und gemittelt werden, baut Boosting die Bäume *nacheinander* auf, wobei jeder Baum stärker auf die Instanzen fokussiert, die vorherige Bäume falsch vorhergesagt haben.<sup>[[11]](#references)</sup>

Die beliebtesten Implementierungen der letzten Jahre sind **XGBoost**, **LightGBM** und **CatBoost**. Alle drei sind Bibliotheken für Gradient-Boosting-Entscheidungsbäume (GBDT). Sie waren bei Machine-Learning-Wettbewerben und in Anwendungen äußerst erfolgreich und **erzielten oft Spitzenleistungen bei tabellarischen Datensätzen**. In der Cybersicherheit haben Forschende und Praktiker Gradient-Boosting-Bäume für Aufgaben wie **Malware-Erkennung** (anhand von Merkmalen, die aus Dateien oder Laufzeitverhalten extrahiert wurden) und **Network Intrusion Detection** eingesetzt. Ein Gradient-Boosting-Modell kann beispielsweise viele schwache Regeln (Bäume) wie „wenn viele SYN-Pakete und ein ungewöhnlicher Port -> wahrscheinlich ein Scan“ zu einem leistungsstarken kombinierten Detektor zusammenführen, der zahlreiche subtile Muster berücksichtigt.

Warum sind Boosted Trees so effektiv? Jeder Baum in der Sequenz wird anhand der *verbleibenden Fehler* (Gradienten) der Vorhersagen des aktuellen Ensembles trainiert. Auf diese Weise **„verstärkt“** das Modell nach und nach die Bereiche, in denen es Schwächen aufweist. Da Entscheidungsbäume als Basislerner verwendet werden, kann das finale Modell komplexe Wechselwirkungen und nichtlineare Beziehungen erfassen. Außerdem beinhaltet Boosting von Natur aus eine Form der eingebauten Regularisierung: Durch das Hinzufügen vieler kleiner Bäume (und die Skalierung ihrer Beiträge mithilfe einer Lernrate) generalisiert das Modell oft gut, ohne stark zu überfitten, sofern geeignete Parameter gewählt werden.

#### **Wichtige Eigenschaften von Gradient Boosting:**

-   **Art des Problems:** Vor allem Klassifikation und Regression. In der Sicherheit meist Klassifikation (z. B. binäre Klassifizierung einer Verbindung oder Datei). Es unterstützt binäre Klassifikation, Mehrklassenklassifikation (mit geeigneter Verlustfunktion) und sogar Ranking-Probleme.

-   **Interpretierbarkeit:** Niedrig bis mittel. Ein einzelner Boosted Tree ist zwar klein, aber ein vollständiges Modell kann Hunderte von Bäumen umfassen und ist als Ganzes für Menschen nicht interpretierbar. Wie Random Forest kann es jedoch Merkmalswichtigkeitswerte liefern. Außerdem können Tools wie SHAP (SHapley Additive exPlanations) verwendet werden, um einzelne Vorhersagen bis zu einem gewissen Grad zu interpretieren.

-   **Vorteile:** Oft der **leistungsstärkste** Algorithmus für strukturierte/tabellarische Daten. Kann komplexe Muster und Wechselwirkungen erkennen. Bietet zahlreiche Stellschrauben (Anzahl der Bäume, Tiefe der Bäume, Lernrate, Regularisierungsterme), um die Modellkomplexität anzupassen und Overfitting zu verhindern. Moderne Implementierungen sind auf Geschwindigkeit optimiert (XGBoost verwendet beispielsweise Informationen aus Gradienten zweiter Ordnung und effiziente Datenstrukturen). Kann unausgewogene Daten in der Regel besser verarbeiten, wenn geeignete Verlustfunktionen verwendet oder Stichprobengewichte angepasst werden.

-   **Einschränkungen:** Schwieriger abzustimmen als einfachere Modelle; das Training kann langsam sein, wenn die Bäume tief sind oder die Anzahl der Bäume groß ist (ist aber meist dennoch schneller als das Training eines vergleichbaren Deep-Neural-Networks auf denselben Daten). Ohne Abstimmung kann das Modell überfitten (z. B. bei zu vielen tiefen Bäumen und unzureichender Regularisierung). Aufgrund der vielen Hyperparameter erfordert der effektive Einsatz von Gradient Boosting möglicherweise mehr Fachkenntnis oder Experimente. Außerdem verarbeitet es wie andere baumbasierte Methoden sehr dünn besetzte hochdimensionale Daten nicht von sich aus so effizient wie lineare Modelle oder Naive Bayes (kann aber dennoch eingesetzt werden, etwa bei der Textklassifizierung, ist ohne Feature Engineering jedoch möglicherweise nicht die erste Wahl).

> [!TIP]
> *Anwendungsfälle in der Cybersicherheit:* Nahezu überall dort, wo ein Entscheidungsbaum oder Random Forest eingesetzt werden könnte, lässt sich mit einem Gradient-Boosting-Modell möglicherweise eine höhere Genauigkeit erzielen. Bei **Wettbewerben zur Malware-Erkennung von Microsoft** wurde beispielsweise häufig XGBoost mit aufbereiteten Merkmalen aus Binärdateien eingesetzt. Die Forschung zu **Network Intrusion Detection** berichtet oft von Spitzenresultaten mit GBDTs (z. B. XGBoost auf den Datensätzen CIC-IDS2017 oder UNSW-NB15). Diese Modelle können eine breite Palette von Merkmalen (Protokolltypen, Häufigkeit bestimmter Ereignisse, statistische Merkmale des Datenverkehrs usw.) verarbeiten und kombinieren, um Bedrohungen zu erkennen. Bei der Phishing-Erkennung kann Gradient Boosting lexikalische Merkmale von URLs, Merkmale zur Domain-Reputation und Merkmale des Seiteninhalts kombinieren, um eine sehr hohe Genauigkeit zu erzielen. Der Ensemble-Ansatz hilft dabei, zahlreiche Sonderfälle und Feinheiten in den Daten abzudecken.

<details>
<summary>Beispiel -- XGBoost zur Phishing-Erkennung:</summary>
Wir verwenden einen Gradient-Boosting-Klassifikator auf dem Phishing-Datensatz. Der Einfachheit halber und damit das Beispiel in sich abgeschlossen ist, verwenden wir `sklearn.ensemble.GradientBoostingClassifier` (eine langsamere, aber unkomplizierte Implementierung). Normalerweise könnte man die Bibliotheken `xgboost` oder `lightgbm` verwenden, um eine bessere Leistung und zusätzliche Funktionen zu erhalten. Wir trainieren das Modell und bewerten es ähnlich wie zuvor.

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

Das Gradient-Boosting-Modell wird auf diesem Phishing-Datensatz wahrscheinlich eine sehr hohe Genauigkeit und AUC erreichen (bei solchen Daten können diese Modelle mit geeigneter Abstimmung oft eine Genauigkeit von über 95 % erzielen, wie die Fachliteratur zeigt). Dies verdeutlicht, warum GBDTs als *„das modernste Modell für tabellarische Datensätze“* gelten – sie übertreffen oft einfachere Algorithmen, weil sie komplexe Muster erfassen.<sup>[[11]](#references)</sup> Im Kontext der Cybersicherheit könnte das bedeuten, mehr Phishing-Websites oder Angriffe zu erkennen und weniger zu übersehen. Natürlich muss man sich vor Overfitting hüten – bei der Entwicklung eines solchen Modells für den Einsatz würden wir typischerweise Techniken wie Cross-Validation verwenden und die Leistung anhand eines Validierungsdatensatzes überwachen.

</details>

### Modelle kombinieren: Ensemble Learning und Stacking

Ensemble Learning ist eine Strategie, **mehrere Modelle zu kombinieren**, um die Gesamtleistung zu verbessern. Wir haben bereits konkrete Ensemble-Methoden kennengelernt: Random Forest (ein Ensemble aus Bäumen mittels Bagging) und Gradient Boosting (ein Ensemble aus Bäumen mittels sequenziellem Boosting). Ensembles lassen sich aber auch auf andere Weise erstellen, etwa als **Voting Ensembles** oder **Stacked Generalization (Stacking)**. Die Grundidee ist, dass verschiedene Modelle unterschiedliche Muster erfassen oder unterschiedliche Schwächen haben können. Durch ihre Kombination können wir **die Fehler jedes Modells mit den Stärken eines anderen ausgleichen**.<sup>[[12]](#references)</sup>

-   **Voting Ensemble:** Bei einem einfachen Voting Classifier trainieren wir mehrere unterschiedliche Modelle (etwa eine logistische Regression, einen Decision Tree und eine SVM) und lassen sie über die endgültige Vorhersage abstimmen (bei der Klassifikation gilt die Mehrheitsentscheidung). Wenn wir die Stimmen gewichten (z. B. genaueren Modellen mehr Gewicht geben), handelt es sich um ein gewichtetes Abstimmungsverfahren. Das verbessert die Leistung in der Regel, wenn die einzelnen Modelle ausreichend gut und unabhängig sind – das Ensemble verringert das Risiko eines Fehlers eines einzelnen Modells, da die anderen ihn möglicherweise korrigieren. Es ist, als hätte man ein Expertengremium statt nur einer einzelnen Meinung.

-   **Stacking (Stacked Ensemble):** Stacking geht noch einen Schritt weiter. Statt einer einfachen Abstimmung trainiert es ein **Meta-Modell**, das **lernt, wie sich die Vorhersagen der Basismodelle am besten kombinieren lassen**. Beispielsweise trainiert man drei verschiedene Klassifikatoren (Basislerner) und übergibt ihre Ausgaben (oder Wahrscheinlichkeiten) als Features an einen Meta-Klassifikator (oft ein einfaches Modell wie eine logistische Regression), der lernt, wie sie optimal kombiniert werden. Das Meta-Modell wird anhand eines Validierungsdatensatzes oder mittels Cross-Validation trainiert, um Overfitting zu vermeiden. Stacking kann einfache Abstimmungsverfahren oft übertreffen, weil es lernt, *welchen Modellen es unter welchen Umständen stärker vertrauen sollte*. In der Cybersicherheit könnte ein Modell Netzwerkscans besser erkennen, während ein anderes Malware-Beaconing besser erkennt. Ein Stacking-Modell könnte lernen, sich jeweils angemessen auf eines der Modelle zu stützen.

Ensembles, ob durch Abstimmung oder Stacking, **verbessern tendenziell die Genauigkeit** und Robustheit. Der Nachteil ist eine höhere Komplexität und manchmal eine geringere Interpretierbarkeit (obwohl einige Ensemble-Ansätze, etwa der Durchschnitt von Decision Trees, weiterhin gewisse Einblicke bieten können, z. B. in die Feature Importance). Wenn es die betrieblichen Rahmenbedingungen zulassen, kann der Einsatz eines Ensembles in der Praxis zu höheren Erkennungsraten führen. Viele erfolgreiche Lösungen bei Cybersicherheits-Challenges (und Kaggle-Wettbewerben allgemein) verwenden Ensemble-Techniken, um auch noch die letzte kleine Leistungssteigerung herauszuholen.

<details>
<summary>Beispiel -- Voting Ensemble zur Phishing-Erkennung:</summary>
Zur Veranschaulichung von Model Stacking kombinieren wir einige der besprochenen Modelle auf dem Phishing-Datensatz. Als Basislerner verwenden wir eine logistische Regression, einen Decision Tree und ein k-NN. Ein Random Forest dient als Meta-Lerner, der ihre Vorhersagen zusammenführt. Der Meta-Lerner wird anhand der Ausgaben der Basislerner trainiert (unter Verwendung von Cross-Validation auf dem Trainingsdatensatz). Wir erwarten, dass das gestapelte Modell genauso gut oder etwas besser abschneidet als die einzelnen Modelle.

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
Das gestapelte Ensemble nutzt die komplementären Stärken der Basismodelle. Beispielsweise könnte die logistische Regression lineare Aspekte der Daten erfassen, der Entscheidungsbaum bestimmte regelartige Wechselwirkungen abbilden und k-NN in lokalen Bereichen des Merkmalsraums besonders gut abschneiden. Das Meta-Modell (hier ein Random Forest) kann lernen, wie diese Eingaben zu gewichten sind. Die resultierenden Kennzahlen zeigen oft eine Verbesserung (auch wenn sie gering ist) gegenüber den Kennzahlen jedes einzelnen Modells. In unserem Phishing-Beispiel könnte der Stack einen F1-Wert von 0,96 erreichen, indem er Fehler ausgleicht, wenn die logistische Regression allein beispielsweise einen F1-Wert von 0,95 und der Baum einen von 0,94 erzielt.

Ensemble-Methoden wie diese veranschaulichen das Prinzip, dass *„die Kombination mehrerer Modelle in der Regel zu einer besseren Generalisierung führt“*.<sup>[[12]](#references)</sup> In der Cybersicherheit lässt sich das umsetzen, indem mehrere Erkennungs-Engines eingesetzt werden (eine könnte regelbasiert, eine auf Machine Learning und eine auf Anomalien basieren) und anschließend eine Ebene ihre Warnmeldungen zusammenführt – praktisch eine Form von Ensemble –, um eine fundiertere endgültige Entscheidung zu treffen. Bei der Bereitstellung solcher Systeme muss man die zusätzliche Komplexität berücksichtigen und sicherstellen, dass das Ensemble nicht zu schwer zu verwalten oder zu erklären ist. Was die Genauigkeit angeht, sind Ensembles und Stacking jedoch leistungsstarke Werkzeuge zur Verbesserung der Modellleistung.

</details>

Die auf der Seite [Deep Learning](AI-Deep-Learning.md) beschriebenen neuronalen Netzwerkansätze können diese klassischen Modelle bei der Erkennung von Eindringversuchen ergänzen, wenn Datensatz und Rechenbudget die zusätzliche Komplexität rechtfertigen.<sup>[[13]](#references)</sup>

## References

- [1] [KI und Machine Learning in der Cybersicherheit - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Lineare Regression erklärt - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistische Regression - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - „Klassifizierung von Phishing-Angriffen und Websites mithilfe von Machine Learning und mehreren Datensätzen (eine vergleichende Analyse)“](https://arxiv.org/pdf/2101.02552)
- [5] [Entscheidungsbaum - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - „Erkennung von Denial-of-Service-Angriffen mithilfe eines Random-Forest-Klassifikators mit Informationsgewinn“](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - „Leistungsanalyse von Machine-Learning-Modellen für Systeme zur Erkennung von Eindringversuchen mithilfe einer auf Gini-Unreinheit basierenden gewichteten Random-Forest-Merkmalsauswahltechnik (GIWRF)“](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Was ist eine Support Vector Machine? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Naive-Bayes-Spamfilterung - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [Was sind k-nächste Nachbarn (KNN)? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT erklärt: Funktionsweise von LightGBM, XGBoost und CatBoost - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble Learning: Modellleistung durch die Kombination von Stärken verbessern - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Wie Deep Learning Systeme zur Erkennung von Eindringversuchen verbessert](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
