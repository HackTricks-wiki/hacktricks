# Supervised Learning Algorithms

{{#include ../banners/hacktricks-training.md}}

## Información básica

El aprendizaje supervisado utiliza datos etiquetados para entrenar modelos capaces de hacer predicciones a partir de nuevas entradas que no han visto antes. En ciberseguridad, el aprendizaje automático supervisado se aplica ampliamente a tareas como la detección de intrusiones (clasificar el tráfico de red como *normal* o *ataque*), la detección de malware (distinguir el software malicioso del benigno), la detección de phishing (identificar sitios web o correos electrónicos fraudulentos) y el filtrado de spam, entre otras.<sup>[[1]](#references)</sup> Cada algoritmo tiene sus puntos fuertes y es adecuado para distintos tipos de problemas (clasificación o regresión). A continuación, repasamos los principales algoritmos de aprendizaje supervisado, explicamos cómo funcionan y mostramos su uso con conjuntos de datos reales de ciberseguridad. También analizamos cómo combinar modelos (aprendizaje por conjuntos) puede mejorar a menudo el rendimiento predictivo.

## Algoritmos

-   **Linear Regression:** Un algoritmo de regresión fundamental que predice resultados numéricos ajustando una ecuación lineal a los datos.

-   **Logistic Regression:** Un algoritmo de clasificación (a pesar de su nombre) que utiliza una función logística para modelar la probabilidad de un resultado binario.

-   **Decision Trees:** Modelos estructurados en forma de árbol que dividen los datos según sus características para hacer predicciones; suelen utilizarse por su interpretabilidad.

-   **Random Forests:** Un conjunto de árboles de decisión (mediante bagging) que mejora la precisión y reduce el sobreajuste.

-   **Support Vector Machines (SVM):** Clasificadores de margen máximo que encuentran el hiperplano de separación óptimo; pueden usar kernels para datos no lineales.

-   **Naive Bayes:** Un clasificador probabilístico basado en el teorema de Bayes que supone que las características son independientes; es conocido por su uso en el filtrado de spam.

-   **k-Nearest Neighbors (k-NN):** Un clasificador sencillo «basado en instancias» que asigna una etiqueta a una muestra según la clase mayoritaria de sus vecinos más cercanos.

-   **Gradient Boosting Machines:** Modelos de conjunto (p. ej., XGBoost, LightGBM) que construyen un predictor potente añadiendo secuencialmente modelos más débiles (normalmente árboles de decisión).

Cada sección que sigue ofrece una descripción mejorada del algoritmo y un **ejemplo de código en Python** con bibliotecas como `pandas` y `scikit-learn` (y `PyTorch` para el ejemplo de red neuronal). Los ejemplos utilizan conjuntos de datos de ciberseguridad disponibles públicamente (como NSL-KDD para la detección de intrusiones y un conjunto de datos de sitios web de phishing) y siguen una estructura uniforme:

1.  **Cargar el conjunto de datos** (descargarlo mediante una URL, si está disponible).

2.  **Preprocesar los datos** (p. ej., codificar las características categóricas, escalar los valores y dividirlos en conjuntos de entrenamiento y prueba).

3.  **Entrenar el modelo** con los datos de entrenamiento.

4.  **Evaluarlo** con un conjunto de prueba mediante métricas: exactitud, precisión, exhaustividad, puntuación F1 y ROC AUC para clasificación (y error cuadrático medio para regresión).

Veamos cada algoritmo:

### Linear Regression

Linear Regression es un algoritmo de **regresión** que se utiliza para predecir valores numéricos continuos. Supone que existe una relación lineal entre las características de entrada (variables independientes) y la salida (variable dependiente). El modelo intenta ajustar una recta (o un hiperplano en dimensiones superiores) que describa mejor la relación entre las características y el objetivo. Esto suele hacerse minimizando la suma de los errores cuadrados entre los valores predichos y los reales (método de mínimos cuadrados ordinarios).<sup>[[2]](#references)</sup>

La forma más sencilla de representar la regresión lineal es con una recta:

```plaintext
y = mx + b
```

Donde:

- `y` es el valor predicho (salida)
- `m` es la pendiente de la recta (coeficiente)
- `x` es la característica de entrada
- `b` es la intersección con el eje y

El objetivo de la regresión lineal es encontrar la recta que mejor se ajusta y que minimiza la diferencia entre los valores predichos y los valores reales del conjunto de datos. Por supuesto, esto es muy sencillo: sería una recta que separa 2 categorías, pero si se añaden más dimensiones, la recta se vuelve más compleja:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Casos de uso en ciberseguridad:* La regresión lineal en sí es menos común para tareas de seguridad principales (que suelen ser de clasificación), pero puede aplicarse para predecir resultados numéricos. Por ejemplo, se podría usar la regresión lineal para **predecir el volumen del tráfico de red** o **estimar la cantidad de ataques en un período** a partir de datos históricos. También podría predecir una puntuación de riesgo o el tiempo esperado hasta la detección de un ataque, dadas ciertas métricas del sistema. En la práctica, los algoritmos de clasificación (como la regresión logística o los árboles) se usan con más frecuencia para detectar intrusiones o malware, pero la regresión lineal sirve como base y es útil para análisis orientados a la regresión.

#### **Características clave de la regresión lineal:**

-   **Tipo de problema:** Regresión (predicción de valores continuos). No es adecuada para la clasificación directa, a menos que se aplique un umbral al resultado.

-   **Interpretabilidad:** Alta: los coeficientes son fáciles de interpretar y muestran el efecto lineal de cada característica.

-   **Ventajas:** Simple y rápida; una buena referencia inicial para tareas de regresión; funciona bien cuando la relación real es aproximadamente lineal.

-   **Limitaciones:** No puede capturar relaciones complejas o no lineales (sin ingeniería manual de características); puede presentar un ajuste insuficiente si las relaciones no son lineales; es sensible a los valores atípicos, que pueden sesgar los resultados.

-   **Cómo encontrar el mejor ajuste:** Para encontrar la línea de mejor ajuste que separa las posibles categorías, usamos un método llamado **mínimos cuadrados ordinarios (OLS)**. Este método minimiza la suma de las diferencias al cuadrado entre los valores observados y los valores predichos por el modelo lineal.

<details>
<summary>Ejemplo -- Predicción de la duración de la conexión (regresión) en un conjunto de datos de intrusiones
</summary>
A continuación, mostramos la regresión lineal usando el conjunto de datos de ciberseguridad NSL-KDD. Lo trataremos como un problema de regresión al predecir la `duration` de las conexiones de red a partir de otras características. (En realidad, `duration` es una de las características de NSL-KDD; aquí la usamos solo para ilustrar la regresión). Cargamos el conjunto de datos, lo preprocesamos (codificamos las características categóricas), entrenamos un modelo de regresión lineal y evaluamos el error cuadrático medio (MSE) y la puntuación R² en un conjunto de prueba.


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

En este ejemplo, el modelo de regresión lineal intenta predecir `duration` de la conexión a partir de otras características de red. Medimos el rendimiento con el Error Cuadrático Medio (MSE) y R². Un R² cercano a 1.0 indicaría que el modelo explica la mayor parte de la varianza de `duration`, mientras que un R² bajo o negativo indica un ajuste deficiente. (No te sorprendas si el R² es bajo en este caso: predecir `duration` podría ser difícil con las características proporcionadas, y la regresión lineal quizá no capture los patrones si son complejos.)
</details>

### Regresión logística

La regresión logística es un algoritmo de **clasificación** que modela la probabilidad de que una instancia pertenezca a una clase particular (normalmente, la clase «positiva»). A pesar de su nombre, la regresión *logística* se usa para resultados discretos (a diferencia de la regresión lineal, que se usa para resultados continuos). Se utiliza especialmente para la **clasificación binaria** (dos clases, por ejemplo, malicioso frente a benigno), pero puede ampliarse a problemas multiclase (mediante softmax o enfoques one-vs-rest).<sup>[[3]](#references)</sup>

La regresión logística utiliza la función logística (también conocida como función sigmoide) para convertir los valores predichos en probabilidades. Ten en cuenta que la función sigmoide tiene valores entre 0 y 1 y crece en forma de S según las necesidades de la clasificación, lo que resulta útil para tareas de clasificación binaria. Por lo tanto, cada característica de cada entrada se multiplica por su peso asignado, y el resultado se pasa por la función sigmoide para producir una probabilidad:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Donde:

- `p(y=1|x)` es la probabilidad de que la salida `y` sea 1 dado el valor de entrada `x`
- `e` es la base del logaritmo natural
- `z` es una combinación lineal de las características de entrada, que normalmente se representa como `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Observa que, de nuevo, en su forma más simple es una línea recta, pero en casos más complejos se convierte en un hiperplano con varias dimensiones (una por característica).

> [!TIP]
> *Casos de uso en ciberseguridad:* Como muchos problemas de seguridad son, esencialmente, decisiones de sí/no, la regresión logística se usa ampliamente. Por ejemplo, un sistema de detección de intrusiones podría usar regresión logística para decidir si una conexión de red es un ataque, basándose en las características de esa conexión. En la detección de phishing, la regresión logística puede combinar características de un sitio web (longitud de la URL, presencia del símbolo "@", etc.) para calcular la probabilidad de que se trate de phishing. Se ha utilizado en los filtros de spam de primera generación y sigue siendo una sólida referencia inicial para muchas tareas de clasificación.

#### Regresión logística para clasificación no binaria

La regresión logística está diseñada para la clasificación binaria, pero se puede ampliar para abordar problemas multiclase mediante técnicas como **uno contra el resto** (OvR) o **regresión softmax**. En OvR, se entrena un modelo de regresión logística independiente para cada clase, que se trata como la clase positiva frente a todas las demás. Se elige como predicción final la clase con la probabilidad predicha más alta. La regresión softmax generaliza la regresión logística a varias clases aplicando la función softmax a la capa de salida, lo que produce una distribución de probabilidad sobre todas las clases.

#### **Características clave de la regresión logística:**

-   **Tipo de problema:** Clasificación (normalmente binaria). Predice la probabilidad de la clase positiva.

-   **Interpretabilidad:** Alta: al igual que en la regresión lineal, los coeficientes de las características pueden indicar cómo influye cada característica en los logaritmos de las probabilidades del resultado. Esta transparencia suele ser útil en seguridad para comprender qué factores contribuyen a una alerta.

-   **Ventajas:** Es simple y rápido de entrenar; funciona bien cuando la relación entre las características y los logaritmos de las probabilidades del resultado es lineal. Produce probabilidades, lo que permite asignar puntuaciones de riesgo. Con una regularización adecuada, generaliza bien y puede manejar la multicolinealidad mejor que la regresión lineal simple.

-   **Limitaciones:** Da por supuesto que el límite de decisión en el espacio de características es lineal (falla si el límite real es complejo/no lineal). Puede tener un rendimiento inferior en problemas donde las interacciones o los efectos no lineales son fundamentales, a menos que se añadan manualmente características polinómicas o de interacción. Además, la regresión logística es menos eficaz si las clases no se pueden separar fácilmente mediante una combinación lineal de características.


<details>
<summary>Ejemplo -- Detección de sitios web de phishing con regresión logística:</summary>

Usaremos un **conjunto de datos de sitios web de phishing** (del repositorio de UCI), que contiene características extraídas de sitios web (por ejemplo, si la URL tiene una dirección IP, la antigüedad del dominio, la presencia de elementos sospechosos en el HTML, etc.) y una etiqueta que indica si el sitio es de phishing o legítimo.<sup>[[4]](#references)</sup> Entrenaremos un modelo de regresión logística para clasificar sitios web y, luego, evaluaremos su exactitud, precisión, exhaustividad, puntuación F1 y AUC ROC en una partición de prueba.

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

En este ejemplo de detección de phishing, la regresión logística genera una probabilidad de que cada sitio web sea de phishing. Al evaluar la exactitud, la precisión, la exhaustividad y la puntuación F1, podemos hacernos una idea del rendimiento del modelo. Por ejemplo, una exhaustividad alta significaría que detecta la mayoría de los sitios de phishing (algo importante en seguridad para minimizar los ataques no detectados), mientras que una precisión alta significa que genera pocas falsas alarmas (algo importante para evitar la fatiga de los analistas). El ROC AUC (área bajo la curva ROC) proporciona una medida del rendimiento independiente del umbral (1.0 es ideal; 0.5 no es mejor que el azar). La regresión logística suele funcionar bien en este tipo de tareas, pero si el límite de decisión entre los sitios de phishing y los legítimos es complejo, podrían necesitarse modelos no lineales más potentes.

</details>

### Árboles de decisión

Un árbol de decisión es un **algoritmo de aprendizaje supervisado** versátil que puede utilizarse tanto para tareas de clasificación como de regresión. Aprende un modelo jerárquico con forma de árbol de decisiones basado en las características de los datos. Cada nodo interno del árbol representa una prueba sobre una característica concreta, cada rama representa un resultado de esa prueba y cada nodo hoja representa una clase predicha (para clasificación) o un valor (para regresión).<sup>[[5]](#references)</sup>

Para construir un árbol, algoritmos como CART (Classification and Regression Tree) utilizan medidas como la **impureza de Gini** o la **ganancia de información (entropía)** para elegir la mejor característica y el umbral con que dividir los datos en cada paso. El objetivo de cada división es particionar los datos para aumentar la homogeneidad de la variable objetivo en los subconjuntos resultantes (en clasificación, cada nodo busca ser lo más puro posible y contener predominantemente una sola clase).

Los árboles de decisión son **muy interpretables**: se puede seguir el recorrido desde la raíz hasta una hoja para entender la lógica detrás de una predicción (p. ej., *"SI `service = telnet` Y `src_bytes > 1000` Y `failed_logins > 3`, ENTONCES clasificar como ataque"*). Esto es valioso en ciberseguridad para explicar por qué se generó una alerta. Los árboles pueden manejar de forma natural datos numéricos y categóricos, y requieren poco preprocesamiento (p. ej., no es necesario escalar las características).

Sin embargo, un solo árbol de decisión puede sobreajustarse fácilmente a los datos de entrenamiento, sobre todo si crece demasiado (muchas divisiones). Para evitar el sobreajuste, suelen utilizarse técnicas como la poda (limitar la profundidad del árbol o exigir un número mínimo de muestras por hoja).

Un árbol de decisión tiene 3 componentes principales:
- **Nodo raíz**: el nodo superior del árbol, que representa todo el conjunto de datos.
- **Nodos internos**: nodos que representan características y decisiones basadas en ellas.
- **Nodos hoja**: nodos que representan el resultado o la predicción final.

Un árbol podría acabar teniendo este aspecto:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Casos de uso en ciberseguridad:* Los árboles de decisión se han usado en sistemas de detección de intrusiones para derivar **reglas** que permitan identificar ataques. Por ejemplo, los primeros IDS basados en ID3/C4.5 generaban reglas legibles por humanos para distinguir el tráfico normal del malicioso. También se usan en el análisis de malware para decidir si un archivo es malicioso según sus atributos (tamaño del archivo, entropía de las secciones, llamadas a API, etc.). La claridad de los árboles de decisión los hace útiles cuando se necesita transparencia: un analista puede inspeccionar el árbol para validar la lógica de detección.

#### **Características clave de los árboles de decisión:**

-   **Tipo de problema:** clasificación y regresión. Se usan habitualmente para clasificar ataques frente a tráfico normal, etc.

-   **Interpretabilidad:** muy alta: las decisiones del modelo se pueden visualizar y entender como un conjunto de reglas si-entonces. Esta es una gran ventaja en seguridad para confiar en el comportamiento del modelo y verificarlo.

-   **Ventajas:** pueden capturar relaciones no lineales e interacciones entre características (cada división se puede considerar una interacción). No es necesario escalar las características ni aplicar one-hot encoding a las variables categóricas: los árboles las manejan de forma nativa. Inferencia rápida (la predicción consiste simplemente en seguir una ruta en el árbol).

-   **Limitaciones:** son propensos al sobreajuste si no se controlan (un árbol profundo puede memorizar el conjunto de entrenamiento). Pueden ser inestables: pequeños cambios en los datos podrían dar lugar a una estructura de árbol diferente. Como modelos individuales, su precisión podría no igualar la de métodos más avanzados (los ensembles como Random Forests suelen rendir mejor porque reducen la varianza).

-   **Cómo encontrar la mejor división:**
  - **Impureza de Gini**: mide la impureza de un nodo. Una menor impureza de Gini indica una mejor división. La fórmula es:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Donde `p_i` es la proporción de instancias en la clase `i`.
  
  - **Entropía**: Mide la incertidumbre del conjunto de datos. Una entropía más baja indica una mejor división. La fórmula es:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Donde `p_i` es la proporción de instancias de la clase `i`.
  
  - **Ganancia de información**: La reducción de la entropía o de la impureza de Gini después de una división. Cuanto mayor sea la ganancia de información, mejor será la división. Se calcula así:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Además, un árbol termina cuando:
- Todas las instancias de un nodo pertenecen a la misma clase. Esto puede provocar sobreajuste.
- Se alcanza la profundidad máxima (codificada de forma fija) del árbol. Esta es una forma de evitar el sobreajuste.
- El número de instancias de un nodo está por debajo de cierto umbral. Esta también es una forma de evitar el sobreajuste.
- La ganancia de información de divisiones adicionales está por debajo de cierto umbral. Esta también es una forma de evitar el sobreajuste.

<details>
<summary>Ejemplo -- Árbol de decisión para la detección de intrusiones:</summary>
Entrenaremos un árbol de decisión con el conjunto de datos NSL-KDD para clasificar las conexiones de red como *normales* o *ataques*. NSL-KDD es una versión mejorada del conjunto de datos clásico KDD Cup 1999, con características como el tipo de protocolo, el servicio, la duración, el número de intentos de inicio de sesión fallidos, etc., y una etiqueta que indica el tipo de ataque o «normal». Asignaremos todos los tipos de ataque a la clase «anomalía» (clasificación binaria: normal frente a anomalía). Después del entrenamiento, evaluaremos el rendimiento del árbol con el conjunto de prueba.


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

En este ejemplo de árbol de decisión, limitamos la profundidad del árbol a 10 para evitar un sobreajuste extremo (el parámetro `max_depth=10`). Las métricas muestran qué tan bien distingue el árbol el tráfico normal del tráfico de ataque. Un recall alto significaría que detecta la mayoría de los ataques (algo importante para un IDS), mientras que una precision alta significa que hay pocas falsas alarmas. Los árboles de decisión suelen lograr una precisión aceptable con datos estructurados, pero puede que un solo árbol no alcance el mejor rendimiento posible. No obstante, la *interpretabilidad* del modelo es una gran ventaja: podríamos examinar las divisiones del árbol para ver, por ejemplo, qué características (p. ej., `service`, `src_bytes`, etc.) influyen más a la hora de marcar una conexión como maliciosa.

</details>

### Random Forests

Random Forest es un método de **aprendizaje por conjuntos** que se basa en árboles de decisión para mejorar el rendimiento. Un random forest entrena varios árboles de decisión (de ahí «forest») y combina sus resultados para hacer una predicción final (en clasificación, normalmente mediante votación mayoritaria). Las dos ideas principales de un random forest son **bagging** (agregación bootstrap) y **aleatoriedad de características**:

-   **Bagging:** Cada árbol se entrena con una muestra bootstrap aleatoria de los datos de entrenamiento (muestreada con reemplazo). Esto introduce diversidad entre los árboles.

-   **Aleatoriedad de características:** En cada división de un árbol, se considera un subconjunto aleatorio de características para dividir (en lugar de todas las características). Esto reduce aún más la correlación entre los árboles.

Al promediar los resultados de muchos árboles, el random forest reduce la varianza que podría tener un solo árbol de decisión. En términos simples, los árboles individuales pueden sobreajustarse o ser ruidosos, pero un gran número de árboles diversos que votan en conjunto suaviza esos errores. El resultado suele ser un modelo con **mayor precisión** y mejor capacidad de generalización que un solo árbol de decisión. Además, los random forests pueden proporcionar una estimación de la importancia de las características (observando cuánto reduce cada división de característica la impureza, en promedio).

Los random forests se han convertido en una **herramienta de uso habitual en ciberseguridad** para tareas como la detección de intrusiones, la clasificación de malware y la detección de spam. Suelen funcionar bien sin necesidad de ajustes importantes y pueden manejar conjuntos grandes de características. Por ejemplo, en la detección de intrusiones, un random forest puede superar a un árbol de decisión individual al detectar patrones de ataque más sutiles y generar menos falsos positivos. Los estudios han demostrado que los random forests funcionan bien en comparación con otros algoritmos al clasificar ataques en conjuntos de datos como NSL-KDD y UNSW-NB15.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Características clave de Random Forests:**

-   **Tipo de problema:** Principalmente clasificación (también se utiliza para regresión). Muy adecuado para datos estructurados de alta dimensionalidad, comunes en los registros de seguridad.

-   **Interpretabilidad:** Inferior a la de un solo árbol de decisión: no se pueden visualizar ni explicar fácilmente cientos de árboles a la vez. Sin embargo, las puntuaciones de importancia de las características ofrecen cierta información sobre qué atributos influyen más.

-   **Ventajas:** Por lo general, mayor precisión que los modelos de un solo árbol debido al efecto de conjunto. Resistente al sobreajuste: aunque los árboles individuales se sobreajusten, el conjunto generaliza mejor. Maneja características numéricas y categóricas y puede gestionar datos faltantes hasta cierto punto. También es relativamente resistente a los valores atípicos.

-   **Limitaciones:** El tamaño del modelo puede ser grande (muchos árboles, cada uno potencialmente profundo). Las predicciones son más lentas que las de un solo árbol (ya que hay que agregar los resultados de muchos árboles). Es menos interpretable: aunque se conocen las características importantes, la lógica exacta no se puede rastrear fácilmente como si fuera una regla simple. Si el conjunto de datos es extremadamente disperso y de alta dimensionalidad, entrenar un random forest muy grande puede requerir muchos recursos computacionales.

-   **Proceso de entrenamiento:**
  1. **Muestreo bootstrap**: Muestrear aleatoriamente los datos de entrenamiento con reemplazo para crear varios subconjuntos (muestras bootstrap).
  2. **Construcción de árboles**: Para cada muestra bootstrap, construir un árbol de decisión usando un subconjunto aleatorio de características en cada división. Esto introduce diversidad entre los árboles.
  3. **Agregación**: En tareas de clasificación, la predicción final se obtiene mediante una votación mayoritaria entre las predicciones de todos los árboles. En tareas de regresión, la predicción final es el promedio de las predicciones de todos los árboles.

<details>
<summary>Ejemplo -- Random Forest para la detección de intrusiones (NSL-KDD):</summary>
Usaremos el mismo conjunto de datos NSL-KDD (etiquetado de forma binaria como normal o anomalía) y entrenaremos un clasificador Random Forest. Esperamos que el random forest funcione igual de bien o mejor que el árbol de decisión individual, gracias a que el promedio del conjunto reduce la varianza. Lo evaluaremos con las mismas métricas.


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

El random forest normalmente obtiene resultados sólidos en esta tarea de detección de intrusiones. Podríamos observar una mejora en métricas como F1 o AUC en comparación con el árbol de decisión individual, especialmente en recall o precision, según los datos. Esto coincide con la idea de que *"Random Forest (RF) es un clasificador de conjunto y ofrece buenos resultados en comparación con otros clasificadores tradicionales para clasificar ataques de forma eficaz."*.<sup>[[6]](#references)</sup> En un contexto de operaciones de seguridad, un modelo de random forest podría detectar ataques con mayor fiabilidad y reducir las falsas alarmas, gracias al promedio de muchas reglas de decisión. La importancia de las características del bosque podría indicarnos cuáles de las características de red son más indicativas de ataques (por ejemplo, ciertos servicios de red o cantidades inusuales de paquetes).

</details>

### Máquinas de Vectores de Soporte (SVM)

Las Máquinas de Vectores de Soporte son potentes modelos de aprendizaje supervisado que se utilizan principalmente para la clasificación (y también para la regresión, como SVR). Una SVM intenta encontrar el **hiperplano de separación óptimo** que maximiza el margen entre dos clases. Solo un subconjunto de los puntos de entrenamiento (los "vectores de soporte" más cercanos al límite) determina la posición de este hiperplano. Al maximizar el margen (la distancia entre los vectores de soporte y el hiperplano), las SVM tienden a lograr una buena generalización.<sup>[[8]](#references)</sup>

La capacidad de usar **funciones kernel** para manejar relaciones no lineales es clave para la potencia de las SVM. Los datos pueden transformarse implícitamente en un espacio de características de mayor dimensión, donde podría existir un separador lineal. Entre los kernels más comunes se encuentran el polinómico, la función de base radial (RBF) y el sigmoide. Por ejemplo, si las clases del tráfico de red no son separables linealmente en el espacio de características original, un kernel RBF puede proyectarlas en una dimensión superior, donde la SVM encuentra una separación lineal (que corresponde a un límite no lineal en el espacio original). La flexibilidad para elegir kernels permite que las SVM aborden diversos problemas.

Las SVM son conocidas por su buen rendimiento en situaciones con espacios de características de alta dimensión (como datos de texto o secuencias de opcodes de malware) y en casos en los que el número de características es grande en relación con el número de muestras. Fueron populares en muchas aplicaciones tempranas de ciberseguridad, como la clasificación de malware y la detección de intrusiones basada en anomalías durante la década de 2000, y a menudo mostraban una alta precisión.

Sin embargo, las SVM no escalan fácilmente a conjuntos de datos muy grandes (la complejidad del entrenamiento es superlineal respecto al número de muestras y el uso de memoria puede ser elevado, ya que quizá sea necesario almacenar muchos vectores de soporte). En la práctica, para tareas como la detección de intrusiones en la red con millones de registros, una SVM podría ser demasiado lenta sin un submuestreo cuidadoso o el uso de métodos aproximados.

#### **Características principales de las SVM:**

-   **Tipo de problema:** Clasificación (binaria o multiclase mediante uno contra uno/uno contra el resto) y variantes de regresión. A menudo se usan para clasificación binaria con una separación clara del margen.

-   **Interpretabilidad:** Media: las SVM no son tan interpretables como los árboles de decisión o la regresión logística. Aunque es posible identificar qué puntos de datos son vectores de soporte y hacerse una idea de qué características podrían ser influyentes (mediante los pesos en el caso del kernel lineal), en la práctica las SVM (especialmente con kernels no lineales) se consideran clasificadores de caja negra.

-   **Ventajas:** Eficaces en espacios de alta dimensión; pueden modelar límites de decisión complejos mediante el truco del kernel; son robustas frente al sobreajuste si se maximiza el margen (especialmente con un parámetro de regularización C adecuado); funcionan bien incluso cuando las clases no están separadas por una gran distancia (encuentran el mejor límite de compromiso).

-   **Limitaciones:** **Computacionalmente intensivas** para conjuntos de datos grandes (tanto el entrenamiento como la predicción escalan mal a medida que crecen los datos). Requieren ajustar cuidadosamente los parámetros del kernel y de regularización (C, tipo de kernel, gamma para RBF, etc.). No proporcionan directamente resultados probabilísticos (aunque se puede usar Platt scaling para obtener probabilidades). Además, las SVM pueden ser sensibles a la elección de los parámetros del kernel: una mala elección puede provocar subajuste o sobreajuste.

*Casos de uso en ciberseguridad:* Las SVM se han usado para la **detección de malware** (por ejemplo, clasificando archivos según características extraídas o secuencias de opcodes), la **detección de anomalías de red** (clasificando el tráfico como normal o malicioso) y la **detección de phishing** (usando características de las URL). Por ejemplo, una SVM podría tomar características de un correo electrónico (recuento de ciertas palabras clave, puntuaciones de reputación del remitente, etc.) y clasificarlo como phishing o legítimo. También se han aplicado a la **detección de intrusiones** en conjuntos de características como KDD, y a menudo han logrado una alta precisión a costa de un mayor coste computacional.

<details>
<summary>Ejemplo -- SVM para la clasificación de malware:</summary>
Volveremos a usar el conjunto de datos de sitios web de phishing, esta vez con una SVM. Como las SVM pueden ser lentas, usaremos un subconjunto de los datos para el entrenamiento si es necesario (el conjunto de datos tiene unas 11.000 instancias, una cantidad que una SVM puede manejar razonablemente bien). Usaremos un kernel RBF, una opción habitual para datos no lineales, y activaremos las estimaciones de probabilidad para calcular ROC AUC.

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

El modelo SVM generará métricas que podemos comparar con las de la regresión logística en la misma tarea. Podríamos descubrir que SVM logra una alta precisión y un AUC elevado si las características separan bien los datos. Por otro lado, si el conjunto de datos tuviera mucho ruido o clases superpuestas, SVM quizá no superaría significativamente a la regresión logística. En la práctica, SVM puede ofrecer una mejora cuando hay relaciones complejas y no lineales entre las características y la clase: el kernel RBF puede capturar límites de decisión curvos que la regresión logística no detectaría. Como ocurre con todos los modelos, es necesario ajustar cuidadosamente los parámetros `C` (regularización) y del kernel (como `gamma` para RBF) para equilibrar el sesgo y la varianza.

</details>

#### Diferencias entre la regresión logística y SVM

| Aspecto | **Regresión logística** | **Máquinas de vectores de soporte** |
|---|---|---|
| **Función objetivo** | Minimiza la **pérdida logarítmica** (entropía cruzada). | Maximiza el **margen** mientras minimiza la **pérdida hinge**. |
| **Límite de decisión** | Encuentra el **hiperplano de mejor ajuste** que modela _P(y\|x)_. | Encuentra el **hiperplano de margen máximo** (la mayor distancia hasta los puntos más cercanos). |
| **Salida** | **Probabilística**: proporciona probabilidades de clase calibradas mediante σ(w·x + b). | **Determinista**: devuelve etiquetas de clase; obtener probabilidades requiere trabajo adicional (p. ej., escalado de Platt). |
| **Regularización** | L2 (predeterminada) o L1; equilibra directamente el ajuste insuficiente y el sobreajuste. | El parámetro C establece un equilibrio entre la anchura del margen y las clasificaciones erróneas; los parámetros del kernel añaden complejidad. |
| **Kernels / no linealidad** | La forma nativa es **lineal**; la ingeniería de características añade no linealidad. | El **truco del kernel** integrado (RBF, polinómico, etc.) permite modelar límites complejos en espacios de alta dimensión. |
| **Escalabilidad** | Resuelve una optimización convexa en **O(nd)**; maneja bien valores muy grandes de n. | El entrenamiento puede requerir **O(n²–n³)** en memoria/tiempo sin solucionadores especializados; es menos adecuado para valores enormes de n. |
| **Interpretabilidad** | **Alta**: los pesos muestran la influencia de las características; la razón de momios es intuitiva. | **Baja** con kernels no lineales; los vectores de soporte son dispersos, pero no son fáciles de explicar. |
| **Sensibilidad a valores atípicos** | Usa una pérdida logarítmica suave → menos sensible. | La pérdida hinge con margen rígido puede ser **sensible**; el margen suave (C) lo mitiga. |
| **Casos de uso habituales** | Evaluación de crédito, riesgo médico, pruebas A/B: cuando importan las **probabilidades y la explicabilidad**. | Clasificación de imágenes/texto, bioinformática: cuando importan los **límites complejos** y los **datos de alta dimensión**. |

* **Si necesitas probabilidades calibradas, interpretabilidad o trabajar con conjuntos de datos enormes, elige la regresión logística.**
* **Si necesitas un modelo flexible que pueda capturar relaciones no lineales sin ingeniería manual de características, elige SVM (con kernels).**
* Ambos optimizan objetivos convexos, por lo que **se garantizan mínimos globales**, pero los kernels de SVM añaden hiperparámetros y coste computacional.

### Naive Bayes

Naive Bayes es una familia de **clasificadores probabilísticos** que se basa en aplicar el teorema de Bayes con una fuerte suposición de independencia entre las características. A pesar de esta suposición «ingenua», Naive Bayes suele funcionar sorprendentemente bien en ciertas aplicaciones, especialmente las que involucran texto o datos categóricos, como la detección de spam.<sup>[[9]](#references)</sup>


#### Teorema de Bayes

El teorema de Bayes es la base de los clasificadores Naive Bayes. Relaciona las probabilidades condicionales y marginales de eventos aleatorios. La fórmula es:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Donde:
- `P(A|B)` es la probabilidad posterior de la clase `A` dada la característica `B`.
- `P(B|A)` es la verosimilitud de la característica `B` dada la clase `A`.
- `P(A)` es la probabilidad previa de la clase `A`.
- `P(B)` es la probabilidad previa de la característica `B`.

Por ejemplo, si queremos clasificar si un texto fue escrito por un niño o un adulto, podemos usar las palabras del texto como características. A partir de algunos datos iniciales, el clasificador Naive Bayes calculará previamente las probabilidades de que cada palabra pertenezca a cada clase potencial (niño o adulto). Cuando se proporciona un texto nuevo, calculará la probabilidad de cada clase potencial dadas las palabras del texto y elegirá la clase con la probabilidad más alta.

Como puedes ver en este ejemplo, el clasificador Naive Bayes es muy simple y rápido, pero asume que las características son independientes, lo cual no siempre ocurre con los datos del mundo real.


#### Tipos de clasificadores Naive Bayes

Existen varios tipos de clasificadores Naive Bayes, según el tipo de datos y la distribución de las características:
- **Gaussian Naive Bayes**: Asume que las características siguen una distribución gaussiana (normal). Es adecuado para datos continuos.
- **Multinomial Naive Bayes**: Asume que las características siguen una distribución multinomial. Es adecuado para datos discretos, como el recuento de palabras en la clasificación de texto.
- **Bernoulli Naive Bayes**: Asume que las características son binarias (0 o 1). Es adecuado para datos binarios, como la presencia o ausencia de palabras en la clasificación de texto.
- **Categorical Naive Bayes**: Asume que las características son variables categóricas. Es adecuado para datos categóricos, como clasificar frutas según su color y forma.


#### **Características clave de Naive Bayes:**

-   **Tipo de problema:** Clasificación (binaria o multiclase). Se usa habitualmente para tareas de clasificación de texto en ciberseguridad (spam, phishing, etc.).

-   **Interpretabilidad:** Media: no es tan directamente interpretable como un árbol de decisión, pero se pueden inspeccionar las probabilidades aprendidas (por ejemplo, qué palabras son más probables en los correos de spam frente a los legítimos). La estructura del modelo (las probabilidades de cada característica dada la clase) puede entenderse si es necesario.

-   **Ventajas:** Entrenamiento y predicción **muy rápidos**, incluso con conjuntos de datos grandes (lineales en el número de instancias * el número de características). Requiere una cantidad relativamente pequeña de datos para estimar las probabilidades de forma fiable, especialmente con un suavizado adecuado. A menudo resulta sorprendentemente preciso como modelo de referencia, sobre todo cuando las características aportan evidencia independiente sobre la clase. Funciona bien con datos de alta dimensionalidad (por ejemplo, miles de características extraídas de texto). No requiere ajustes complejos más allá de establecer un parámetro de suavizado.

-   **Limitaciones:** La suposición de independencia puede limitar la precisión si las características están muy correlacionadas. Por ejemplo, en datos de red, características como `src_bytes` y `dst_bytes` pueden estar correlacionadas; Naive Bayes no captará esa interacción. Cuando el tamaño de los datos aumenta mucho, los modelos más expresivos (como los ensembles o las redes neuronales) pueden superar a NB al aprender dependencias entre características. Además, si se necesita una combinación específica de características para identificar un ataque (y no solo características individuales de forma independiente), NB tendrá dificultades.

> [!TIP]
> *Casos de uso en ciberseguridad:* El uso clásico es la **detección de spam**: Naive Bayes fue la base de los primeros filtros de spam, que usaban la frecuencia de ciertos tokens (palabras, frases, direcciones IP) para calcular la probabilidad de que un correo electrónico fuera spam. También se usa en la **detección de correos de phishing** y la **clasificación de URL**, donde la presencia de ciertas palabras clave o características (como "login.php" en una URL o `@` en una ruta de URL) contribuye a la probabilidad de phishing. En el análisis de malware, se podría imaginar un clasificador Naive Bayes que use la presencia de ciertas llamadas a API o permisos en el software para predecir si es malware. Aunque los algoritmos más avanzados suelen ofrecer mejores resultados, Naive Bayes sigue siendo un buen modelo de referencia por su velocidad y simplicidad.

<details>
<summary>Ejemplo -- Naive Bayes para la detección de phishing:</summary>
Para demostrar Naive Bayes, usaremos Gaussian Naive Bayes con el conjunto de datos de intrusiones NSL-KDD (con etiquetas binarias). Gaussian NB tratará cada característica como si siguiera una distribución normal por clase. Esta es una elección aproximada, ya que muchas características de red son discretas o muy sesgadas, pero muestra cómo se aplicaría NB a datos con características continuas. También podríamos elegir Bernoulli NB en un conjunto de datos con características binarias (como un conjunto de alertas activadas), pero aquí usaremos NSL-KDD para mantener la continuidad.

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

Este código entrena un clasificador Naive Bayes para detectar ataques. Naive Bayes calculará valores como `P(service=http | Attack)` y `P(Service=http | Normal)` a partir de los datos de entrenamiento, suponiendo que las características son independientes entre sí. Después, usará estas probabilidades para clasificar las nuevas conexiones como normales o como ataques según las características observadas. Es posible que el rendimiento de NB en NSL-KDD no sea tan alto como el de modelos más avanzados (ya que no se cumple la independencia entre características), pero suele ser aceptable y ofrece la ventaja de una velocidad extrema. En situaciones como el filtrado de correo electrónico en tiempo real o la clasificación inicial de URL, un modelo Naive Bayes puede detectar rápidamente los casos obviamente maliciosos con un uso reducido de recursos.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors es uno de los algoritmos de machine learning más sencillos. Es un método **no paramétrico y basado en instancias** que realiza predicciones según la similitud con los ejemplos del conjunto de entrenamiento. La idea para la clasificación es la siguiente: para clasificar un nuevo punto de datos, se buscan los **k** puntos más cercanos en los datos de entrenamiento (sus «vecinos más cercanos») y se le asigna la clase mayoritaria entre esos vecinos. La «cercanía» se define mediante una métrica de distancia, normalmente la distancia euclidiana para datos numéricos (se pueden usar otras distancias para distintos tipos de características o problemas).<sup>[[10]](#references)</sup>

K-NN no requiere *entrenamiento explícito*: la fase de «entrenamiento» consiste simplemente en almacenar el conjunto de datos. Todo el trabajo se realiza durante la consulta (predicción): el algoritmo debe calcular las distancias desde el punto consultado hasta todos los puntos de entrenamiento para encontrar los más cercanos. Esto hace que el tiempo de predicción sea **lineal respecto al número de muestras de entrenamiento**, lo que puede resultar costoso con conjuntos de datos grandes. Por este motivo, k-NN es más adecuado para conjuntos de datos pequeños o situaciones en las que se puede sacrificar memoria y velocidad a cambio de simplicidad.

A pesar de su sencillez, k-NN puede modelar límites de decisión muy complejos (ya que, en la práctica, el límite de decisión puede tener cualquier forma determinada por la distribución de los ejemplos). Suele funcionar bien cuando el límite de decisión es muy irregular y se dispone de muchos datos: básicamente, permite que los datos «hablen por sí mismos». Sin embargo, en espacios de alta dimensión, las métricas de distancia pueden perder significado (la maldición de la dimensionalidad) y el método puede tener dificultades, a menos que se disponga de una cantidad enorme de muestras.

*Casos de uso en ciberseguridad:* k-NN se ha aplicado a la detección de anomalías. Por ejemplo, un sistema de detección de intrusiones podría marcar un evento de red como malicioso si la mayoría de sus vecinos más cercanos (eventos anteriores) fueron maliciosos. Si el tráfico normal forma grupos y los ataques son valores atípicos, un enfoque K-NN (con k=1 o un valor pequeño de k) básicamente realiza una **detección de anomalías mediante vecinos más cercanos**. K-NN también se ha utilizado para clasificar familias de malware mediante vectores de características binarias: un archivo nuevo podría clasificarse como perteneciente a cierta familia de malware si está muy cerca (en el espacio de características) de instancias conocidas de esa familia. En la práctica, k-NN no es tan común como los algoritmos más escalables, pero es sencillo desde el punto de vista conceptual y a veces se usa como referencia o para problemas a pequeña escala.

#### **Características clave de k-NN:**

-   **Tipo de problema:** Clasificación (también existen variantes para regresión). Es un método de *aprendizaje perezoso*: no requiere ajustar un modelo explícitamente.

-   **Interpretabilidad:** Baja a media: no existe un modelo global ni una explicación concisa, pero se pueden interpretar los resultados observando los vecinos más cercanos que influyeron en una decisión (por ejemplo, «este flujo de red se clasificó como malicioso porque es similar a estos 3 flujos maliciosos conocidos»). Por tanto, las explicaciones pueden basarse en ejemplos.

-   **Ventajas:** Muy sencillo de implementar y entender. No hace suposiciones sobre la distribución de los datos (no paramétrico). Puede manejar problemas multiclase de forma natural. Es **adaptativo**, en el sentido de que los límites de decisión pueden ser muy complejos y estar determinados por la distribución de los datos.

-   **Limitaciones:** La predicción puede ser lenta con conjuntos de datos grandes (hay que calcular muchas distancias). Consume mucha memoria: almacena todos los datos de entrenamiento. El rendimiento disminuye en espacios de características de alta dimensión porque todos los puntos tienden a estar casi a la misma distancia (lo que hace que el concepto de «más cercano» pierda significado). Es necesario elegir *k* (el número de vecinos) de forma adecuada: un valor de k demasiado pequeño puede producir resultados ruidosos, mientras que uno demasiado grande puede incluir puntos irrelevantes de otras clases. Además, las características deben escalarse adecuadamente, ya que los cálculos de distancia son sensibles a la escala.

<details>
<summary>Ejemplo -- k-NN para detectar phishing:</summary>

Volveremos a usar NSL-KDD (clasificación binaria). Como k-NN requiere muchos recursos computacionales, usaremos un subconjunto de los datos de entrenamiento para que la demostración sea manejable. Elegiremos, por ejemplo, 20 000 muestras de entrenamiento de las 125 000 disponibles y usaremos k=5 vecinos. Después del entrenamiento (que, en realidad, consiste simplemente en almacenar los datos), evaluaremos el modelo con el conjunto de prueba. También escalaremos las características para calcular las distancias y asegurarnos de que ninguna domine por su escala.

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

El modelo k-NN clasificará una conexión examinando las 5 conexiones más cercanas del subconjunto del conjunto de entrenamiento. Si, por ejemplo, 4 de esos vecinos son ataques (anomalías) y 1 es normal, la nueva conexión se clasificará como un ataque. El rendimiento podría ser razonable, aunque a menudo no tan alto como el de un Random Forest o un SVM bien ajustado con los mismos datos. Sin embargo, k-NN a veces puede destacar cuando las distribuciones de las clases son muy irregulares y complejas, ya que, en la práctica, utiliza una búsqueda basada en memoria. En ciberseguridad, k-NN (con k=1 o un valor pequeño de k) podría usarse para detectar patrones de ataque conocidos mediante ejemplos, o como componente de sistemas más complejos (p. ej., para agrupar y luego clasificar según la pertenencia a un clúster).
</details>

### Máquinas de Gradient Boosting (p. ej., XGBoost)

Las máquinas de Gradient Boosting se encuentran entre los algoritmos más potentes para datos estructurados. **Gradient boosting** se refiere a la técnica de construir un conjunto de learners débiles (a menudo árboles de decisión) de forma secuencial, donde cada modelo nuevo corrige los errores del conjunto anterior. A diferencia del bagging (Random Forests), que construye árboles en paralelo y calcula su promedio, el boosting construye árboles *uno por uno*, cada uno centrándose más en las instancias que los árboles anteriores clasificaron erróneamente.<sup>[[11]](#references)</sup>

Las implementaciones más populares de los últimos años son **XGBoost**, **LightGBM** y **CatBoost**, todas bibliotecas de árboles de decisión de gradient boosting (GBDT). Han tenido muchísimo éxito en competiciones y aplicaciones de machine learning, y a menudo **logran un rendimiento de vanguardia en conjuntos de datos tabulares**. En ciberseguridad, investigadores y profesionales han usado árboles potenciados por gradient boosting para tareas como la **detección de malware** (con características extraídas de archivos o del comportamiento durante la ejecución) y la **detección de intrusiones en redes**. Por ejemplo, un modelo de gradient boosting puede combinar muchas reglas débiles (árboles), como «si hay muchos paquetes SYN y un puerto inusual -> probablemente sea un escaneo», para crear un detector compuesto sólido que tenga en cuenta muchos patrones sutiles.

¿Por qué son tan eficaces los árboles potenciados? Cada árbol de la secuencia se entrena con los *errores residuales* (gradientes) de las predicciones del conjunto actual. De esta forma, el modelo **«potencia»** gradualmente las áreas en las que es débil. El uso de árboles de decisión como learners base permite que el modelo final capture interacciones complejas y relaciones no lineales. Además, el boosting incorpora una forma de regularización: al añadir muchos árboles pequeños (y usar una tasa de aprendizaje para ponderar sus contribuciones), suele generalizar bien sin sobreajustarse demasiado, siempre que se elijan los parámetros adecuados.

#### **Características clave de Gradient Boosting:**

-   **Tipo de problema:** Principalmente clasificación y regresión. En seguridad, suele utilizarse para clasificación (p. ej., clasificar una conexión o un archivo como una de dos clases). Maneja problemas binarios, multiclase (con una función de pérdida adecuada) e incluso de ranking.

-   **Interpretabilidad:** Baja o media. Aunque un único árbol potenciado es pequeño, un modelo completo podría tener cientos de árboles, por lo que no es interpretable por una persona en su conjunto. Sin embargo, al igual que Random Forest, puede proporcionar puntuaciones de importancia de las características, y se pueden usar herramientas como SHAP (SHapley Additive exPlanations) para interpretar hasta cierto punto predicciones individuales.

-   **Ventajas:** A menudo es el algoritmo de **mejor rendimiento** para datos estructurados/tabulares. Puede detectar patrones e interacciones complejos. Tiene muchos parámetros ajustables (número de árboles, profundidad de los árboles, tasa de aprendizaje, términos de regularización) para adaptar la complejidad del modelo y evitar el sobreajuste. Las implementaciones modernas están optimizadas para ofrecer velocidad (p. ej., XGBoost utiliza información del gradiente de segundo orden y estructuras de datos eficientes). Suele manejar mejor los datos desequilibrados cuando se combina con funciones de pérdida adecuadas o se ajustan los pesos de las muestras.

-   **Limitaciones:** Es más complejo de ajustar que los modelos más sencillos; el entrenamiento puede ser lento si los árboles son profundos o hay muchos árboles (aunque, normalmente, sigue siendo más rápido que entrenar una red neuronal profunda comparable con los mismos datos). El modelo puede sobreajustarse si no se ajusta correctamente (p. ej., demasiados árboles profundos con una regularización insuficiente). Debido a la cantidad de hiperparámetros, usar gradient boosting de manera eficaz puede requerir más experiencia o experimentación. Además, al igual que otros métodos basados en árboles, no maneja de forma inherente los datos dispersos de alta dimensionalidad con tanta eficiencia como los modelos lineales o Naive Bayes (aunque todavía puede aplicarse, p. ej., a la clasificación de texto, pero quizá no sea la primera opción sin ingeniería de características).

> [!TIP]
> *Casos de uso en ciberseguridad:* Casi en cualquier lugar donde se pudiera usar un árbol de decisión o un random forest, un modelo de gradient boosting podría lograr una mayor precisión. Por ejemplo, en las competiciones de **detección de malware de Microsoft** se ha usado mucho XGBoost con características diseñadas a partir de archivos binarios. Las investigaciones sobre **detección de intrusiones en redes** suelen reportar resultados destacados con GBDT (p. ej., XGBoost en los conjuntos de datos CIC-IDS2017 o UNSW-NB15). Estos modelos pueden usar una amplia variedad de características (tipos de protocolo, frecuencia de ciertos eventos, características estadísticas del tráfico, etc.) y combinarlas para detectar amenazas. En la detección de phishing, gradient boosting puede combinar características léxicas de las URL, características de reputación de dominios y características del contenido de las páginas para lograr una precisión muy alta. El enfoque de conjunto ayuda a cubrir muchos casos límite y sutilezas de los datos.

<details>
<summary>Ejemplo -- XGBoost para la detección de phishing:</summary>
Usaremos un clasificador de gradient boosting con el conjunto de datos de phishing. Para simplificar y que el ejemplo sea autocontenido, usaremos `sklearn.ensemble.GradientBoostingClassifier` (que es una implementación más lenta, pero sencilla). Normalmente, se podrían usar las bibliotecas `xgboost` o `lightgbm` para obtener un mejor rendimiento y funcionalidades adicionales. Entrenaremos el modelo y lo evaluaremos de forma similar a antes.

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

El modelo de gradient boosting probablemente alcanzará una precisión y un AUC muy altos en este dataset de phishing (a menudo, estos modelos pueden superar el 95 % de precisión con un ajuste adecuado en este tipo de datos, como se observa en la literatura). Esto demuestra por qué los GBDT se consideran *"el modelo de última generación para conjuntos de datos tabulares"*; suelen superar a algoritmos más sencillos porque capturan patrones complejos.<sup>[[11]](#references)</sup> En un contexto de ciberseguridad, esto podría significar detectar más sitios de phishing o ataques y cometer menos errores. Por supuesto, hay que tener cuidado con el sobreajuste: normalmente usaríamos técnicas como la validación cruzada y supervisaríamos el rendimiento en un conjunto de validación al desarrollar un modelo de este tipo para su implementación.

</details>

### Combinación de modelos: aprendizaje por ensembles y stacking

El aprendizaje por ensembles es una estrategia que consiste en **combinar varios modelos** para mejorar el rendimiento general. Ya hemos visto métodos de ensemble concretos: Random Forest (un ensemble de árboles mediante bagging) y Gradient Boosting (un ensemble de árboles mediante boosting secuencial). Pero los ensembles también pueden crearse de otras maneras, como los **ensembles por votación** o la **generalización apilada (stacking)**. La idea principal es que distintos modelos pueden captar patrones diferentes o tener debilidades distintas; al combinarlos, podemos **compensar los errores de cada modelo con los puntos fuertes de otro**.<sup>[[12]](#references)</sup>

-   **Ensemble por votación:** En un clasificador por votación sencillo, entrenamos varios modelos diversos (por ejemplo, una regresión logística, un árbol de decisión y un SVM) y hacemos que voten por la predicción final (mayoría de votos para la clasificación). Si ponderamos los votos (por ejemplo, dando más peso a los modelos más precisos), se trata de un esquema de votación ponderada. Esto suele mejorar el rendimiento cuando los modelos individuales son razonablemente buenos e independientes: el ensemble reduce el riesgo de que un modelo se equivoque, ya que los demás pueden corregirlo. Es como tener un panel de expertos en lugar de una sola opinión.

-   **Stacking (ensemble apilado):** Stacking va un paso más allá. En lugar de una votación sencilla, entrena un **meta-modelo** para **aprender cómo combinar de la mejor manera las predicciones** de los modelos base. Por ejemplo, entrenas 3 clasificadores distintos (modelos base) y luego introduces sus salidas (o probabilidades) como características en un meta-clasificador (a menudo, un modelo sencillo como la regresión logística), que aprende la combinación óptima. El meta-modelo se entrena con un conjunto de validación o mediante validación cruzada para evitar el sobreajuste. Stacking a menudo puede superar a la votación sencilla al aprender *en qué modelos confiar más en cada circunstancia*. En ciberseguridad, un modelo podría ser mejor detectando escaneos de red, mientras que otro podría serlo detectando el beaconing de malware; un modelo de stacking podría aprender a confiar en cada uno según corresponda.

Los ensembles, ya sea por votación o mediante stacking, tienden a **mejorar la precisión** y la robustez. La desventaja es que aumentan la complejidad y, a veces, reducen la interpretabilidad (aunque algunos enfoques de ensemble, como promediar árboles de decisión, aún pueden ofrecer cierta información, por ejemplo, sobre la importancia de las características). En la práctica, si las limitaciones operativas lo permiten, usar un ensemble puede dar lugar a mayores tasas de detección. Muchas de las soluciones ganadoras en desafíos de ciberseguridad (y en competiciones de Kaggle en general) utilizan técnicas de ensemble para exprimir hasta el último poco de rendimiento.

<details>
<summary>Ejemplo -- Ensemble por votación para detectar phishing:</summary>
Para ilustrar el stacking de modelos, combinemos algunos de los modelos que hemos visto con el dataset de phishing. Usaremos una regresión logística, un árbol de decisión y un k-NN como modelos base, y un Random Forest como meta-modelo para agregar sus predicciones. El meta-modelo se entrenará con las salidas de los modelos base (usando validación cruzada en el conjunto de entrenamiento). Esperamos que el modelo apilado rinda tan bien como los modelos individuales o ligeramente mejor.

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
El ensemble apilado aprovecha las fortalezas complementarias de los modelos base. Por ejemplo, la regresión logística podría manejar los aspectos lineales de los datos, el árbol de decisión podría captar interacciones específicas similares a reglas y k-NN podría destacar en vecindarios locales del espacio de características. El meta-modelo (en este caso, un random forest) puede aprender a ponderar estas entradas. Las métricas resultantes suelen mostrar una mejora (aunque sea leve) respecto a las métricas de cualquier modelo individual. En nuestro ejemplo de phishing, si la regresión logística por sí sola tuviera un F1 de, por ejemplo, 0.95 y el árbol, 0.94, el ensemble podría alcanzar 0.96 al detectar los casos en los que cada modelo se equivoca.

Los métodos de ensemble como este demuestran el principio de que *«combinar varios modelos suele dar lugar a una mejor generalización»*.<sup>[[12]](#references)</sup> En ciberseguridad, esto puede implementarse usando varios motores de detección (uno podría basarse en reglas, otro en machine learning y otro en anomalías) y luego una capa que agregue sus alertas —lo que constituye, en efecto, una forma de ensemble— para tomar una decisión final con mayor confianza. Al implementar estos sistemas, hay que tener en cuenta la complejidad adicional y asegurarse de que el ensemble no se vuelva demasiado difícil de gestionar o explicar. Sin embargo, desde el punto de vista de la precisión, los ensembles y el stacking son herramientas eficaces para mejorar el rendimiento de los modelos.

</details>

Los enfoques de redes neuronales descritos en la [página sobre deep learning](AI-Deep-Learning.md) pueden complementar estos modelos clásicos para la detección de intrusiones cuando el conjunto de datos y el presupuesto de cómputo justifican la complejidad adicional.<sup>[[13]](#references)</sup>

## References

- [1] [IA y machine learning en ciberseguridad - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Regresión lineal explicada - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Regresión logística - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Clasificación de ataques de phishing y sitios web mediante machine learning y múltiples conjuntos de datos (un análisis comparativo)"](https://arxiv.org/pdf/2101.02552)
- [5] [Árbol de decisión - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Detección de ataques de denegación de servicio mediante un clasificador Random Forest con ganancia de información"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Análisis del rendimiento de modelos de machine learning para sistemas de detección de intrusiones mediante la técnica de selección de características Gini Impurity-based Weighted Random Forest (GIWRF)"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [¿Qué es una Support Vector Machine? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Filtrado de spam con Naive Bayes - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [¿Qué son los k vecinos más cercanos (KNN)? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT explicado: cómo funcionan LightGBM, XGBoost y CatBoost - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble learning: mejorar el rendimiento de los modelos combinando fortalezas - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Cómo el deep learning mejora los sistemas de detección de intrusiones](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
