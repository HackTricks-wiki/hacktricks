# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>KI-Modell-Tools und -Plattformen

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>Modelle lokal ausführen und trainieren

### [**Hugging-Face-Transformers**](https://github.com/huggingface/transformers)

Hugging Face Transformers ist eine Open-Source-Bibliothek zum Laden, Trainieren und Bereitstellen vortrainierter Modelle für Aufgaben in den Bereichen Text, Bildverarbeitung, Audio, Video und Multimodalität. Das Hosting von Modellen und Datensätzen wird separat vom Hugging Face Hub bereitgestellt.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain ist ein Framework zum Erstellen modellgesteuerter Anwendungen und Agenten mit Funktionen für die Erstellung von Prompts, die Verwaltung von Konversationsverlauf und Status sowie Integrationen für Tools, Retrieval, Modelle, APIs und Datenbanken.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>Wiederherstellung serialisierter LangChain-Objekte testen

Wenn eine Anwendung **strukturierte** Benutzereingaben oder Modellausgaben akzeptiert, überprüfen Sie, ob verschachtelte Dictionaries in `metadata`, `additional_kwargs`, `response_metadata`, dem gespeicherten Chatverlauf oder einem Run-Stream erhalten bleiben. LangChain verwendet mit `lc` gekennzeichnete Dictionaries als serialisierte Objekte. Bei betroffenen Roundtrips mit `dumps()`/`dumpd()` → `load()`/`loads()` könnte ein von einem Angreifer kontrolliertes Dictionary als Framework-Objekt wiederhergestellt werden, statt Daten zu bleiben. Auch das direkte Laden eines nicht vertrauenswürdigen Manifests ist gefährlich; eine einfache Zeichenfolgeneingabe, die niemals als Dictionary geparst wird, erfüllt diese Voraussetzung nicht.<sup>[[10]](#references)[[11]](#references)</sup>

Senden Sie bei einem autorisierten Test einen harmlosen Konstruktor-Canary **als verschachteltes JSON-Objekt**, nicht als Zeichenfolge, und prüfen Sie, ob der nachgelagerte Verlauf oder Stream ein `AIMessage`-Objekt statt des ursprünglichen Dictionarys enthält:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

Prüfen Sie `RunnableWithMessageHistory`, `astream_log()` und `astream_events(version="v1")`, sofern diese tatsächlich verwendet werden. Eine erfolgreiche Wiederherstellung eines Objekts kann den späteren Chatverlauf manipulieren; umfassendere Zulassungslisten können andere vertrauenswürdige Klassen instanziieren, deren Konstruktoren Nebenwirkungen haben. Setzen Sie dies nicht mit uneingeschränkter Ausführung von Pickle gleich. Die ursprüngliche Escaping-Schwachstelle wurde in `langchain-core` 0.3.81/1.2.5 behoben; eine spätere Korrektur für umfassende Zulassungslisten und Secret-Marker erschien in 0.3.85/1.3.3. Verwenden Sie für nicht vertrauenswürdige Manifeste eine aktuelle Version und beschränken Sie `allowed_objects` auf Nachrichtenklassen oder eine explizite sichere Liste, wobei `secrets_from_env=False` gilt.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> Halten Sie dies von der [Zuordnung der Vertrauensgrenzen von Agenten](AI-Agent-Security-Methodology.md) und der [RCE durch das Laden von Modelldateien](AI-Models-RCE.md) getrennt.

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT bietet gut lesbare Implementierungen und Befehlszeilen-Workflows für das Vortraining, Fine-Tuning, Evaluieren und Bereitstellen unterstützter Sprachmodelle.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**Beschreibung:**\
LitServe ist ein Model-Serving-Framework von Lightning AI, mit dem sich Inferenz-APIs bereitstellen lassen; es bietet Hooks für Batching, Streaming, Beschleunigung und Skalierung.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl ist ein Open-Source-Framework für Post-Training und Fine-Tuning, das über eine YAML-Konfiguration gesteuert wird. Es unterstützt Techniken wie vollständiges Fine-Tuning, LoRA/QLoRA, Präferenzoptimierung und Multi-GPU-Training; es ist selbst keine Cloud-Bereitstellungsplattform.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="try-models-online"></span>Modelle online ausprobieren

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** ist eine führende Plattform und Community für maschinelles Lernen, die besonders für ihre Arbeit im Bereich der Verarbeitung natürlicher Sprache (NLP) bekannt ist. Sie bietet Tools, Bibliotheken und Ressourcen, die die Entwicklung, den Austausch und die Bereitstellung von Machine-Learning-Modellen erleichtern.\
Der Hub bietet mehrere relevante Bereiche:<sup>[[6]](#references)</sup>

* **Modelle**: Ein umfangreiches Repository mit **vortrainierten Machine-Learning-Modellen** , in dem Nutzer Modelle für verschiedene Aufgaben wie Textgenerierung, Übersetzung, Bilderkennung und mehr durchsuchen, herunterladen und integrieren können.
* **Datensätze:** Eine umfassende **Sammlung von Datensätzen** , die zum Trainieren und Evaluieren von Modellen verwendet werden. Sie ermöglicht den einfachen Zugriff auf vielfältige Datenquellen, sodass Nutzer Daten für ihre spezifischen Machine-Learning-Projekte finden und verwenden können.
* **Spaces:** Eine Plattform zum Hosten und Teilen von **interaktiven Machine-Learning-Anwendungen** und Demos. Entwickler können damit ihre Modelle in Aktion **präsentieren** , benutzerfreundliche Oberflächen erstellen und durch das Teilen von Live-Demos mit anderen zusammenarbeiten.

#### <span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>Öffentliche Laufzeitprotokolle eines Space überprüfen

Der Repository-Code eines öffentlichen Space kann zeigen, welche Eingaben und Umgebungsvariablen die App protokolliert. Überprüfen Sie bei einer autorisierten Prüfung den Protokollstrom von **run** als separate Angriffsfläche neben der App-Oberfläche. Hugging Face dokumentiert den SSE-Endpunkt für Space-Protokolle. Untersuchungen ergaben, dass andere Hub-Nutzer die Protokolle öffentlicher Spaces lesen konnten und diese mitunter API-Schlüssel, Nutzer-Prompts oder ein im Anfrage-URL protokolliertes Dev-Mode-Zugriffstoken enthielten. Ein Token in einem Protokoll ist nur dann relevant, wenn der zugehörige privilegierte Modus weiterhin aktiviert und das Token noch gültig ist.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

Verwenden Sie ein Token für Ihr autorisiertes Hub-Konto; dies ist **keine** Aufforderung, das Geheimnis des Space-Eigentümers zu verwenden. Die Antwort ist ein SSE-Datenstrom (`data:`-Zeilen). Gleichen Sie offengelegte Werte mit dem Space-Code und der aktuellen Laufzeit ab, statt anzunehmen, dass der Name einer Variablen beweist, dass ihr Wert offengelegt wurde. Für einen [selbst gehosteten Gradio- oder Model-Runner-Endpunkt](AI-Exposed-Self-Hosted-AI-Services.md) folgen Sie stattdessen dieser Seite.<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **und** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** ist ein Repository und eine Bibliothek für wiederverwendbare trainierte Modellkomponenten, insbesondere Module, die über TensorFlow/Keras verwendet werden. **Kaggle** bietet unabhängig davon Notebooks, Datensätze, Wettbewerbe und Modelle.<sup>[[7]](#references)[[9]](#references)</sup>

* **Module:** Eine umfangreiche Sammlung vortrainierter Modelle und Modellkomponenten, in der Nutzer Module für Aufgaben wie Bildklassifizierung, Texteinbettung und mehr durchsuchen, herunterladen und integrieren können.
* **Tutorials:** Schritt-für-Schritt-Anleitungen und Beispiele, die Nutzern helfen, Modelle mit TensorFlow Hub zu implementieren und feinabzustimmen.
* **Dokumentation:** Umfassende Anleitungen und API-Referenzen, die Entwicklern dabei helfen, die Ressourcen des Repositorys effektiv zu nutzen.

## [**Replicate**](https://replicate.com/home)

**Replicate** ist eine gehostete Plattform, auf der paketierte Machine-Learning-Modelle über eine Weboberfläche oder API ausgeführt werden können.<sup>[[8]](#references)</sup>

* **Modelle:** Ein Repository mit von der Community beigesteuerten Machine-Learning-Modellen, die Nutzer durchsuchen, ausprobieren und mit minimalem Aufwand in ihre Anwendungen integrieren können.
* **API-Zugriff:** APIs zum Aufrufen von Modellen aus Anwendungen, ohne die zugrunde liegende Inferenzinfrastruktur selbst betreiben zu müssen.

## <span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>Absicherung selbst gehosteter Inferenz

Informationen zur Bereitstellung eines On-Premises-Modellservers finden Sie unter [Absicherung selbst gehosteter LLM-Inferenz](AI-Self-Hosted-LLM-Inference-Hardening.md) – dort geht es um Endpoint-Allowlists, rootless UNIX-Socket-Container, GPU-Geräteberechtigungen und LSM-Abschirmung.

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>Angriffe auf exponierte, selbst gehostete KI-Dienste

Informationen zu Black-Box-Fingerprinting und Tests selbst gehosteter Model-Runner, Agent-Builder, ML-Demo-UIs, Rechencluster und Vektordatenbanken finden Sie unter [Exponierte, selbst gehostete KI-Dienste](AI-Exposed-Self-Hosted-AI-Services.md).



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Hugging Face Transformers](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Dokumentation zu Hugging Face Hub](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Dokumentation zu Replicate](https://replicate.com/docs)
- [9] [Kaggle-Dokumentation](https://www.kaggle.com/docs)
- [10] [Sicherheitshinweis zu Serialisierungsinjection in LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [Sicherheitshinweis zur unsicheren Objektwiederherstellung in LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [LangChain-Lade-API und Bedrohungsmodell](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [Hugging-Face-Spaces-Logs-API](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [Dein Space ist meine Zone: Sicherheitsrisiken von KI-Apps auf Modell-Hubs](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
