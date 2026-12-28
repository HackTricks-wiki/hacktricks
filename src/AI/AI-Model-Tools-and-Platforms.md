# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>Narzędzia i platformy modeli AI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>Uruchamiaj i trenuj modele lokalnie

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**Transformatory Hugging Face**](https://github.com/huggingface/transformers)

Hugging Face Transformers to biblioteka open source do wczytywania, trenowania i udostępniania wstępnie wytrenowanych modeli do zadań związanych z tekstem, obrazem, dźwiękiem, wideo i multimodalnością. Hosting modeli i zbiorów danych jest udostępniany osobno przez Hugging Face Hub.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain to platforma do tworzenia aplikacji i agentów opartych na modelach, oferująca konstruowanie promptów, zarządzanie historią i stanem konwersacji, narzędzia, wyszukiwanie informacji oraz integracje z modelami, interfejsami API i bazami danych.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>Testowanie odtwarzania serializowanych obiektów w LangChain

Gdy aplikacja przyjmuje **ustrukturyzowane** dane wejściowe od użytkownika lub dane wyjściowe modelu, sprawdź, czy zagnieżdżone słowniki są zachowywane w `metadata`, `additional_kwargs`, `response_metadata`, zapisanej historii czatu lub strumieniu uruchomienia. LangChain używa słowników oznaczonych `lc` jako serializowanych obiektów. W podatnych rundach serializacji i deserializacji `dumps()`/`dumpd()` → `load()`/`loads()` słownik kontrolowany przez atakującego mógł zostać odtworzony jako obiekt platformy zamiast pozostać danymi. Bezpośrednie wczytywanie niezaufanego manifestu również jest niebezpieczne; zwykły ciąg wejściowy, który nigdy nie jest analizowany jako słownik, nie spełnia tego warunku wstępnego.<sup>[[10]](#references)[[11]](#references)</sup>

W ramach autoryzowanego testu prześlij nieszkodliwy znacznik testowy o strukturze konstruktora **jako zagnieżdżony obiekt JSON**, a nie jako ciąg znaków, i sprawdź, czy w dalszej historii lub strumieniu znajduje się obiekt `AIMessage` zamiast pierwotnego słownika:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

Sprawdź `RunnableWithMessageHistory`, `astream_log()` i `astream_events(version="v1")`, jeśli są faktycznie używane. Pomyślne odtworzenie obiektu może skazić późniejszą historię czatu; szersze listy dozwolonych obiektów mogą umożliwić utworzenie innych zaufanych klas, których konstruktory wywołują skutki uboczne. Nie należy utożsamiać tego z nieograniczonym wykonywaniem kodu pickle. Pierwotny błąd umożliwiający ucieczkę naprawiono w `langchain-core` 0.3.81/1.2.5, a późniejsza poprawka dotycząca szerokiej listy dozwolonych obiektów i znaczników sekretów trafiła do wersji 0.3.85/1.3.3. W przypadku niezaufanych manifestów używaj aktualnej wersji i ogranicz `allowed_objects` do klas komunikatów lub jawnej, bezpiecznej listy, ustawiając `secrets_from_env=False`.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> W przypadku [mapowania granic zaufania agentów](AI-Agent-Security-Methodology.md) odróżniaj to zagadnienie od [RCE przy wczytywaniu plików modeli](AI-Models-RCE.md).

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT udostępnia czytelne implementacje i procesy pracy z wiersza poleceń do wstępnego trenowania, dostrajania, oceny i wdrażania obsługiwanych modeli językowych.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**Opis:**\
LitServe to platforma do udostępniania modeli od Lightning AI, służąca do wystawiania interfejsów API wnioskowania z obsługą grupowania żądań, strumieniowania, akceleracji i skalowania.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl to oparta na konfiguracji YAML platforma open source do dalszego trenowania i dostrajania modeli. Obsługuje techniki takie jak pełne dostrajanie, LoRA/QLoRA, optymalizacja preferencji i trenowanie z użyciem wielu GPU; sama nie jest platformą do wdrażania modeli w chmurze.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="try-models-online"></span>Wypróbuj modele online

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** to wiodąca platforma i społeczność zajmująca się uczeniem maszynowym, znana szczególnie z działań w dziedzinie przetwarzania języka naturalnego (NLP). Udostępnia narzędzia, biblioteki i zasoby, które ułatwiają tworzenie, udostępnianie i wdrażanie modeli uczenia maszynowego.\
Hub oferuje kilka istotnych sekcji:<sup>[[6]](#references)</sup>

* **Modele**: Obszerne repozytorium **wstępnie wytrenowanych modeli uczenia maszynowego** , w którym użytkownicy mogą przeglądać, pobierać i integrować modele do różnych zadań, takich jak generowanie tekstu, tłumaczenie, rozpoznawanie obrazów i nie tylko.
* **Zbiory danych:** Obszerny **zbiór zestawów danych** wykorzystywanych do trenowania i oceny modeli. Ułatwia dostęp do różnorodnych źródeł danych, umożliwiając użytkownikom znajdowanie i wykorzystywanie danych w konkretnych projektach uczenia maszynowego.
* **Spaces:** Platforma do hostowania i udostępniania **interaktywnych aplikacji uczenia maszynowego** oraz wersji demonstracyjnych. Pozwala deweloperom **prezentować** działanie swoich modeli, tworzyć przyjazne dla użytkownika interfejsy i współpracować z innymi, udostępniając działające wersje demonstracyjne.

#### <span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>Sprawdzanie publicznych dzienników środowiska uruchomieniowego Space

Kod repozytorium publicznego Space może ujawnić, jakie dane wejściowe i zmienne środowiskowe rejestruje jego aplikacja. W ramach autoryzowanej oceny sprawdź strumień dziennika **run** jako odrębny obszar, niezależny od interfejsu aplikacji. Hugging Face opisuje punkt końcowy SSE dziennika Space; badania wykazały, że dzienniki publicznych Spaces mogą być odczytywane przez innych użytkowników Hub i czasami zawierają klucze API, prompty użytkowników lub token dostępu do trybu deweloperskiego zapisany w adresie URL żądania. Token w dzienniku ma znaczenie tylko wtedy, gdy odpowiadający mu uprzywilejowany tryb pozostaje włączony, a token jest nadal ważny.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

Użyj tokenu swojego autoryzowanego konta Hub; **nie** chodzi tu o sekret właściciela Space. Odpowiedź jest strumieniem SSE (wiersze `data:`). Powiąż ujawnione wartości z kodem Space i bieżącym środowiskiem uruchomieniowym, zamiast zakładać, że sama nazwa zmiennej dowodzi wycieku jej wartości. W przypadku [własnego punktu końcowego Gradio lub model-runner](AI-Exposed-Self-Hosted-AI-Services.md) skorzystaj z tamtej strony.<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **i** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** to repozytorium i biblioteka wielokrotnego użytku komponentów wytrenowanych modeli, zwłaszcza modułów używanych za pośrednictwem TensorFlow/Keras. **Kaggle** oferuje niezależnie notatniki, zbiory danych, konkursy i modele.<sup>[[7]](#references)[[9]](#references)</sup>

* **Moduły:** Obszerna kolekcja wstępnie wytrenowanych modeli i komponentów modeli, które użytkownicy mogą przeglądać, pobierać i integrować, aby wykonywać zadania takie jak klasyfikacja obrazów, tworzenie reprezentacji tekstu i nie tylko.
* **Samouczki:** Instrukcje krok po kroku i przykłady, które pomagają użytkownikom wdrażać i dostrajać modele za pomocą TensorFlow Hub.
* **Dokumentacja:** Obszerne instrukcje i materiały referencyjne API, które pomagają deweloperom efektywnie korzystać z zasobów repozytorium.

## [**Replicate**](https://replicate.com/home)

**Replicate** to hostowana platforma do uruchamiania spakowanych modeli uczenia maszynowego za pośrednictwem interfejsu internetowego lub API.<sup>[[8]](#references)</sup>

* **Modele:** Repozytorium modeli uczenia maszynowego udostępnianych przez społeczność, które użytkownicy mogą przeglądać, testować i z łatwością integrować ze swoimi aplikacjami.
* **Dostęp przez API:** Interfejsy API umożliwiające wywoływanie modeli z aplikacji bez konieczności obsługi infrastruktury wnioskowania.

## <span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>Zabezpieczanie samodzielnie hostowanego wnioskowania

Informacje o wdrażaniu lokalnego serwera modeli znajdziesz w artykule [Zabezpieczanie samodzielnie hostowanego wnioskowania LLM](AI-Self-Hosted-LLM-Inference-Hardening.md), który omawia listy dozwolonych punktów końcowych, kontenery z gniazdami UNIX działające bez uprawnień roota, uprawnienia do urządzeń GPU oraz ograniczenia LSM.

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>Atakowanie odsłoniętych, samodzielnie hostowanych usług AI

Aby znaleźć informacje o odciskach palców i testowaniu typu black box samodzielnie hostowanych środowisk uruchomieniowych modeli, kreatorów agentów, interfejsów demonstracyjnych ML, klastrów obliczeniowych i baz danych wektorowych, sprawdź [Odsłonięte, samodzielnie hostowane usługi AI](AI-Exposed-Self-Hosted-AI-Services.md).



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Transformers Hugging Face](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Dokumentacja Hugging Face Hub](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Dokumentacja Replicate](https://replicate.com/docs)
- [9] [Dokumentacja Kaggle](https://www.kaggle.com/docs)
- [10] [Ostrzeżenie dotyczące wstrzykiwania serializacji w LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [Ostrzeżenie dotyczące niebezpiecznego odtwarzania obiektów w LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [API load i model zagrożeń LangChain](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [API logów Hugging Face Spaces](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [Twoja przestrzeń to moja strefa: zagrożenia bezpieczeństwa aplikacji AI w hubach modeli](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
