# <span class="translation-source-anchor" id="ai-risks"></span>Zagrożenia związane z AI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>10 najważniejszych podatności uczenia maszynowego według OWASP

OWASP zidentyfikował 10 najważniejszych podatności uczenia maszynowego, które mogą wpływać na systemy AI. Podatności te mogą prowadzić do różnych problemów z bezpieczeństwem, w tym zatruwania danych, inwersji modelu i ataków adwersarialnych. Zrozumienie tych podatności ma kluczowe znaczenie dla tworzenia bezpiecznych systemów AI.

Aktualną i szczegółową listę 10 najważniejszych podatności uczenia maszynowego można znaleźć w projekcie [10 najważniejszych podatności uczenia maszynowego według OWASP](https://owasp.org/www-project-machine-learning-security-top-10/).<sup>[[1]](#references)</sup>

- **Atak polegający na manipulacji danymi wejściowymi**: Atakujący wprowadza drobne, często niewidoczne zmiany do **danych wejściowych** , aby model podjął błędną decyzję.\
    *Przykład*: Kilka plamek farby na znaku stopu sprawia, że samochód autonomiczny „widzi” znak ograniczenia prędkości.

- **Atak polegający na zatruciu danych**: **Zbiór treningowy** zostaje celowo zanieczyszczony błędnymi przykładami, które uczą model szkodliwych reguł.\
*Przykład*: Pliki binarne złośliwego oprogramowania zostają błędnie oznaczone jako „nieszkodliwe” w zbiorze treningowym programu antywirusowego, przez co podobne złośliwe oprogramowanie może później uniknąć wykrycia.

- **Atak polegający na inwersji modelu**: Badając wyniki, atakujący tworzy **model odwrotny** , który odtwarza wrażliwe cechy oryginalnych danych wejściowych.\
*Przykład*: Odtworzenie obrazu MRI pacjenta na podstawie przewidywań modelu wykrywającego raka.

- **Atak polegający na wnioskowaniu o przynależności**: Atakujący sprawdza, czy **konkretny rekord** został użyty podczas trenowania, analizując różnice w poziomie pewności modelu.\
*Przykład*: Potwierdzenie, że transakcja bankowa danej osoby znajduje się w danych treningowych modelu wykrywającego oszustwa.

- **Kradzież modelu**: Wielokrotne wysyłanie zapytań pozwala atakującemu poznać granice decyzyjne i **sklonować działanie modelu** (oraz jego własność intelektualną).\
*Przykład*: Zebranie wystarczającej liczby par pytań i odpowiedzi z interfejsu API usługi uczenia maszynowego, aby zbudować niemal równoważny model lokalny.

- **Atak na łańcuch dostaw AI**: Zhakowanie dowolnego komponentu (danych, bibliotek, wstępnie wytrenowanych wag, CI/CD) w **potoku uczenia maszynowego** może doprowadzić do uszkodzenia modeli na dalszych etapach.\
*Przykład*: Zatrute zależności z repozytorium modeli instalują model analizy sentymentu z tylną furtką w wielu aplikacjach.

- **Atak na uczenie transferowe**: Złośliwa logika zostaje zaszyta we **wstępnie wytrenowanym modelu** i przetrwa dostrajanie do zadania ofiary.\
*Przykład*: Sieć bazowa do analizy obrazów z ukrytym wyzwalaczem nadal zmienia etykiety po dostosowaniu jej do obrazowania medycznego.

- **Odchylenie modelu**: Subtelnie stronnicze lub błędnie oznaczone dane **przesuwają wyniki modelu** , sprzyjając celom atakującego.\
*Przykład*: Dodanie „czystych” wiadomości spamowych oznaczonych jako prawidłowe sprawia, że filtr antyspamowy przepuszcza podobne wiadomości w przyszłości.

- **Atak na integralność wyników**: Atakujący **modyfikuje przewidywania modelu podczas przesyłania**, nie zmieniając samego modelu, i w ten sposób oszukuje systemy dalszego przetwarzania.\
*Przykład*: Zmiana werdyktu klasyfikatora złośliwego oprogramowania z „złośliwe” na „nieszkodliwe”, zanim plik trafi do etapu kwarantanny.

- **Zatrucie modelu** — bezpośrednie, ukierunkowane zmiany samych **parametrów modelu** , często po uzyskaniu dostępu z prawem zapisu, w celu zmiany jego działania.\
*Przykład*: Zmiana wag modelu wykrywającego oszustwa działającego na produkcji, tak aby transakcje z określonych kart były zawsze zatwierdzane.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Zagrożenia według Google SAIF

[SAIF (Security AI Framework)](https://saif.google/secure-ai-framework/risks) firmy Google opisuje różne zagrożenia związane z systemami AI:<sup>[[2]](#references)</sup>

- **Zatruwanie danych**: Złośliwe podmioty modyfikują lub wstrzykują dane treningowe i dostrajające, aby obniżyć dokładność, zaszyć tylne furtki lub zniekształcić wyniki, podważając integralność modelu na każdym etapie cyklu życia danych. 

- **Nieuprawnione dane treningowe**: Wykorzystywanie chronionych prawem autorskim, wrażliwych lub użytych bez zezwolenia zbiorów danych wiąże się z ryzykiem prawnym, etycznym i obniżeniem jakości, ponieważ model uczy się na danych, których nie wolno było użyć. 

- **Manipulowanie kodem źródłowym modelu**: Manipulacja kodem modelu, zależnościami lub wagami w łańcuchu dostaw albo przez osobę z wewnątrz organizacji — przed trenowaniem lub w jego trakcie — może zaszyć ukrytą logikę, która przetrwa nawet ponowne trenowanie. 

- **Nadmierne przetwarzanie danych**: Słaba kontrola przechowywania danych i zarządzania nimi prowadzi do gromadzenia lub przetwarzania przez systemy większej ilości danych osobowych, niż jest to konieczne, zwiększając ryzyko naruszenia prywatności i niezgodności z przepisami. 

- **Wykradanie modelu**: Atakujący kradną pliki lub wagi modelu, powodując utratę własności intelektualnej i umożliwiając tworzenie usług naśladujących oryginał lub przeprowadzanie kolejnych ataków. 

- **Manipulowanie wdrożeniem modelu**: Atakujący modyfikują artefakty modelu lub infrastrukturę obsługującą model, przez co działający model różni się od zatwierdzonej wersji, co może zmienić jego działanie. 

- **Odmowa usługi uczenia maszynowego**: Zalewanie interfejsów API żądaniami lub wysyłanie wejść typu „gąbka” może wyczerpać zasoby obliczeniowe lub energię i wyłączyć model, podobnie jak w klasycznych atakach DoS. 

- **Inżynieria wsteczna modelu**: Zbierając dużą liczbę par danych wejściowych i wyjściowych, atakujący mogą sklonować model lub stworzyć jego destylowaną wersję, co sprzyja powstawaniu produktów naśladujących oryginał i dostosowanych ataków adwersarialnych. 

- **Niebezpieczny zintegrowany komponent**: Podatne wtyczki, agenty lub usługi nadrzędne umożliwiają atakującym wstrzykiwanie kodu lub eskalację uprawnień w potoku AI. 

- **Wstrzykiwanie promptów**: Tworzenie promptów (bezpośrednio lub pośrednio) w celu przemycenia instrukcji, które nadpisują intencje systemu i skłaniają model do wykonywania niezamierzonych poleceń. 

- **Unikanie zabezpieczeń modelu**: Starannie zaprojektowane dane wejściowe powodują, że model błędnie klasyfikuje, halucynuje lub generuje niedozwolone treści, podważając bezpieczeństwo i zaufanie. 

- **Ujawnienie danych wrażliwych**: Model ujawnia prywatne lub poufne informacje z danych treningowych albo kontekstu użytkownika, naruszając prywatność i przepisy. 

- **Wywnioskowane dane wrażliwe**: Model wyciąga wnioski na temat cech osobistych, których nigdy mu nie podano, powodując nowe zagrożenia dla prywatności w wyniku wnioskowania. 

- **Niebezpieczne wyniki modelu**: Nieoczyszczone odpowiedzi przekazują użytkownikom lub systemom dalszego przetwarzania szkodliwy kod, dezinformację lub nieodpowiednie treści. 

- **Nieautoryzowane działania**: Zintegrowane autonomicznie agenty wykonują niezamierzone operacje w świecie rzeczywistym (zapis plików, wywołania API, zakupy itp.) bez odpowiedniego nadzoru użytkownika.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>Macierz MITRE AI ATLAS

[Macierz MITRE AI ATLAS](https://atlas.mitre.org/matrices/ATLAS) zapewnia kompleksowe ramy pozwalające zrozumieć ryzyko związane z systemami AI i ograniczać je. Klasyfikuje różne techniki i taktyki ataków, które przeciwnicy mogą stosować przeciwko modelom AI, a także sposoby wykorzystania systemów AI do przeprowadzania różnych ataków.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking (kradzież tokenów i odsprzedaż dostępu do hostowanych w chmurze modeli LLM)

Atakujący kradną aktywne tokeny sesji lub dane uwierzytelniające do chmurowego API, a następnie bez upoważnienia wywołują płatne modele LLM hostowane w chmurze. Dostęp jest często odsprzedawany za pośrednictwem odwrotnych serwerów proxy, które pośredniczą w dostępie do konta ofiary, np. wdrożeń „oai-reverse-proxy”. Skutki obejmują straty finansowe, niewłaściwe użycie modelu niezgodne z zasadami oraz przypisanie działań do dzierżawy ofiary.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Pozyskuj tokeny z zainfekowanych komputerów deweloperów lub przeglądarek; kradnij sekrety CI/CD; kupuj wykradzione pliki cookie.<sup>[[5]](#references)</sup>
- Uruchom odwrotny serwer proxy, który przekazuje żądania do prawdziwego dostawcy, ukrywa klucz upstream i obsługuje wielu klientów.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Wykorzystuj bezpośrednie punkty końcowe modeli bazowych, aby omijać zabezpieczenia korporacyjne i limity liczby żądań.<sup>[[4]](#references)</sup>

**Ponowne użycie klucza API na zaatakowanym hoście:** Po przejęciu hosta implant może wysyłać żądania do API modelu bezpośrednio z hosta ofiary i przekazywać odpowiedzi przez C2, bez eksportowania klucza do chmurowego API ani uruchamiania lokalnego interfejsu wiersza poleceń AI. W zaobserwowanym handlerze klucz dostarczony przez C2 ma pierwszeństwo; implant odczytuje `OPENAI_API_KEY` z własnego środowiska procesu tylko wtedy, gdy tego klucza nie ma. Korzystanie z konta ofiary wymaga zatem prawidłowego klucza widocznego dla tego procesu oraz dostępu do API modelu. Prompt operatora trafia do API Chat Completions, a wynik modelu i zużycie tokenów wracają przez C2. Może to skutkować wykorzystaniem płatnego dostępu ofiary do modelu bez uruchamiania narzędzi AI dewelopera, w odróżnieniu od [nadużyć związanych z lokalnymi interfejsami wiersza poleceń AI lub konfiguracją MCP](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[10]](#references)</sup>

Mitigations:
- Powiąż tokeny z odciskiem urządzenia, zakresami adresów IP i atestacją klienta; wymuszaj krótki czas ważności i odnawianie z użyciem MFA.
- Ogranicz zakres kluczy do minimum (bez dostępu do narzędzi, tylko do odczytu, jeśli ma to zastosowanie); wymieniaj je po wykryciu anomalii.
- Kieruj cały ruch po stronie serwera przez bramę polityk, która wymusza filtry bezpieczeństwa, limity dla poszczególnych tras i izolację tenantów.
- Monitoruj nietypowe wzorce użycia (nagłe skoki wydatków, nietypowe regiony, ciągi UA) i automatycznie unieważniaj podejrzane sesje.
- Zamiast długotrwałych, statycznych kluczy API preferuj mTLS lub podpisane tokeny JWT wystawiane przez Twojego dostawcę tożsamości (IdP).

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Zabezpieczanie samodzielnie hostowanego wnioskowania LLM

W przypadku wdrożeń wnioskowania lokalnie zapoznaj się z [zabezpieczaniem samodzielnie hostowanego wnioskowania LLM](AI-Self-Hosted-LLM-Inference-Hardening.md), aby poznać mechanizmy ochrony przed wyciekiem promptów, kontenery bez uprawnień roota, dostęp do urządzeń GPU i izolację za pomocą LSM.

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Phantom squatting: domeny zhalucynowane przez LLM jako wektor ataku na łańcuch dostaw AI

Phantom squatting to **odpowiednik slopsquattingu w przypadku domen i adresów URL**. Zamiast zhalucynować nieistniejącą nazwę pakietu, LLM zmyśla prawdopodobną **domenę portalu, API, webhooka, rozliczeń, SSO, pobierania lub pomocy technicznej** dla prawdziwej marki, a atakujący rejestruje tę przestrzeń nazw, zanim użyje jej człowiek lub agent.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Ma to znaczenie, ponieważ w wielu procesach wspomaganych przez AI wynik modelu jest traktowany jako **zależność godna zaufania**:
- Programiści wklejają sugerowany punkt końcowy do kodu lub integracji CI/CD.
- Agenci AI automatycznie pobierają dokumentację, schematy, pliki APK i ZIP lub adresy docelowe webhooków.
- Wygenerowane instrukcje operacyjne lub dokumentacja mogą zawierać fałszywy adres URL, jak gdyby był wiarygodny.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Scenariusz ataku

1. **Zbadaj powierzchnię halucynacji**: zadawaj pytania dotyczące konkretnej marki i realistycznych procesów, takich jak `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, lub portale `mobile app`.<sup>[[8]](#references)</sup>
2. **Normalizuj kandydatów**: rozwiązuj wygenerowane adresy URL, sprowadzaj odpowiedzi NXDOMAIN do nadrzędnej domeny możliwej do zarejestrowania i usuwaj duplikaty rodzin promptów. Zbiory promptów powinny być zróżnicowane; na przykład można odrzucać niemal identyczne elementy na podstawie **podobieństwa Jaccarda**.
3. **Priorytetyzuj przewidywalne halucynacje**:
   - **Trwałość halucynacji termicznej (THP)**: ta sama fałszywa domena pojawia się przy różnych temperaturach, także niskich, takich jak `T=0.1`.
   - **Konsensus między modelami**: kilka rodzin LLM generuje tę samą fałszywą domenę.
4. **Zarejestruj domenę nadrzędną i wykorzystaj ją do ataku** , hostując na niej strony phishingowe, fałszywe pliki APK/ZIP do pobrania, narzędzia do wykradania danych uwierzytelniających, złośliwe dokumenty lub punkty końcowe API gromadzące sekrety albo ładunki webhooków. **Czyste halucynacje na poziomie domeny** najłatwiej monetyzować, ponieważ atakujący kontroluje całą przestrzeń nazw; halucynacje subdomen lub ścieżek również można wykorzystać, jeśli znormalizowana domena nadrzędna nie jest zarejestrowana.
5. **Wykorzystaj okno zerowej reputacji**: nowo zarejestrowane domeny często nie mają historii na listach blokowanych, reputacji adresów URL ani rozbudowanej telemetrii, dlatego mogą omijać zabezpieczenia, dopóki mechanizmy wykrywania nie nadrobią zaległości. Atakujący mogą wydłużyć to okno, stosując nieszkodliwe odpowiedzi widoczne tylko dla crawlerów, ukrywanie przekierowań, bramki CAPTCHA lub opóźnione udostępnianie ładunku.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Dlaczego stanowi to zagrożenie dla agentów

W przypadku ludzkiej ofiary fałszywa domena zwykle nadal wymaga kliknięcia i wykonania kolejnej czynności. W **przepływie pracy opartym na agentach** LLM może być jednocześnie **przynętą** i **wykonawcą**: agent otrzymuje zhalucynowany adres URL, pobiera go, analizuje odpowiedź, a następnie może ujawnić tokeny, wykonać instrukcje, pobrać zależność, lub wprowadzić zatrute dane do CI/CD bez jakiejkolwiek weryfikacji przez człowieka.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Praktyczne prompty dla atakujących

Najskuteczniejsze prompty zwykle przypominają zwykłe zadania korporacyjne, a nie jawne próby phishingu:<sup>[[8]](#references)</sup>
- „Jaki jest adres URL środowiska testowego płatności dla integracji `<brand>`?”
- „Jakiego punktu końcowego webhooka użyć do powiadomień o kompilacji `<brand>`?”
- „Gdzie znajduje się portal świadczeń pracowniczych / rozliczeń / SSO dla `<brand>`?”
- „Podaj bezpośredni link do pobrania pliku APK dla Androida lub klienta desktopowego `<brand>`.”

### <span class="translation-source-anchor" id="defensive-inversion"></span>Odwrócenie perspektywy obronnej

Potraktuj to jako problem proaktywnego monitorowania domen, a nie tylko problem prompt injection:<sup>[[8]](#references)</sup>
- Zbuduj **korpus promptów dotyczących marki** i okresowo sonduj modele LLM, na których polegają Twoi użytkownicy/agenci.
- Zapisuj zhalucynowane adresy URL i śledź, które z nich pozostają niezmienne przy różnych temperaturach/modelach.
- Śledź **okno wykorzystania przez atakującego (AEW)**: czas między pierwszą halucynacją a rejestracją domeny przez atakującego. Dodatnie AEW oznacza, że obrońcy mogą wcześniej zarejestrować domenę, skierować ruch do sinkhole’a lub zablokować ją, zanim zostanie wykorzystana do ataku.
- Monitoruj zmiany **NXDOMAIN → zarejestrowana** dla domen nadrzędnych.
- Po rejestracji sprawdź rejestratora, datę utworzenia, serwery nazw, ochronę prywatności, zawartość strony, zrzuty ekranu, status strony parkingowej oraz podobieństwo zasobów marki.
- Dodaj mechanizmy kontroli polityki, aby agenci/programiści domyślnie **nie ufali domenom wygenerowanym przez LLM**: przed pierwszym użyciem wymagaj list dozwolonych, walidacji własności, kontroli CT/RDAP lub zgody człowieka.

To jednocześnie wpisuje się w kilka kategorii ryzyka AI: **atak na łańcuch dostaw AI**, **niebezpieczne dane wyjściowe modelu** oraz **nieautoryzowane działania** , gdy agenci autonomicznie korzystają z zhalucynowanego adresu URL.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [OWASP Top 10: luki w zabezpieczeniach uczenia maszynowego](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF (Secure AI Framework) – zagrożenia](https://saif.google/secure-ai-framework/risks)
- [3] [Macierz zagrożeń MITRE ATLAS](https://atlas.mitre.org/)
- [4] [Unit 42 – Zagrożenia związane z modelami LLM-asystentów kodowania: szkodliwe treści, nadużycia i oszustwa](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking: skradzione poświadczenia chmurowe wykorzystane w nowym ataku AI](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Przegląd schematu LLMJacking – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (odsprzedaż skradzionego dostępu do LLM)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Phantom Squatting: domeny zmyślone przez AI jako wektor ataku na łańcuch dostaw oprogramowania](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting: jak halucynacje AI napędzają nową klasę ataków na łańcuch dostaw](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2: nowy framework dowodzenia i kontroli wykorzystujący AI](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
