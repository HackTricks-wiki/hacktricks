# <span class="translation-source-anchor" id="financial-obfuscation-tradecraft"></span>Techniki zaciemniania przepływów finansowych

{{#include ../banners/hacktricks-training.md}}

Prywatność płatności to problem atrybucji, a nie marki płatniczej. Operacja pozostawia ślady na etapie pozyskiwania, przemieszczania, konwersji, wydawania i dostarczania wartości. Adres w publicznym łańcuchu bloków może być pseudonimowy, podczas gdy giełda, wydawca karty, sprzedawca, urządzenie mobilne lub kamera monitorująca dostawy mogą ujawnić osobę, która się za nim kryje.

Ta strona opisuje schematy zaciemniania przepływów finansowych stosowane w cyberprzestępczości i operacjach powiązanych z państwami, aby obrońcy mogli je rozpoznawać. **Nie** zawiera instrukcji prania pieniędzy, obchodzenia sankcji, posługiwania się fałszywą tożsamością ani omijania procedur KYC.

## <span class="translation-source-anchor" id="the-end-to-end-value-graph"></span>Graf przepływu wartości od początku do końca

```text
funding source -> acquisition -> transfer/layering -> conversion -> merchant/host -> delivery/use
      |              |                |                 |             |
 bank/account     KYC/P2P          blockchain         VASP/OTC    service + device
```

Sprawca próbuje uniemożliwić każdemu obserwatorowi dostrzeżenie obu końców. Śledczy postępują odwrotnie: zabezpieczają dokumentację na każdym etapie, ujednolicają dane o czasie, wartości i opłatach oraz ustalają **punkt ponownego zbiegu** , w którym różne persony ponownie korzystają z tego samego pośrednika, urządzenia, konta, sprzedawcy lub miejsca docelowego.

## <span class="translation-source-anchor" id="instruments-and-their-real-observers"></span>Instrumenty i ich rzeczywiści obserwatorzy

| Instrument | Ukryte przed sprzedawcą / opinią publiczną | Nadal widoczne dla |
|---|---|---|
| Wirtualna karta / token wydawcy | numer karty źródłowej | wydawca, operator sieci / dostawca tokenów, portfel, konto sprzedawcy i systemy dostawy |
| Wartość przedpłacona / karta podarunkowa | czasami imię i nazwisko przy zwykłym zakupie | sprzedawca / system płatniczy, usługa aktywacji / realizacji, kamery, urządzenie i dostawa |
| Gotówka | publiczny rejestr i zdalny wydawca | kontrahenci, kamery, mechanizmy kontroli wypłat / numerów seryjnych, jeśli mają zastosowanie, oraz przeszukanie fizyczne |
| Bitcoin / nowy adres | bezpośrednie dane osobowe | każdy obserwator łańcucha bloków; uczestnicy sieci portfela; usługi pozyskiwania / wymiany na walutę fiducjarną |
| CoinJoin/PayJoin | proste heurystyki wspólnych danych wejściowych / płatności | publiczna transakcja, metadane koordynatora / uczestników / sieci oraz późniejsze zachowania związane z wydawaniem środków |
| Moneta zapewniająca prywatność | publiczny nadawca/odbiorca/kwota, zależnie od protokołu | nabycie/wypłata do tradycyjnego systemu finansowego, portfel końcowy, obserwator sieci i kontrahent |
| Scentralizowany mikser | bezpośrednie powiązanie wpłaty z wypłatą | operator miksera/logi, zbiory wejść/wyjść w łańcuchu bloków i kontrahenci |
| Most międzyłańcuchowy/wymiana | ciągłość w obrębie jednego łańcucha | oba łańcuchy, usługa mostu/wymiany, ograniczenia czasowe/wartości i płynności |
| broker OTC/P2P | w niektórych przypadkach bezpośrednie konto giełdowe | broker, komunikacja, przepływ środków bankowych/gotówki, kontrahenci i urządzenia |

## <span class="translation-source-anchor" id="cards-prepaid-value-nominees-and-mules"></span>Karty, wartość przedpłacona, nominowani i słupy

### <span class="translation-source-anchor" id="virtual-and-masked-cards"></span>Karty wirtualne i maskowane

Wydawca może utworzyć numer karty zablokowany dla konkretnego sprzedawcy lub jednorazowy. Ogranicza to narażenie danych u sprzedawcy i ponowne użycie numeru u różnych sprzedawców. Wydawca nadal może powiązać go z klientem, rachunkiem zasilającym, urządzeniem, adresem IP i transakcją. Opisy na wyciągu, konto sprzedawcy, adres dostawy i dane przeglądarki nadal umożliwiają powiązanie.

Reklamowanie kart jako „bezimiennych” nie oznacza anonimowego rozliczenia. Regulowani wydawcy i dystrybutorzy mogą weryfikować tożsamość, przechowywać dokumentację, nakładać ograniczenia geograficzne i kwotowe oraz odpowiadać na żądania prawne. Karta uzyskana przy użyciu skradzionej tożsamości oznacza kradzież tożsamości; nie usuwa danych telemetrycznych wydawcy, urządzenia ani sprzedawcy.

### <span class="translation-source-anchor" id="prepaid-and-gift-value"></span>Wartość przedpłacona i karty podarunkowe

Karty przedpłacone i kody podarunkowe oddzielają późniejsze wykorzystanie od pierwotnego instrumentu płatniczego, ale tworzą oznaczony numerem obiekt, z którym wiążą się zdarzenia zakupu, aktywacji, sprawdzania salda i realizacji. Istotne wzorce obejmują zakupy hurtowe, powtarzające się kwoty tuż poniżej progów kontrolnych, szybkie realizowanie kart w odległych miejscach, sprawdzanie salda wielu kart z jednego urządzenia lub zbieganie się wielu kart u jednego sprzedawcy/na jednym koncie.

### <span class="translation-source-anchor" id="nominees-money-mules-and-merchant-fronts"></span>Nominowani, słupy finansowi i firmy fasadowe

Nominowany lub słup udostępnia konto i tożsamość prawną, które pośredniczą między operatorem a usługą. Sieci mogą tworzyć kolejne warstwy pośredników: rekruterów, posiadaczy kont, operatorów płatności, firmy fasadowe i brokerów wypłacających gotówkę. Tworzy to dystans, ale każdy uczestnik pozostawia ślady komunikacji i opłat, zwiększa niespójność zachowań oraz może stać się świadkiem współpracującym z organami. Firmy fasadowe pozostawiają dokumentację rejestracyjną, podatkową, bankową, dotyczącą dyrektorów, faktur, hostingu i wysyłek.

Obrońcy powinni badać współdzielone urządzenia/adresy IP, ponowne wykorzystywanie odbiorców płatności, sprzeczności geolokalizacyjne, częstotliwość transakcji niezgodną z historią konta, transfery okrężne, wielu niezwiązanych nadawców kierujących środki do jednego odbiorcy oraz natychmiastowy dalszy przepływ środków. Nie zakładaj, że wskazany posiadacz rachunku jest podmiotem sprawującym kontrolę; traktuj go jako węzeł, którego rolę należy ustalić.

## <span class="translation-source-anchor" id="public-chain-transaction-obfuscation-patterns"></span>Wzorce zaciemniania transakcji w publicznych łańcuchach bloków

### <span class="translation-source-anchor" id="address-rotation-and-coin-control"></span>Rotacja adresów i kontrola nad monetami

Tworzenie nowego adresu dla każdego otrzymanego przelewu zapobiega prostemu ponownemu użyciu adresu, ale transakcje nadal mogą łączyć właścicieli poprzez wspólne wejścia, wykrywanie reszty, dokładną kwotę i czas oraz późniejszą konsolidację. **Kontrola nad monetami** pozwala portfelowi wybrać, które wyjścia wydać, i uniknąć łączenia odrębnych zasobów. Poprawia to higienę operacyjną, ale nie usuwa już publicznego powiązania.

### <span class="translation-source-anchor" id="peel-chains"></span>Łańcuchy obierania

W łańcuchu obierania wielokrotnie wydaje się duże saldo, przekazując mniejszą kwotę na zewnątrz, a resztę zwracając na nowy adres:

```text
100 -> payment 3 + change 97
 97 -> payment 4 + change 93
 93 -> payment 2 + change 91 -> ...
```

Adres zmienia się na każdym etapie, ale ciągłość wartości, częstotliwość i struktura transakcji często tworzą rozpoznawalny łańcuch. Podobnie mogą działać legalne gorące portfele giełd, dlatego przypisanie wymaga dowodów dotyczących usługodawcy lub kontekstu. Departament Sprawiedliwości USA wykorzystywał analizę łańcuchów obierania w sprawach o przepadek mienia powiązanych z KRLD.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="structuring-and-fan-outfan-in"></span>Dzielenie i rozpraszanie oraz agregowanie środków

- **Rozpraszanie:** jedno źródło dzieli środki na wiele adresów, aby zwiększyć nakład pracy śledczej lub przygotować równoległą konwersję.
- **Agregowanie:** środki z wielu źródeł trafiają do jednego odbiorcy, ujawniając wspólną kontrolę lub usługę.
- **Dzielenie transakcji:** powtarzane przelewy na mniejsze kwoty mają na celu uniknięcie progów kontroli lub wtopienie się w typowy wolumen.
- **Mieszanie środków:** środki nielegalne i niezwiązane z nimi trafiają do tych samych portfeli, pul lub usług, przez co uproszczone twierdzenia o proporcjach są ryzykowne.

Kształt grafu wskazuje trop, ale nie stanowi dowodu. Analitycy powinni uwzględniać opłaty, model UTXO lub kont, sposób działania usług i przyjęte konwencje dotyczące reszty.

### <span class="translation-source-anchor" id="coinjoin-and-payjoin"></span>CoinJoin i PayJoin

W typowym CoinJoin kilku uczestników wnosi wejścia i otrzymuje wyjścia w ramach jednej wspólnej transakcji, często o jednakowych nominałach. Podważa to założenie, że wszystkie wejścia i wyjścia w transakcji mają jednego właściciela. Zbiór anonimowości ograniczają liczba uczestników i ich późniejsze działania: nierówna reszta, reszta powiązana z transakcją, konsolidacja lub przejście przez znaną usługę mogą ponownie ujawnić powiązania.

PayJoin modyfikuje zwykłą płatność tak, by zarówno płatnik, jak i odbiorca wnieśli wejścia, bezpośrednio unieważniając heurystykę wspólnego właściciela wejść w tej transakcji. Jest to przede wszystkim protokół ochrony prywatności płatności, a nie usługa masowego prania pieniędzy. Wykrywanie powinno unikać stwierdzenia, że wszystkie wejścia mają wspólnego właściciela, i wyrażać niepewność, zamiast wymuszać fałszywe grupowanie.

### <span class="translation-source-anchor" id="centralized-mixers-and-tumblers"></span>Scentralizowane miksery i tumblerzy

Scentralizowany mikser przyjmuje wpłaty, a później wypłaca różne monety ze wspólnej puli, często po potrąceniu opłat i z opóźnieniem. Poziom prywatności zależy od wielkości puli, zasad wypłat, rejestrowanych danych, uczciwości operatora oraz odporności na przejęcie. Analiza czasu i wartości wpłat oraz wypłat, adresy wpłat, grupowanie portfeli usługowych i dokumentacja mogą zawęzić zbiór możliwych powiązań. Operatorzy mogą ukraść środki lub zachować pełną mapę powiązań.

Ryzyko prawne jest znaczne i zależy od jurysdykcji. Sprawy DOJ dotyczące ChipMixer, Samourai Wallet oraz twórców i operatorów Tornado Cash, a także zmieniające się spory dotyczące sankcji, pokazują, że znaczenie mają fakty dotyczące protokołu, pieczy nad środkami, kontroli i przekazywania pieniędzy; określenie takie jak „zdecentralizowany” nie jest rozstrzygnięciem prawnym.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="cross-chain-hopping-swaps-and-bridges"></span>Przenoszenie środków między łańcuchami, swapy i mosty

Przenoszenie środków między łańcuchami polega na konwersji aktywa lub przesłaniu go przez most. Utrudnia to zapytanie dotyczące jednego rejestru, ale nie przerywa ciągłości ekonomicznej:

```text
chain A deposit -> bridge/swap event -> chain B issuance/withdrawal
        t0, amount A                    t1, amount B - fees
```

Analitycy korelują kontrakty mostów i adresy wpłat do usług, kolejność transakcji, przedziały czasowe, kursy wymiany, opłaty, płynność i nietypowe kwoty. Powtarzane swapy mogą zwiększać niejednoznaczność, a zarazem dostarczać telemetrii dostawców, API i portfeli. FATF wskazuje konkretnie na przenoszenie środków między łańcuchami, miksery, usługi peer-to-peer i waluty zwiększające anonimowość jako wskaźniki ryzyka, gdy towarzyszy im podejrzany kontekst.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="nfts-gambling-and-merchant-purchases"></span>NFT, hazard i zakupy u sprzedawców

Transakcje NFT zawierane z samym sobą lub w zmowie mogą nadawać środkom pozory pochodzenia ze sprzedaży; hazard może zamieniać wpłaty na wypłaty; towary mogą przekształcać wartość cyfrową w możliwy do odsprzedaży towar. Takie ścieżki pozostawiają ślady w postaci kont na platformach handlowych, powiązań z twórcami i tantiemami, grafów transakcji wash trading, historii zakładów i gry, logów urządzeń oraz dowodów dostawy i odsprzedaży. Strata lub opłata nie dowodzi, że ślady pochodzenia zniknęły.

## <span class="translation-source-anchor" id="privacy-preserving-cryptocurrencies"></span>Kryptowaluty chroniące prywatność

Protokoły prywatności różnią się pod względem technicznym:

- **Monero** wykorzystuje jednorazowe adresy, podpisy pierścieniowe i poufne kwoty, ograniczając widoczność nadawcy, odbiorcy i kwoty w publicznym rejestrze. Obserwacja sieci, przejęcie portfela, dane dotyczące nabycia i wymiany na waluty fiducjarne oraz dokumentacja kontrahentów pozostają poza zakresem tych zabezpieczeń działających w łańcuchu.
- **Osłonięte pule Zcash** mogą ukrywać nadawcę, odbiorcę i kwotę, gdy używane są transakcje osłonięte; adresy jawne i przejścia między pulami pozostają publiczne, a wzorce użycia wpływają na efektywny zbiór anonimowości.
- **Bitcoin** jest domyślnie przejrzysty. Nowe adresy, CoinJoin, PayJoin i Lightning zmieniają określone założenia dotyczące możliwości łączenia transakcji, ale nie zapewniają prywatności na wszystkich warstwach.

Technologie chroniące prywatność mają uzasadnione zastosowania związane z bezpieczeństwem i działalnością komercyjną. Z perspektywy śledczej, gdy rejestr dostarcza mniej informacji, większego znaczenia nabierają dowody dotyczące punktów końcowych, usług, sieci i ludzi. Nigdy nie wyciągaj wniosku o przestępczości wyłącznie na podstawie wyboru protokołu chroniącego prywatność.

## <span class="translation-source-anchor" id="dprk-multi-layer-case-model"></span>Model wielowarstwowej sprawy KRLD

Publiczne zarzuty DOJ i działania zmierzające do przepadku mienia opisują złożony proces, a nie pojedynczy trik:<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

1. pracownicy używali fałszywych lub skradzionych danych tożsamości i sieci VPN, aby uzyskać zdalne zatrudnienie;
2. pracodawcy płacili kryptowalutami, w tym stablecoinami;
3. środki przesyłano w mniejszych kwotach, przenoszono między łańcuchami lub tokenami, wykorzystywano do zakupu NFT albo mieszano z innymi środkami;
4. inne skradzione środki trafiały do mikserów;
5. traderzy OTC i firmy fasadowe zamieniali wartość na płatności w walutach fiducjarnych lub towary;
6. powtarzający się pośrednicy, konta i ścieżki w łańcuchu bloków pozwalały śledczym ponownie połączyć poszczególne warstwy.

Departament Skarbu stwierdził, że Lazarus użył Blender.io do przetworzenia części środków ze skradzionych aktywów Axie Infinity/Ronin, a FBI opublikowało adresy i wezwało operatorów mostów, giełdy, operatorów RPC oraz firmy analityczne do blokowania środków powiązanych z późniejszymi kradzieżami TraderTraitor.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

Wniosek działa w obie strony: aktorzy państwowi korzystają ze zwykłych usług komercyjnych i przestępczych, a publiczne łańcuchy bloków pozwalają obrońcom śledzić przepływ wartości, nawet gdy początkowo nieznane są nazwiska.

## <span class="translation-source-anchor" id="detection-workflow"></span>Procedura wykrywania

1. **Zachowaj surowe identyfikatory transakcji i dokumentację.** Zrzuty ekranu i zaokrąglone wartości w walutach fiducjarnych nie wystarczą.
2. **Ujednolić aktywa i czas.** Zapisz łańcuch, kontrakt tokena, jednostki, czas bloku, strefę czasową usługi, opłaty i źródło kursu wymiany.
3. **Oznacz poziom pewności dowodów.** Rozróżnij adres opublikowany przez usługę, deterministyczne zdarzenie kontraktu, heurystykę klastrowania i dane wywiadowcze ze źródeł zewnętrznych.
4. **Śledź przepływy w obu kierunkach.** Ustal źródło finansowania, bezpośrednie rozproszenie środków, ich ponowne połączenie, wyjścia z mostów, wpłaty do usług oraz wydanie lub dostarczenie.
5. **Połącz dowody spoza łańcucha.** Dane KYC konta, informacje o urządzeniu i adresie IP, zgłoszenia do pomocy technicznej, klucze API, dokumentacja bankowa i płatnicza, wysyłkowa oraz komunikacyjna często pozwalają wyjaśnić niejasności.
6. **Sprawdź alternatywne wyjaśnienia.** Giełdy, depozytariusze, systemy płacowe i protokoły prywatności mogą powodować łączenie lub rozdzielanie przepływów bądź wspólne wydatki, nie oznaczając wspólnej własności rzeczywistej.
7. **Monitoruj zamiast przedwcześnie zamykać sprawę.** Uśpione wyjście może dać się przypisać do konkretnego podmiotu, gdy później trafi do usługi.
8. **Stosuj aktualne obowiązki w zakresie sankcji i przeciwdziałania praniu pieniędzy, konsultując się z prawnikiem.** Przepisy i wykazy sankcyjne się zmieniają; historyczne powiązania nie zastępują bieżącej analizy prawnej.

## <span class="translation-source-anchor" id="safe-red-team-procurement-model"></span>Bezpieczny model zamówień dla zespołu red team

Upoważniony zespół może potrzebować tego, by SOC celu nie rozpoznał płatności za hosting, przy zachowaniu odpowiedzialności przez koordynatora działań:

- użyj karty organizacyjnej przeznaczonej na konkretne działania lub udokumentowanego portfela firmowego;
- prowadź rzetelną dokumentację rozliczeń, podatków i dostawców;
- oddziel operatora od obowiązków związanych z zakupami i ogranicz dostęp do mapy atrybucji;
- nigdy nie korzystaj z podstawionej osoby, fałszywej tożsamości, skradzionej karty, sposobu obejścia sankcji ani nielicencjonowanego kantoru;
- zapisuj aktywa, kwotę, właściciela, usługę, datę, sposób zwrotu środków i dowody usunięcia;
- ujawniać kontrolerowi istotne wskaźniki dotyczące płatności/dostawcy po zakończeniu ćwiczenia.

Tworzy to **nieświadomość uczestnika ćwiczenia**, a nie nieświadomość prawa, dostawcy ani kwestii ładu.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Departament Sprawiedliwości USA — Ramy egzekwowania prawa dotyczące kryptowalut (przykład łańcucha obierania i dochodzenia w sprawie KRLD)](https://www.justice.gov/archives/ag/page/file/1326061/dl?inline=)
- [2] [Departament Sprawiedliwości USA — likwidacja ChipMixer](https://www.justice.gov/archives/opa/pr/justice-department-investigation-leads-takedown-darknet-cryptocurrency-mixer-processed-over-3)
- [3] [FATF — wskaźniki ostrzegawcze dotyczące aktywów wirtualnych](https://www.fatf-gafi.org/en/publications/Methodsandtrends/Virtual-assets-red-flag-indicators.html)
- [4] [Departament Sprawiedliwości USA — przedstawiciel Banku Handlu Zagranicznego KRLD oskarżony o udział w spiskach dotyczących prania kryptowalut](https://www.justice.gov/archives/opa/pr/north-korean-foreign-trade-bank-representative-charged-crypto-laundering-conspiracies)
- [5] [Departament Sprawiedliwości USA — pozew o przepadek dotyczący 7,74 mln USD rzekomo wypranych na rzecz KRLD](https://www.justice.gov/usao-dc/pr/department-files-civil-forfeiture-complaint-against-more-774-million-laundered-behalf-0)
- [6] [Departament Skarbu USA — sankcje wobec Blender.io i środki Lazarus](https://home.treasury.gov/news/press-releases/jy0768)
- [7] [FBI — Korea Północna odpowiada za kradzież z Bybit w 2025 r.](https://www.fbi.gov/investigate/cyber/alerts/2025/north-korea-responsible-for-1-5-billion-bybit-hack)
- [8] [FinCEN — stosowanie przepisów do użytkowników, administratorów i kantorów walut wirtualnych](https://www.fincen.gov/resources/statutes-regulations/guidance/application-fincens-regulations-persons-administering)
{{#include ../banners/hacktricks-training.md}}
