# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Hakowanie przemysłowych systemów sterowania

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>O tej sekcji

W tej sekcji przedstawiono komponenty, architektury i protokoły przemysłowych systemów sterowania (ICS), a także metody oceny ich bezpieczeństwa. ICS stanowią część szerszej dziedziny technologii operacyjnych (OT): programowalnych systemów i urządzeń, które monitorują procesy fizyczne lub wpływają na ich przebieg. Typowe przykłady to systemy nadzorczej kontroli i akwizycji danych (SCADA), rozproszone systemy sterowania (DCS) oraz programowalne sterowniki logiczne (PLC).<sup>[[1]](#references)</sup>

Prace nad bezpieczeństwem w tych środowiskach muszą uwzględniać wymagania odmienne od tych stosowanych w tradycyjnej infrastrukturze IT, w tym bezpieczeństwo procesów, niezawodność, dostępność, deterministyczne działanie i cykl życia urządzeń. Nawet technicznie poprawne zabezpieczenie może być nieodpowiednie, jeśli zakłóca proces fizyczny, dlatego testowanie i usuwanie problemów należy koordynować z właścicielem systemu i personelem operacyjnym.<sup>[[1]](#references)</sup>

Przejęcie kontroli lub przypadkowe zakłócenie działania systemu może zatrzymać produkcję, uszkodzić sprzęt, spowodować uwolnienie substancji niebezpiecznych, zaszkodzić środowisku albo doprowadzić do obrażeń lub śmierci. To potencjalny wpływ na świat fizyczny sprawia, że przed rozpoczęciem aktywnego testowania trzeba zrozumieć kontrolowany proces i jego bezpieczne granice operacyjne.<sup>[[1]](#references)</sup>

W wielu wdrożeniach OT nadal używa się starszych systemów operacyjnych, aplikacji i protokołów, ponieważ sprzęt ma długi okres eksploatacji, a zmiany wymagają testów operacyjnych i bezpieczeństwa. Niektóre protokoły zaprojektowano bez nowoczesnych mechanizmów uwierzytelniania i szyfrowania, a instalowanie poprawek może ograniczać wsparcie dostawcy lub dostępne okna serwisowe; gdy bezpośrednia modernizacja nie jest możliwa, należy zastosować segmentację, kontrolę dostępu i monitorowanie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Priorytety oceny

Zacznij od poznania kontrolowanego procesu, granic systemu, topologii sieci, zasobów, przepływów danych, relacji zaufania i połączeń zewnętrznych. Podobne typy urządzeń mogą pełnić różne funkcje w różnych lokalizacjach, dlatego nie zakładaj, że architektura ani model wpływu jednego wdrożenia mają zastosowanie do innego.<sup>[[1]](#references)</sup>

W miarę możliwości preferuj pasywne rozpoznanie i istniejącą dokumentację techniczną. Każde aktywne skanowanie lub próba wykorzystania podatności powinny być zgodne z zatwierdzonym planem testów, który określa ograniczenia bezpieczeństwa, okna serwisowe, procedury odzyskiwania i warunki przerwania testów. Ustalenia należy oceniać zarówno pod kątem wpływu na cyberbezpieczeństwo, jak i potencjalnych skutków dla procesu fizycznego.<sup>[[1]](#references)</sup>

Ta sama wiedza o architekturze wspiera działania obronne, takie jak inwentaryzacja zasobów, segmentacja sieci, monitorowanie, reagowanie na incydenty i zarządzanie podatnościami oparte na ryzyku.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Nadużycie sterownika nadzorującego system chłodniczy

Sterownik zarządzający systemem chłodniczym koordynuje pracę sprężarek i sterowników witryn chłodniczych, ale sam ich nie chłodzi. Dostęp do jego interfejsu zarządzania może więc dać kontrolę nad wieloma urządzeniami podrzędnymi za pośrednictwem zwykłego rozpowszechniania konfiguracji. Różni się to od zmiany ustawień pojedynczego termostatu lub bezpośredniego sterowania sprężarką.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Logowanie kodem serwisowym wyliczanym na podstawie daty

W przypadku podatnych sterowników zarządzających firmy Danfoss alternatywny mechanizm logowania XML akceptuje kod wyliczony na podstawie daty sterownika zamiast hasła do konta.<sup>[[2]](#references)[[3]](#references)</sup> W modelach SM800 i SC255, zespół Synacktiv prześledził atrybuty `eds_only` i `quantum_only` przez funkcje `xml_load_file` i `check_authorize` aż do funkcji `check_code_of_day`. W swoim komunikacie informuje również, że `read_date_time` w `xml.cgi` ujawnia datę sterownika bez uwierzytelniania.<sup>[[2]](#references)</sup> Claroty znalazło odpowiadającą ścieżkę `getauth` w AK-SM 800A, ale zredagowało atrybuty wyzwalające; nie należy zakładać, że nazwy atrybutów ze starszych modeli będą działać na tej platformie.<sup>[[3]](#references)</sup>

Synacktiv opisuje niezabezpieczone uwierzytelnianiem zapytanie o datę w następujący sposób:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Kod nie zawiera sekretu specyficznego dla urządzenia: odtworzenie algorytmu z [oprogramowania układowego](../hardware-physical-access/firmware-analysis/) może umożliwić uzyskanie poświadczenia ważnego dla danej daty w urządzeniach z tą samą podatną implementacją.<sup>[[2]](#references)[[3]](#references)</sup> Najpierw potwierdź model i wersję oprogramowania układowego. Sama odpowiedź z datą nie dowodzi, że dostępne jest alternatywne logowanie ani że uzyskano sesję.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Masowa konfiguracja i nadużycie grzałek odszraniania

Po uzyskaniu dostępu administracyjnego ustal, które sterowniki urządzeń chłodniczych są przypisane do menedżera systemu oraz czy jego funkcja dystrybucji konfiguracji może aktualizować je jednocześnie. Zmiana wartości zadanej urządzenia chłodniczego zwykle ogrzewa szafę jedynie do temperatury otoczenia. Aby ogrzać ją powyżej temperatury otoczenia, należy sterować elektryczną grzałką odszraniania parownika: odszranianie zatrzymuje chłodzenie i uruchamia grzałkę do chwili zakończenia cyklu przez czujnik lub timer. Zmiana metody odszraniania, harmonogramu, temperatury zakończenia i limitu czasu może sprawić, że grzałka pozostanie włączona. Menedżer może rozesłać te zmiany do wielu urządzeń chłodniczych i wyłączyć powiązane alarmy, przekształcając pojedyncze naruszenie zabezpieczeń systemu nadzorczego w zmianę procesu obejmującą cały sklep.<sup>[[4]](#references)</sup>

Jest to zagrożenie dla procesu fizycznego, a nie bezpieczny dowód słuszności koncepcji w działającym systemie. Jeśli są obecne, wyłączniki termiczne mogą ograniczać pracę grzałki, ale jej ciągłe działanie nadal może przegrzać istniejące, osłabione połączenie elektryczne. Konfigurację i jej wpływ weryfikuj wyłącznie w zatwierdzonym laboratorium lub zgodnie z planem bezpieczeństwa procesu operatora.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Punkty wejścia protokołów

Rozdziały dotyczące testowania poszczególnych protokołów znajdują się w sekcji Usługi sieciowe; wybierz protokół zaobserwowany w systemie docelowym, zamiast traktować ten przegląd oceny OT jako zamiennik testów jego usług:

- [Podszywanie się pod mechanizmy wykrywania DDS/RTPS i usługi](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) obejmuje granice zaufania między uczestnikami, tematami i bramami usług w robotyce oraz innych systemach czasu rzeczywistego.
- [Modbus (TCP i warianty szeregowe)](../network-services-pentesting/pentesting-modbus.md) omawia kody funkcji i dostęp do rejestrów.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) omawia usługę MMS i powiązany ruch GOOSE/SV.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) omawia rozpoznawanie usług i punkty sterowania.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) omawia kody funkcji i semantykę sterowania.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) omawia tożsamość urządzenia i rozpoznawanie CIP.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) omawia DCP, RT i CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) omawia przemysłową usługę wymiany danych.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) obejmuje sieci sterowania automatyką budynkową.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [NIST SP 800-82 Rev. 3 — przewodnik po zabezpieczaniu technologii operacyjnej (OT)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv — obejście uwierzytelniania w sterownikach Danfoss System-Managers SM800 i SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Zespół Claroty Team82 — zamroź sterownik, rozmroź żywność](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners — do podgrzania lodówki nie potrzeba ataku ze strony państwa](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
