# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Nadużycie nadrzędnego sterownika chłodniczego

{{#include ../banners/hacktricks-training.md}}

Informacje o wymaganiach bezpieczeństwa procesowego OT przed aktywną oceną zawiera artykuł [Ocena OT/ICS i bezpieczeństwo](README.md#assessment-priorities).

Sterownik zarządzający systemem chłodniczym koordynuje pracę sprężarek i sterowników witryn chłodniczych, ale sam ich nie chłodzi. Dostęp do jego interfejsu zarządzania może więc dać kontrolę nad wieloma urządzeniami podrzędnymi za pośrednictwem zwykłego rozpowszechniania konfiguracji. Różni się to od zmiany ustawień pojedynczego termostatu lub bezpośredniego sterowania sprężarką.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Logowanie kodem serwisowym wyliczanym na podstawie daty

W przypadku niektórych menedżerów systemowych Danfoss alternatywne logowanie XML akceptuje kod wyliczany na podstawie daty ustawionej w sterowniku zamiast hasła do konta.<sup>[[1]](#references)[[2]](#references)</sup> W modelach SM800 i SC255 Synacktiv prześledził atrybuty `eds_only` i `quantum_only` w funkcjach `xml_load_file` i `check_authorize` aż do funkcji `check_code_of_day`. W poradniku wskazano również, że funkcja `read_date_time` w `xml.cgi` ujawnia datę sterownika bez uwierzytelnienia.<sup>[[1]](#references)</sup> Claroty znalazło odpowiadającą jej ścieżkę `getauth` w modelu AK-SM 800A, ale zredagowało atrybuty wyzwalające; nie należy zakładać, że nazwy atrybutów ze starszych modeli działają na tej platformie.<sup>[[2]](#references)</sup>

Synacktiv opisuje niezależne od uwierzytelnienia zapytanie o datę w następujący sposób:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Kod nie zawiera sekretu właściwego dla danego urządzenia: odtworzenie algorytmu z [oprogramowania układowego](../hardware-physical-access/firmware-analysis/) może pozwolić uzyskać poświadczenie ważne w danym dniu dla urządzeń z tą samą podatną implementacją.<sup>[[1]](#references)[[2]](#references)</sup> Najpierw potwierdź model i wersję oprogramowania układowego. Sama odpowiedź z datą nie dowodzi, że dostępne jest alternatywne logowanie ani że uzyskano sesję.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Masowa konfiguracja i nadużycie grzałek odszraniania

Po uzyskaniu dostępu administracyjnego ustal, które sterowniki urządzeń chłodniczych są przypisane do menedżera systemu oraz czy jego funkcja dystrybucji konfiguracji może aktualizować je jednocześnie. Zmiana wartości zadanej urządzenia chłodniczego zwykle ogrzewa szafę jedynie do temperatury otoczenia. Aby ogrzać ją powyżej temperatury otoczenia, należy sterować elektryczną grzałką odszraniania parownika: odszranianie zatrzymuje chłodzenie i uruchamia grzałkę do chwili zakończenia cyklu przez czujnik lub timer. Zmiana metody odszraniania, harmonogramu, temperatury zakończenia i limitu czasu może sprawić, że grzałka pozostanie włączona. Menedżer może rozprowadzać te zmiany w wielu witrynach i wyciszać powiązane alarmy, przekształcając pojedyncze przejęcie systemu nadrzędnego w zmianę procesu obejmującą cały sklep.<sup>[[3]](#references)</sup>

Jest to zagrożenie dla procesu fizycznego, a nie bezpieczny dowód słuszności koncepcji w działającym systemie. Jeśli są obecne, wyłączniki termiczne mogą ograniczać pracę grzałki, ale jej ciągłe działanie nadal może przegrzać istniejące, osłabione połączenie elektryczne. Konfigurację i jej wpływ sprawdzaj wyłącznie w zatwierdzonym laboratorium lub zgodnie z planem bezpieczeństwa procesowego operatora.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Synacktiv — obejście uwierzytelniania w systemach Danfoss System-Manager SM800 i SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 — Zamroź sterownik, rozmroź jedzenie](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners — Nie potrzebujesz państwa, by podgrzać lodówkę](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
