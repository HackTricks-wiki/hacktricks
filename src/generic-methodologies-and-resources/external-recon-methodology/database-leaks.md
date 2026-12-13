# <span class="translation-source-anchor" id="database-leaks"></span>Wycieki baz danych

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Wyszukiwarki wycieków danych

Informacje o dostępie przez API i zastrzeżeniach dotyczących poszczególnych usług podczas wyszukiwania danych o wyciekach lub reputacji znajdziesz w [katalogu interfejsów API do rozpoznania i analizy zagrożeń](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) — wyszukuj adresy IP i CIDR oraz sprawdzaj aktywność skanerów według tagów, CVE i metadanych.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) — wyszukuj ujawnione dane według nazw użytkowników, adresów e-mail, adresów IP i innych kryteriów; dostępne są również monitoring i API.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) — sprawdź, czy adres e-mail występuje w znanych wyciekach danych lub wklejonych wpisach; dostępne są również powiadomienia i API.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) — wyszukuj zgłoszone dane oszustów według zdjęcia profilowego, adresu e-mail, nazwy użytkownika, numeru telefonu, adresu kryptowaluty lub witryny.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) — przeszukuj indeksowane źródła według kryteriów takich jak adresy e-mail, domeny, adresy URL, adresy IP i CIDR.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) — sprawdź, czy firmowy adres e-mail lub domena są powiązane z ujawnionymi danymi logowania, tożsamościami zainfekowanymi przez infostealery i skradzionymi plikami cookie sesji.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) — wyszukuj wycieki baz danych według domen, nazw, adresów e-mail, identyfikatorów, numerów telefonów, adresów IP, adresów URL lub skrótów.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) — sprawdź, czy Twój adres e-mail lub nazwa użytkownika zostały przejęte.
- [LeakCheck](https://leakcheck.io/) — wyszukuj ujawnione dane dotyczące adresów e-mail, nazw użytkowników, numerów telefonów, skrótów lub domen i monitoruj nowe wpisy.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) — znajdź adresy e-mail powiązane z daną firmą.
- [Library of Leaks](https://search.libraryofleaks.org/) — przeszukuj publiczne dokumenty, firmy i osoby, w tym zbiory danych z wycieków.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) — wyszukuj ujawnione dane logowania według adresu e-mail, domeny lub ciągu znaków i monitoruj nowe przypadki ujawnienia.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) — przeszukuj logi infostealerów pochodzące z zainfekowanych urządzeń i monitoruj nowe dane.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) — przeszukuj bazy danych o wyciekach i monitoruj ujawnione dane logowania.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) — wyszukiwarka wycieków baz danych oparta na społeczności.
- [Leaked.domains](https://leaked.domains/) — wyszukuj ujawnione dane logowania i powiązane rekordy według domeny, adresu e-mail, nazwy użytkownika, hasła, adresu IP i innych kryteriów.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) — monitoruj aktywność w dark webie, wycieki danych logowania, dane infostealerów i wzmianki o markach.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) — platforma do wyszukiwania i monitorowania zrzutów z Pastebin.
- [Have I Been Ransomed?](https://haveibeenransom.com/) — sprawdź, czy adres e-mail, numer telefonu, nazwa użytkownika lub domena występują w danych z wycieków ransomware, logach infostealerów lub bazach danych po wyciekach; dostępne jest również API.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) — przeszukuj wpisy dotyczące ransomware i wycieków danych zebrane z witryn wycieków; przy każdym wpisie podano źródło i datę wykrycia. Dostępne jest również API.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Narzędzia do wyszukiwania wycieków danych

- [Leaker](https://github.com/vflame6/leaker) — pasywne narzędzie CLI do wyszukiwania wycieków, które przeszukuje wiele źródeł online na podstawie adresu e-mail, nazwy użytkownika, domeny, słowa kluczowego lub numeru telefonu.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Korzystanie z wizualizatora GreyNoise](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Czy moje dane wyciekły?](https://haveibeenpwned.com/)
- [4] [Globalna baza oszustów — ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Sprawdź, czy Twoje dane zostały ujawnione — SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Wyszukiwarka wycieków danych — LeakCheck](https://leakcheck.io/)
- [9] [Biblioteka wycieków](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup — wyszukiwarka wycieków danych](https://leak-lookup.com/)
- [13] [Leaked.Domains — wyszukiwanie uniwersalne](https://leaked.domains/)
- [14] [WhiteIntel — platforma analityki i monitorowania dark webu](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Czy padłem ofiarą ransomware? API](https://haveibeenransom.com/howapi)
- [17] [Dokumentacja API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
