# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>Interfejsy API do rozpoznania i analizy zagrożeń

{{#include ../../banners/hacktricks-training.md}}

Usługi te wspierają procesy rozpoznania, oceny reputacji, wykrywania naruszeń lub wzbogacania danych. Ich interfejsy API, limity, ceny i dozwolone zastosowania często się zmieniają; przed wysłaniem identyfikatorów klientów lub danych wrażliwych sprawdź aktualną dokumentację dostawcy i upewnij się, że masz upoważnienie do przeprowadzenia działań. Informacje o sekwencji wykrywania zasobów znajdziesz w [metodyce rozpoznania zewnętrznego](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Projekt Honey Pot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Sprawdź, czy adres IP był powiązany z podejrzaną lub złośliwą aktywnością. Dostęp może wymagać konta lub klucza API.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Sprawdź, czy adres IP, nazwa użytkownika lub adres e-mail były powiązane z automatycznym zakładaniem kont lub inną zgłoszoną aktywnością botów.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Wyszukuj i weryfikuj służbowe adresy e-mail oraz powiązane z domenami wzorce kontaktowe. Sprawdź aktualny plan pod kątem limitów zapytań i dozwolonych zastosowań.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Wyszukuj wskaźniki analizy zagrożeń i aktywność powiązaną z adresami IP oraz domenami.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Wzbogać adres e-mail, domenę lub dane firmy o dostępne informacje biznesowe lub profilowe. Zakres danych, dostęp i ograniczenia dotyczące prywatności zależą od aktualnego produktu i planu.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Ustal, jakie technologie wykryto na stronach internetowych, i uzyskaj dane historyczne lub dotyczące powiązań, jeśli zezwala na to wybrany plan.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Sprawdź, czy adres IP jest powiązany z podejrzaną lub złośliwą aktywnością. Zweryfikuj aktualne plany API i limity.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Wyszukaj klasyfikację FortiGuard i informacje o zagrożeniach dotyczące domen, adresów URL lub adresów IP. Dostępność zależy od usługi.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Sprawdź, czy adres IP znajduje się na liście adresów zgłoszonych w związku ze spamem.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Pobierz ocenę reputacji domeny na podstawie społeczności użytkowników serwisu i innych sygnałów.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Uzyskaj geolokalizację, ASN, informacje o organizacji i powiązane metadane dla adresu IP. Sprawdź bieżący plan i dostępne limity.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Ta platforma udostępnia informacje o DNS i infrastrukturze, takie jak historyczne odpowiedzi DNS, domeny powiązane z adresami IP lub serwerami nazw oraz powiązane rekordy. Historyczne dane DNS mogą ujawnić wcześniejszy adres źródłowy, ale nie pozwalają niezawodnie ominąć CDN i wymagają weryfikacji.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Uzupełnij adres e-mail, domenę lub nazwę firmy o dostępne atrybuty dotyczące tożsamości i działalności. Przetwarzaj dane osobowe zgodnie z wymogami dotyczącymi uprawnień i prywatności.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (migracja z wersji starszej) <sup>[[14]](#references)</sup>

Funkcje PassiveTotal firmy RiskIQ zostały przeniesione do Microsoft Defender Threat Intelligence. Dostęp do produktów, interfejsy API i zachowane funkcje uległy zmianie, dlatego zamiast opierać się na nieaktualnych założeniach dotyczących PassiveTotal, korzystaj z bieżącej dokumentacji Microsoft.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Wyszukuj domeny, adresy IP, adresy e-mail oraz zindeksowane dane historyczne lub wyciekłe, z uwzględnieniem zasad kontroli dostępu usługi.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[Giełda IBM X-Force](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Wyszukuj adresy IP i inne wskaźniki, aby uzyskać dane dotyczące analizy zagrożeń i reputacji.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Wyszukuj adresy IP lub zakresy adresów, aby sprawdzić obserwacje skanowania internetu i typowej aktywności usług. Sprawdź aktualne warunki wersji próbnej i dostępu społecznościowego.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Uzyskaj informacje o skanowaniu internetu i usługach dla adresu IP, hosta lub zapytania wyszukiwania. Dostęp do API zależy od planu konta.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Przeszukuj zbiory danych dotyczące hostów, certyfikatów, domen i usług internetowych; model danych i zakres pokrycia różnią się od Shodana.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Wyszukiwarka zasobników GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Przeszukuj według słów kluczowych indeks dostawcy obejmujący publicznie zaobserwowane obiekty i zasobniki pamięci masowej w chmurze.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Przeszukuj zindeksowane dane z wycieków w poszukiwaniu adresów e-mail, nazw użytkowników, domen i powiązanych rekordów. Korzystaj z usługi wyłącznie za zgodą i unikaj niepotrzebnego ujawniania danych z wycieków.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Przeszukuj zindeksowaną zawartość serwisu Pastebin pod kątem wystąpień adresu e-mail lub innego terminu. Przed integracją sprawdź, czy usługa jest nadal dostępna.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Pobieraj informacje o reputacji i sygnałach ryzyka dotyczących adresu e-mail.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (archiwalny) <sup>[[24]](#references)</sup>

Historycznie reklamował wyszukiwanie wyciekłych danych e-mail i haseł. Traktuj tę usługę jako usługę zewnętrzną wysokiego ryzyka i przed użyciem zweryfikuj jej dostępność, legalność oraz uprawnienia.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (wycofany) <sup>[[25]](#references)</sup>

Oferował dane z internetowych skanów, informacje o ekspozycji oraz dane wywiadowcze o zagrożeniach dotyczące adresów IP i powiązanych zasobów. Jego witryna przekierowuje obecnie do komunikatu o przejściu do Coalition, a API odrzuca żądania, więc należy uznać usługę za niedostępną.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Czy moje dane wyciekły](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Sprawdź, czy adres e-mail lub zweryfikowana domena pojawiają się w znanych wyciekach. Osobna usługa Pwned Passwords sprawdza skróty haseł na podstawie prefiksu; **nie** ujawnia haseł w postaci jawnego tekstu.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Czy padłem ofiarą ataku ransomware?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Sprawdź, czy adres e-mail, numer telefonu, nazwa użytkownika lub domena pojawia się w danych z wycieków ransomware, logach programów wykradających dane lub naruszeniach bezpieczeństwa danych. API wymaga osobistego tokenu dołączonego do płatnego planu, wysyłanego jako `Authorization: Bearer <token>`.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Przeszukuj wpisy dotyczące ransomware i naruszeń bezpieczeństwa danych zebrane z witryn wycieków, wraz ze źródłem i datą wykrycia każdego wpisu. Dostęp do API jest dostępny w planie Professional; token należy umieścić w `Authorization: Bearer <token>` lub w nagłówku `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Pobieraj dane geolokalizacyjne IP, informacje o centrach danych, ASN, proxy/VPN i powiązane pola wzbogacające. Limity zależą od aktualnego planu.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Geolokalizacja IP i wzbogacanie danych zorientowane na OSINT, obejmujące wybrane punkty danych. Sprawdź aktualne warunki dotyczące użytku komercyjnego.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Wyszukaj domenę (rejestratora, daty rejestracji i wygaśnięcia, serwery nazw, adres IP hostingu i kraj) lub adres IP (inne hostowane na nim domeny) oraz sprawdź, czy domena lub adres IP znajduje się na bezpłatnych listach zagrożonych zasobów: domeny phishingowe i domeny złośliwego oprogramowania skierowane do sinkhole'a oraz adresy, które zaatakowały jego sensory honeypot w ciągu ostatnich 48 godzin. Wyszukiwanie w witrynie i API do sprawdzania zagrożonych zasobów nie wymagają konta; dostęp API do wyszukiwania wymaga płatnego planu.


[DNSDumpster](https://dnsdumpster.com/) udostępnia wyniki rozpoznania DNS.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) udostępnia informacje o witrynach, hostingu i infrastrukturze internetowej.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) udostępnia internetowy interfejs do wykrywania subdomen.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Projekt Honey Pot](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [Interfejs API AlienVault OTX](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Sieć zaufania](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Analiza zagrożeń Microsoft Defender](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [Giełda IBM X-Force](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Badania Cornell — protokoły sprawdzania przejętych danych logowania (w tym GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [API Have I Been Pwned](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [Wyszukiwarka subdomen NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [Dokumentacja API NetAPI](https://netapi.com/help/api/)
- [33] [Czy moje dane zostały zaszyfrowane w ramach żądania okupu? API](https://haveibeenransom.com/howapi)
- [34] [Dokumentacja API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
