# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Bezpieczeństwo macOS i eskalacja uprawnień

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Podstawy macOS

Jeśli nie znasz macOS, zacznij od podstaw oraz wymienionych poniżej materiałów dotyczących reagowania na incydenty, analizy złośliwego oprogramowania i poleceń.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- Specjalne **pliki i uprawnienia** macOS:


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- Często spotykani **użytkownicy** macOS


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **Architektura** **jądra**


{{#ref}}
mac-os-architecture/
{{#endref}}

- Często spotykane **usługi i protokoły sieciowe** macOS


{{#ref}}
macos-protocols.md
{{#endref}}

- **macOS o otwartym kodzie źródłowym:** [Apple Open Source](https://opensource.apple.com/) udostępnia łącza do opublikowanych komponentów systemu operacyjnego w [katalogu wydań](https://opensource.apple.com/releases/). Do przeglądania kodu źródłowego używaj łączy GitHub z katalogu zamiast starych adresów URL `/source/...`.<sup>[[6]](#references)</sup>
  - Wybierz znacznik wydania macOS w [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) i przejdź do przypiętego podmodułu komponentu, aby sprawdzić opublikowany kod źródłowy tej wersji — nie zakładaj, że gałąź `main` komponentu odpowiada temu wydaniu.<sup>[[7]](#references)</sup>
  - W przypadku pojedynczych komponentów, takich jak [dyld](https://github.com/apple-oss-distributions/dyld), użyj **znaczników** , aby wybrać wersję i pobrać jej migawkę w formacie **tar.gz** lub **zip** (na przykład [archiwum źródłowe dyld-852.2](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Zobacz także: [architektura jądra XNU](mac-os-architecture/).

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM w macOS

W środowiskach korporacyjnych systemami macOS często zarządza się za pomocą systemu zarządzania urządzeniami mobilnymi (MDM). Z perspektywy atakującego warto więc zrozumieć, jak działa MDM:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS — inspekcja, debugowanie i fuzzing


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Zabezpieczenia macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Powierzchnia ataku

### <span class="translation-source-anchor" id="file-permissions"></span>Uprawnienia do plików

Jeśli **proces działający jako root zapisuje** plik, którym użytkownik może manipulować, użytkownik może to wykorzystać do **eskalacji uprawnień**.\
Może do tego dojść w następujących sytuacjach:

- Używany plik został wcześniej utworzony przez użytkownika (jest jego własnością)
- Użytkownik może zapisywać używany plik dzięki uprawnieniom grupy
- Używany plik znajduje się w katalogu należącym do użytkownika (użytkownik może utworzyć ten plik)
- Używany plik znajduje się w katalogu należącym do roota, ale użytkownik ma do niego dostęp do zapisu dzięki uprawnieniom grupy (użytkownik może utworzyć ten plik)

Możliwość **utworzenia pliku** , który będzie **używany przez roota**, pozwala użytkownikowi **wykorzystać jego zawartość** , a nawet utworzyć **dowiązania symboliczne/twarde** wskazujące na inne miejsce.

W przypadku tego rodzaju luk pamiętaj, aby **sprawdzić podatne instalatory `.pkg`**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Obsługa rozszerzeń plików i schematów URL przez aplikacje

Nieoczekiwane aplikacje zarejestrowane dla rozszerzeń plików lub schematów URL mogą udostępniać użyteczne wektory ataku lub stwarzać okazje do przejęcia obsługi.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Eskalacja uprawnień TCC / SIP w macOS

W systemie macOS **aplikacje i pliki binarne mogą mieć uprawnienia** do uzyskiwania dostępu do folderów lub ustawień, dzięki czemu mają większe uprawnienia niż inne.

Dlatego osoba atakująca, która chce skutecznie skompromitować komputer Mac, musi **eskalować swoje uprawnienia TCC** (lub nawet **obejść SIP**, zależnie od potrzeb).

Uprawnienia te są zwykle przyznawane za pomocą **uprawnień entitlements** podpisu kodu lub dostępu zatwierdzonego przez użytkownika i zapisanego w **bazach danych TCC**. Niektóre uprawnienia mogą być także dziedziczone po procesie nadrzędnym — zależnie od mechanizmu ochrony i łańcucha wykonania.<sup>[[5]](#references)</sup>

Skorzystaj z tych linków, aby dowiedzieć się, jak [**eskalować uprawnienia TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**obejść TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), oraz zrozumieć, w jaki sposób w przeszłości [**omijano SIP**](macos-security-protections/macos-sip.md#sip-bypasses).

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Tradycyjna eskalacja uprawnień w macOS

Z perspektywy zespołu red team eskalacja uprawnień do roota to kolejny ważny cel. Na następnej stronie opisano typowe podejścia:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Zgodność macOS

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Reagowanie na incydenty w systemie OS X: skrypty i analiza](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Sztuka złośliwego oprogramowania na Maca, tom 1 — analiza](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet — polecenia i narzędzia bezpieczeństwa dla macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne — zasoby dotyczące bezpieczeństwa macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 — lokalne bezpieczeństwo macOS: ucieczka z piaskownicy i omijanie TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Oprogramowanie Apple o otwartym kodzie źródłowym — wydania](https://opensource.apple.com/releases/)
- [7] [Oprogramowanie Apple o otwartym kodzie źródłowym — dystrybucja macOS](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Oprogramowanie Apple o otwartym kodzie źródłowym — dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [Dokumentacja GitHub — pobieranie archiwów kodu źródłowego](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
