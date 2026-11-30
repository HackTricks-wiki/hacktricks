# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>Jądro i rozszerzenia systemowe macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>Jądro XNU

**Jądrem macOS jest XNU**, od „X is Not Unix”. To jądro hybrydowe, które łączy Mach, komponenty BSD i napisany w C++ framework sterowników I/O Kit. Apple publikuje drzewo kodu źródłowego XNU, w tym podsystemy `osfmk`, `bsd` i `iokit`. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Z perspektywy badacza bezpieczeństwa lub dewelopera systemów Unix, **macOS** może wydawać się dość **podobny** do systemu **FreeBSD**, wyposażonego w elegancki interfejs graficzny i zestaw niestandardowych aplikacji. Większość aplikacji opracowanych dla BSD skompiluje się i uruchomi w macOS bez konieczności wprowadzania modyfikacji, ponieważ wszystkie znane użytkownikom Uniksa narzędzia wiersza poleceń są obecne w macOS. Jednak ponieważ jądro XNU zawiera Mach, istnieją istotne różnice między tradycyjnym systemem uniksopodobnym a macOS, a różnice te mogą powodować potencjalne problemy lub zapewniać unikalne możliwości.

Wersje XNU o otwartym kodzie źródłowym są dostępne w oficjalnym repozytorium Apple. <sup>[[1]](#references)</sup>

### Mach

Mach to **mikrojądro** zaprojektowane jako **zgodne z UNIX-em**. Jedną z jego kluczowych zasad projektowych było **ograniczenie** ilości **kodu** działającego w przestrzeni **jądra**, a zamiast tego umożliwienie wykonywania wielu typowych funkcji jądra, takich jak system plików, obsługa sieci i operacje wejścia/wyjścia, **jako zadań na poziomie użytkownika**.

W XNU Mach **odpowiada za wiele krytycznych operacji niskiego poziomu**, które zwykle obsługuje jądro, takich jak planowanie procesora, wielozadaniowość i zarządzanie pamięcią wirtualną.

### BSD

**Jądro** XNU **zawiera** również znaczną ilość kodu wywodzącego się z projektu **FreeBSD**. Kod ten **działa jako część jądra wraz z Machem**, w tej samej przestrzeni adresowej. Kod FreeBSD zawarty w XNU może jednak znacząco różnić się od oryginalnego kodu FreeBSD, ponieważ konieczne były modyfikacje zapewniające jego zgodność z Machem. FreeBSD odpowiada za wiele operacji jądra, w tym:

- Zarządzanie procesami
- Obsługa sygnałów
- Podstawowe mechanizmy bezpieczeństwa, w tym zarządzanie użytkownikami i grupami
- Infrastruktura wywołań systemowych
- Stos TCP/IP i gniazda
- Zapora sieciowa i filtrowanie pakietów

Zrozumienie interakcji między BSD a Machem może być trudne ze względu na ich różne modele koncepcyjne. Na przykład BSD używa procesów jako podstawowej jednostki wykonawczej, podczas gdy Mach działa w oparciu o wątki. Ta rozbieżność jest rozwiązywana w XNU poprzez **powiązanie każdego procesu BSD z zadaniem Mach**, które zawiera dokładnie jeden wątek Mach. Gdy używane jest wywołanie systemowe fork() BSD, kod BSD znajdujący się w jądrze korzysta z funkcji Mach w celu utworzenia zadania i struktury wątku.

Ponadto **Mach i BSD stosują różne modele bezpieczeństwa**. Model Mach opiera się na prawach dostępu do portów, natomiast w BSD uwzględnia się między innymi poświadczenia i własność procesów. Rozbieżności na styku tych modeli umożliwiały w przeszłości lokalne podniesienie uprawnień. Przestrzeń użytkownika komunikuje się z tymi warstwami przez pułapki Mach i wywołania systemowe BSD. Razem tworzą one hybrydową architekturę jądra macOS.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="io-kit---drivers"></span>I/O Kit - Sterowniki

I/O Kit to otwarty, obiektowy framework XNU dla sterowników urządzeń. Tradycyjnie rozszerzenia jądra używały go do dynamicznego ładowania modułowego kodu sterowników do jądra. Współczesne wersje macOS przenoszą coraz więcej obsługiwanych sterowników do rozszerzeń DriverKit w przestrzeni użytkownika. I/O Kit udostępnia także interfejsy klientów przestrzeni użytkownika, przez które procesy komunikują się ze sterownikami. Osobna strona omawia rejestr I/O Kit, model dopasowywania, klientów przestrzeni użytkownika i powierzchnię ataku.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span><span class="translation-source-anchor" id="koprocesory-w-architekturze-macos"></span>Koprocesory i dedykowany sprzęt zabezpieczający

Komputery Mac z Apple silicon lub układem T2 zawierają **Secure Enclave**, który ma własną pamięć Boot ROM i moduł AES. Obsługuje bezpieczne generowanie i przechowywanie kluczy, przetwarzanie biometryczne i hierarchię kluczy używaną w mechanizmach ochrony danych. Platformy Apple wykorzystują również inne koprocesory, aby odciążyć główne rdzenie procesora od zadań wrażliwych na opóźnienia oraz odizolować funkcje krytyczne dla bezpieczeństwa. Ich role i interfejsy różnią się zależnie od modelu i wersji systemu. Szczegóły niskopoziomowe dotyczące firmware i kanałów przekazywania komunikatów zależą od implementacji i wymagają potwierdzenia na konkretnym urządzeniu. <sup>[[2]](#references)</sup>

W analizie bezpieczeństwa trzeba uwzględnić, że powierzchnia ataku macOS wykracza poza zwykłe procesy użytkownika i jądro XNU. Sterowniki, parsery firmware, interfejsy pamięci współdzielonej i klienci I/O Kit lub DriverKit w przestrzeni użytkownika mogą pośredniczyć w dostępie do dedykowanego sprzętu. Przed oceną skutków wykorzystania podatności sprawdź komponent, generację sprzętu i granicę zaufania.

Poniższa tabela zestawia elementy niskopoziomowe do sprawdzenia. Ich znaczenie zależy od modelu Maca. Apple dokumentuje Secure Enclave i sprzętową granicę bezpieczeństwa. Asahi Linux i `m1n1` stanowią źródła dotyczące inżynierii wstecznej urządzeń Apple silicon i komunikacji z ich koprocesorami. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Komponent | Architektura i elementy powierzchni ataku do zweryfikowania na urządzeniu | Możliwe skutki naruszenia bezpieczeństwa |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Dedykowany procesor ARM z własnym mikrojądrem, pamięcią Boot ROM i łańcuchem bezpiecznego rozruchu. Zwykle opisuje się go jako działający w odizolowanym, bezpiecznym środowisku. Wykorzystywane poziomy wyjątków zależą od SoC. Sprawdź aktualizacje firmware SEP, sterowniki macOS obsługujące kanały komunikatów oraz pośredników w przestrzeni użytkownika, takich jak `seputil` i `securityd`. | Ujawnienie długoterminowego materiału kluczowego, obejście zasad biometrii lub osłabienie ochrony FileVault i Apple Pay. |
| **System Management Controller (SMC)** | Zamknięte firmware kontrolera działającego poza zwykłym modelem poziomów wyjątków ARM procesora aplikacyjnego. macOS uzyskuje dostęp do jego usług przez sterowniki platformowe i I/O Kit. Sprawdź zasilanie przez USB-C, sterowanie wentylatorami i baterią, interfejsy czujników oraz mechanizmy aktualizacji firmware. | Obejście ograniczeń termicznych, manipulowanie zasilaniem, fałszowanie danych czujników, odmowa usługi lub utrzymanie dostępu w firmware bądź NVRAM. |
| **Układy zabezpieczające T1/T2** | Oddzielne układy SoC Apple z systemem bridgeOS, własnymi środowiskami wykonawczymi ARM i mechanizmami bezpiecznego rozruchu. Komunikują się z macOS przez kanały urządzeń, opisywane zwykle jako podobne do PCIe lub USB, obsługiwane przez sterowniki I/O Kit. Sprawdź mechanizmy DFU i przywracania, komunikację IPC związaną z `tccd`, potoki multimedialne przechodzące przez most oraz obsługę wejścia. | Osłabienie bezpiecznego rozruchu, ujawnienie kluczy SSD, nadużycie mechanizmów kontroli dostępu do kamery lub mikrofonu albo emulowanie wejścia HID. |
| **Display Coprocessor (DCP)** | Analizy inżynierii wstecznej opisują firmware wyświetlacza działające w izolowanym środowisku ze współdzielonymi buforami deskryptorów, interfejsami usług DCP i ochroną DART IOMMU. Szukaj interfejsów związanych z `DCPAVService` i parserów obrazów firmware. Zweryfikuj SoC przed przypisaniem konkretnego poziomu wyjątków. | Wstawianie dowolnych klatek, ujawnienie zawartości bufora ramki lub odmowa usługi w potoku wyświetlania. |
| **Apple Neural Engine (ANE)** | Klaster dedykowany uczeniu maszynowemu, odrębny od rdzenia ARM ogólnego przeznaczenia. macOS uzyskuje do niego dostęp przez Core ML, usługi kompilacji takie jak `ANECompilerService`, skompilowane modele `.ane`, interfejsy I/O Kit i mechanizmy ładowania firmware. | Ujawnienie modeli lub przetworzonych danych dźwiękowych albo obrazowych, manipulowanie wynikami wnioskowania lub podniesienie uprawnień przez błąd parsera bądź sterownika. |
| **GPU AGX** | Firmware działa na niestandardowych rdzeniach GPU z własnym mechanizmem planowania. Aplikacje działające na poziomie EL0 przekazują polecenia Metal i współdzielone bufory przez interfejsy weryfikowane przez jądro, w tym komponenty sterowników i firmware AGX, takie jak `com.apple.AGXFirmware`. | Ujawnienie pamięci dostępnej przez DMA, ucieczka z piaskownicy za pośrednictwem sterownika GPU lub trwałe naruszenie firmware. |
| **Apple Video Encoder i układy multimedialne** | Analizy oparte na inżynierii wstecznej wskazują, że firmware multimedialne wykonuje się w odizolowanym środowisku podobnym do EL1. Strumienie bitowe kodeków, zestawy parametrów, bufory kontrolowane przez użytkownika, VideoToolbox i rodziny sterowników takie jak `AppleAVE2` to istotne miejsca analizy parserów. | Ujawnienie nieskompresowanych klatek, obejście DRM lub wykonanie kodu z dostępem do modułów DMA. |
| **Image Signal Processor (ISP)** | Bezpieczne firmware przetwarzania obrazu z kamery jest związane z klastrem układów multimedialnych, natomiast sterowniki kamer macOS działają na procesorze aplikacyjnym. Warto sprawdzić warstwy HAL kamer, deskryptory surowych klatek, kolejki konfiguracji ISP, interfejsy I/O Kit i aktualizacje firmware. | Niezauważone przechwycenie surowych klatek, obejście wskaźników prywatności, spreparowane obrazy lub naruszenie sterownika bądź firmware. |
| **Jednostki macierzowe AMX** | Te jednostki, podobne do koprocesorów, są dostępne przez instrukcje specyficzne dla architektury, z których może korzystać wygenerowany kod użytkownika i jądra. Sprawdź wirtualizację stanu AMX przez jądro, przełączanie kontekstu, `thread_set_state` i generowanie kodu w przestrzeni użytkownika. | Wyciek zawartości rejestrów macierzowych między procesami, identyfikacja obciążeń lub podniesienie uprawnień przez uszkodzenie mechanizmu zarządzania stanem jądra. |

Te koprocesory uczestniczą w łańcuchu zaufania platformy. Apple dokumentuje odrębne mechanizmy bezpiecznego rozruchu układu T2 i Secure Enclave, autoryzację aktualizacji podpisanych przez Apple oraz ochronę integralności firmware koprocesorów. Niektóre komponenty poznane dzięki inżynierii wstecznej mogą też używać uwierzytelnianych protokołów komunikacji lub obsługi sterowników. Weryfikuj mechanizmy typu challenge-response na konkretnym sprzęcie i wersji firmware, ponieważ implementacje mogą się różnić. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC - Komunikacja międzyprocesowa

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>Rozszerzenia jądra macOS

macOS jest **bardzo restrykcyjny w kwestii ładowania Kernel Extensions** (.kext), ponieważ kod ten działa z wysokimi uprawnieniami. W rzeczywistości domyślnie jest to praktycznie niemożliwe (chyba że zostanie znaleziony bypass).

Na poniższej stronie można również zobaczyć, jak odzyskać `.kext`, który macOS ładuje wewnątrz swojego **kernelcache**:

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>Rozszerzenia systemowe macOS

macOS oferuje rozszerzenia systemowe i DriverKit, dzięki którym wiele komponentów bezpieczeństwa, komponentów sieciowych i sterowników może działać w przestrzeni użytkownika zamiast w jądrze. Apple zaleca te rozwiązania, gdy zapewniają wymaganą funkcjonalność. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span><span class="translation-source-anchor" id="rapid-security-response-rsr"></span>Cryptexes i RSR (Rapid Security Response)

**Cryptex** (rozszerzenie zapieczętowane kryptograficznie) to zapieczętowany obraz dysku, który umożliwia Apple dostarczanie i montowanie wybranych komponentów systemu oddzielnie od zapieczętowanego woluminu systemowego. Rapid Security Responses korzystały z tego mechanizmu, aby dostarczać ważne poprawki między pełnymi aktualizacjami na wspieranych wersjach systemu. Układ cryptexu, jego integracja z rozruchem i dostępność poprawek zależą od wersji. Zweryfikuj je na konkretnym systemie przed przyjęciem historycznego układu jako punktu odniesienia. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

W dokumentacji systemów operacyjnych Apple obsługujących RSR opisano między innymi takie szczegóły implementacji:

- Frameworki, biblioteki współdzielone i aplikacje, które mogły otrzymać Rapid Security Response, przeniesiono do zoptymalizowanych, kryptograficznie zapieczętowanych obrazów dysku na woluminie Preboot.
- RSR może wprowadzić poprawkę w obrazie cryptexu bez ponownego pieczętowania całego woluminu systemowego.
- Zawartość cryptexu jest inicjowana po jądrze. Pieczęcie systemu plików, pomiary i pamięci podręczne zaufania są reprezentowane w oddzielnym bilecie Image4.
- Podczas pracy zweryfikowaną zawartość cryptexu montuje się lub włącza do przestrzeni nazw systemu operacyjnego, aby aplikacje znajdowały wersje dostarczone przez cryptex. Opisy techniczne rozruchu odnotowują również weryfikację manifestu i głównego skrótu przed udostępnieniem wszystkich usług systemowych.
- Podczas instalacji RSR urządzenie żąda od usługi podpisującej Apple manifestu Image4 dla Cryptex1 powiązanego z urządzeniem. Dotychczasowy bilet rozruchowy procesora aplikacyjnego zostaje zachowany.
- Niektóre poprawione komponenty macOS, na przykład części Safari, mogą zacząć działać po ponownym uruchomieniu aplikacji bez restartu komputera.
- Apple może wycofać wadliwą poprawkę. Użytkownik może również usunąć RSR i zainstalować ją ponownie na wspieranym systemie.
- Opisy techniczne wczesnych wersji RSR nazywają komponent wycofujący **antipatch**. Przywraca on zawartość cryptexu do postaci z bazowej wersji systemu.
- Pakiety RSR są przeważnie mniejsze od pełnych aktualizacji systemu. Historycznie miały mniej restrykcyjne wymagania instalacyjne, na przykład niższy minimalny poziom naładowania baterii. Zasady te mogą się zmienić.


## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Apple Platform Security - Omówienie zabezpieczeń sprzętowych](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - Rozszerzenia systemowe](https://developer.apple.com/documentation/systemextensions)
- [4] [Wsparcie Apple - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Dokumentacja platformy Apple silicon](https://asahilinux.org/docs/)
- [8] [Asahi Linux - Narzędzia `m1n1` do eksperymentów z Apple silicon](https://github.com/AsahiLinux/m1n1)
- [9] [Apple Platform Security - Rapid Security Responses w systemach Apple](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Apple Platform Security - Bezpieczne aktualizacje oprogramowania](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Apple Platform Security - Integralność systemu operacyjnego](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
