# <span class="translation-source-anchor" id="macos-keychain"></span>Pęk kluczy macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Główne pęki kluczy

- **Pęk kluczy użytkownika** (`~/Library/Keychains/login.keychain-db`), używany do przechowywania **danych uwierzytelniających specyficznych dla użytkownika** , takich jak hasła do aplikacji i internetu, certyfikaty utworzone przez użytkownika, hasła sieciowe oraz klucze publiczne i prywatne utworzone przez użytkownika.
- **Systemowy pęk kluczy** (`/Library/Keychains/System.keychain`), w którym przechowywane są **systemowe dane uwierzytelniające** , takie jak hasła do sieci Wi-Fi, systemowe certyfikaty główne, systemowe klucze prywatne i hasła do aplikacji systemowych.<sup>[[1]](#references)</sup>
  - Inne składniki, takie jak certyfikaty, można znaleźć w `/System/Library/Keychains/*`
- Pęk kluczy **ochrony danych** przypisany do użytkownika jest widoczny w Dostępie do pęku kluczy jako **Elementy lokalne** lub **iCloud** . Jest oddzielony od `login.keychain-db` i zawiera zarówno elementy dostępne tylko lokalnie, jak i synchronizowane; `security` to przede wszystkim narzędzie do pęków kluczy opartych na plikach, więc krótki wynik `dump-keychain` nie wyklucza, że dane uwierzytelniające znajdują się tutaj.<sup>[[5]](#references)</sup>
- W systemie **iOS** istnieje tylko jeden **pęk kluczy** , znajdujący się w `/private/var/Keychains/`. Ten folder zawiera również bazy danych `TrustStore`, urzędów certyfikacji (`caissuercache`) oraz wpisów OSCP (`ocspache`).
  - Aplikacje mają dostęp w pęku kluczy wyłącznie do swojego obszaru prywatnego, określonego na podstawie identyfikatora aplikacji.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Dostęp do pęku kluczy z hasłami

Skopiowany pęk kluczy **oparty na pliku** nie jest zwykłym tekstem. Odszyfrowanie jego chronionych elementów w trybie offline wymaga hasła do pęku kluczy lub równoważnego materiału kluczowego; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) obsługuje ten format.<sup>[[1]](#references)</sup> Czym innym jest odczyt na żywo w odblokowanej sesji użytkownika, w której mechanizmy kontroli dostępu do elementów mogą zezwolić na odczyt lub wyświetlić monit, nie wymagając ponownego podania hasła logowania. Pęk kluczy ochrony danych wykorzystuje inny model ochrony i grup dostępu.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Zabezpieczenia wpisów pęku kluczy

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>Listy kontroli dostępu w pękach kluczy opartych na plikach

Poniższe reguły ACL `SecAccess` i listy partycji opisują pęki kluczy **oparte na plikach** . Elementy pęku kluczy ochrony danych korzystają natomiast z grup dostępu podpisywania kodu oraz opcjonalnych warunków `SecAccessControl`; nie należy na podstawie zrzutu ACL pęku opartego na pliku wnioskować o ich dostępności.<sup>[[5]](#references)</sup>

Każdy wpis w pęku kluczy opartym na pliku podlega **listom kontroli dostępu (ACL)** , które określają, kto może wykonywać różne działania dotyczące wpisu, w tym:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: umożliwia posiadaczowi uzyskanie sekretu w postaci jawnej.
- **`kSecACLAuthorizationExportWrapped`**: umożliwia posiadaczowi uzyskanie tekstu jawnego zaszyfrowanego innym, podanym hasłem.
- **`kSecACLAuthorizationAny`**: umożliwia posiadaczowi wykonanie dowolnego działania.

ACL-om towarzyszy również **lista zaufanych aplikacji** , które mogą wykonywać te działania bez wyświetlania monitów. Może to być:<sup>[[1]](#references)</sup>

- **N`il`** (autoryzacja nie jest wymagana, **zaufani są wszyscy**)
- **Pusta** lista (**nikt** nie jest zaufany)
- **Lista** określonych **aplikacji**.

Wpis może również zawierać klucz **`kSecACLAuthorizationPartitionID`,** który służy do identyfikacji wartości **teamid, apple** i **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Jeśli określono **teamid** , aplikacja musi mieć **ten sam teamid** , aby **uzyskać dostęp do wartości wpisu** **bez** **monitu**.
- Jeśli określono **apple** , aplikacja musi być **podpisana** przez **Apple**.
- Jeśli wskazano **cdhash** , **aplikacja** musi mieć określoną wartość **cdhash**.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Tworzenie wpisu pęku kluczy opartego na pliku

Podczas tworzenia **nowego** **wpisu** za pomocą **`Keychain Access.app`** obowiązują następujące zasady:<sup>[[1]](#references)</sup>

- Wszystkie aplikacje mogą szyfrować.
- **Żadna aplikacja** nie może eksportować ani odszyfrowywać (bez monitu do użytkownika).
- Wszystkie aplikacje mogą sprawdzać sumę kontrolną integralności.
- Żadna aplikacja nie może zmieniać list ACL.
- Wartość **partitionID** jest ustawiona na **`apple`**.

Gdy **aplikacja tworzy wpis w pęku kluczy**, zasady są nieco inne:<sup>[[1]](#references)</sup>

- Wszystkie aplikacje mogą szyfrować.
- Tylko **aplikacja tworząca wpis** (lub inne jawnie dodane aplikacje) może eksportować ani odszyfrowywać (bez monitu do użytkownika).
- Wszystkie aplikacje mogą sprawdzać sumę kontrolną integralności.
- Żadna aplikacja nie może zmieniać list ACL.
- Wartość **partitionID** jest ustawiona na **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Uzyskiwanie dostępu do pęku kluczy

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S` ustawia listę partycji elementu, natomiast `-k` podaje bieżące hasło pęku kluczy wymagane do wprowadzenia tej zmiany; flaga przyjmująca hasło jest przestarzała.<sup>[[4]](#references)</sup> Pomyślna aktualizacja nie gwarantuje, że późniejszy odczyt odbędzie się bez monitu: zaobserwowany, wyłączony prototyp nadal wyświetlał monit o potwierdzenie, gdy odpytywał element za pośrednictwem `Security.framework`. Zgodny identyfikator partycji to tylko jeden z elementów kontroli ACL i zaufanych aplikacji opisanych powyżej, dlatego sprawdź rzeczywistą ścieżkę odczytu.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>Interfejsy API

> [!TIP]
> Do **przeszukiwania pęku kluczy i zrzucania** sekretów, które **nie wywołuje monitu** , można użyć narzędzia [**LockSmith**](https://github.com/its-a-feature/LockSmith)
>
> Pozostałe punkty końcowe API można znaleźć w kodzie źródłowym [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Wyświetl i pobierz **informacje** o każdym wpisie w pęku kluczy za pomocą **Security Framework** lub sprawdź też otwartoźródłowe narzędzie CLI Apple'a [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Kilka przykładów API:<sup>[[1]](#references)</sup>

- API **`SecItemCopyMatching`** udostępnia informacje o każdym wpisie. Podczas korzystania z niego można ustawić następujące atrybuty:
  - **`kSecReturnData`**: jeśli ma wartość true, API spróbuje odszyfrować dane (ustaw wartość false, aby uniknąć potencjalnych wyskakujących okienek).
  - **`kSecReturnRef`**: pobiera referencję do obiektu klucza, certyfikatu lub tożsamości; elementy będące hasłami nie mają takiej reprezentacji obiektu. Użyj `kSecReturnPersistentRef`, aby wskazać hasło w późniejszym, ukierunkowanym zapytaniu.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: pobiera metadane wpisów
  - **`kSecMatchLimit`**: określa liczbę zwracanych wyników
  - **`kSecClass`**: określa rodzaj wpisu pęku kluczy

Pobieranie **list kontroli dostępu (ACL)** każdego wpisu:<sup>[[1]](#references)</sup>

- Za pomocą API **`SecAccessCopyACLList`** można pobrać **listę ACL elementu pęku kluczy**. Zwraca ono listę list ACL (takich jak `kSecACLAuthorizationExportClear` i inne wspomniane wcześniej), z których każda zawiera:<sup>[[1]](#references)[[2]](#references)</sup>
  - Opis
  - **Lista zaufanych aplikacji**. Mogą to być:
    - Aplikacja: /Applications/Slack.app
    - Plik binarny: /usr/libexec/airportd
    - Grupa: group://AirPort

Eksportowanie danych:<sup>[[1]](#references)</sup>

- API **`SecKeychainItemCopyContent`** pobiera tekst jawny
- API **`SecItemExport`** eksportuje klucze i certyfikaty, ale aby wyeksportować zaszyfrowaną zawartość, może być konieczne ustawienie haseł

Oto **wymagania** , które trzeba spełnić, aby **wyeksportować sekret bez wyświetlania monitu**:<sup>[[1]](#references)</sup>

- Jeśli na liście znajduje się **co najmniej jedna zaufana aplikacja** :
  - Wymagane są odpowiednie **uprawnienia** (**`Nil`** albo **przynależność** do listy dozwolonych aplikacji uprawnionych do dostępu do informacji o sekrecie).
  - Podpis kodu musi odpowiadać wartości **PartitionID**
  - Podpis kodu musi być zgodny z podpisem jednej **zaufanej aplikacji** (lub aplikacja musi należeć do właściwej grupy KeychainAccessGroup)
- Jeśli **wszystkie aplikacje są zaufane**:
  - Potrzebne są odpowiednie **uprawnienia**
  - Podpis kodu musi odpowiadać wartości **PartitionID**
    - Jeśli nie ma **PartitionID**, nie jest to potrzebne

> [!CAUTION]
> Zatem jeśli **na liście znajduje się 1 aplikacja**, musisz **wstrzyknąć kod do tej aplikacji**.
>
> Jeśli w **partitionID** wskazano **apple** , możesz uzyskać dostęp za pomocą **`osascript`** , więc zadziała każda aplikacja, która ufa wszystkim aplikacjom z wartością apple w partitionID. Do tego celu można też użyć **`Python`** .

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Dwa dodatkowe atrybuty

- **Invisible**: To flaga logiczna służąca do **ukrycia** wpisu w aplikacji pęku kluczy **UI** <sup>[[1]](#references)</sup>
- **General**: Służy do przechowywania **metadanych** (czyli NIE JEST SZYFROWANE)<sup>[[1]](#references)</sup>
  - Firma Microsoft przechowywała w postaci zwykłego tekstu wszystkie tokeny odświeżania używane do uzyskiwania dostępu do wrażliwego punktu końcowego.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Pęk kluczy ochrony danych: wyliczanie, a następnie wyszukanie jednego elementu

Uruchom `SecItemCopyMatching` z poziomu **podpisanej aplikacji działającej w kontekście logowania użytkownika docelowego** , używając `kSecUseDataProtectionKeychain: true`; nie zakładaj, że `security dump-keychain` ani domyślne zapytanie SecItem przeszukały ten magazyn. Wywołujący widzi wyłącznie autoryzowane dla niego grupy dostępu.<sup>[[5]](#references)</sup>

Jeśli testowany kod działa wewnątrz innego procesu, dostęp do pęku kluczy ochrony danych podlega uprawnieniom pliku wykonywalnego hosta. Sprawdź rzeczywiste uprawnienia podpisanej aplikacji za pomocą `codesign -d --entitlements - /path/to/Target.app` i zapoznaj się z [uprawnieniami podpisu kodu w macOS](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md), aby przeprowadzić powiązane kontrole.<sup>[[7]](#references)</sup>

Najpierw zażądaj **tylko atrybutów** dla jednej klasy elementów. `kSecAttrSynchronizableAny` uwzględnia zarówno elementy lokalne, jak i synchronizowane z iCloud; pominięcie tego parametru wyklucza elementy synchronizowane.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` pozwala uniknąć wyświetlania interfejsu uwierzytelniania podczas szerokiego wyliczania, ale kosztem pominięcia chronionych elementów.<sup>[[9]](#references)</sup> W razie potrzeby powtórz operację z użyciem `kSecClassInternetPassword`.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

Aby odczytać dozwoloną tajną wartość, utwórz **nowe**, wąsko ukierunkowane zapytanie dotyczące wybranego elementu (na przykład klasy, usługi i konta), ustaw `kSecReturnData: true` oraz `kSecMatchLimit: kSecMatchLimitOne` i oczekuj uwierzytelnienia dla danego elementu albo błędu. **Nie** łącz `kSecReturnData` z `kSecMatchLimitAll` w przypadku elementów zawierających hasła.<sup>[[10]](#references)</sup> Wynik `errSecItemNotFound` może również wskazywać na niewłaściwy magazyn, filtr synchronizacji, lub brak uprawnienia do grupy dostępu, a nie na brak poświadczenia.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [#OBTS v5.0: „Lock Picking the macOS Keychain” — Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple Developer — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist — nowa wersja złodzieja danych MacSync na macOS atakuje entuzjastów kryptowalut i programistów](https://securelist.com/macsync-new-version/121383/)
- [4] [Lustro strony podręcznika Apple security(1)](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Interfejsy API pęku kluczy na Macu i ich implementacje](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Fora Apple Developer — SecItem: podstawy](https://developer.apple.com/forums/thread/724023)
- [7] [Fora Apple Developer — SecItem: pułapki i najlepsze praktyki](https://developer.apple.com/forums/thread/724013)
- [8] [Apple Developer — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — uzyskiwanie dostępu do elementów pęku kluczy za pomocą Face ID lub Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple Developer — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
