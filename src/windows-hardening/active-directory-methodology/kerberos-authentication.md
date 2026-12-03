# <span class="translation-source-anchor" id="kerberos-authentication"></span>Uwierzytelnianie Kerberos

{{#include ../../banners/hacktricks-training.md}}

Opis wymiany na poziomie protokołu, podsumowanej poniżej, znajdziesz w artykule Tarlogic o Kerberos.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>W skrócie dla atakujących
- Kerberos jest domyślnym protokołem uwierzytelniania w AD; większość łańcuchów ataków polegających na przemieszczaniu się w sieci będzie go wykorzystywać.
- Myśl o tym w kategoriach **trzech faz działania operatora**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → hasło/hash/certyfikat służą do uzyskania **TGT**. Na tym etapie mają miejsce **ataki AS-REP roasting**, **over-pass-the-hash / pass-the-key** oraz **PKINIT** .
  - **TGS-REQ / TGS-REP** → użyj TGT, aby uzyskać **bilety usług**. Na tym etapie znaczenie mają **Kerberoasting**, **nadużycia S4U**, **nadużycia delegowania** oraz większość **technik fałszowania biletów** .
  - **AP-REQ / AP-REP** → przedstaw bilet usłudze. Na tym etapie dochodzi do **pass-the-ticket** i przemieszczania się w sieci z wykorzystaniem konkretnych usług.
- Praktyczne ściągi (AS-REP/Kerberoasting, fałszowanie biletów, nadużycia delegowania itp.) znajdziesz tutaj:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Użyj tej strony jako **przeglądu / indeksu „co ostatnio się zmieniło”** , a następnie przejdź do dedykowanych stron o: [Kerberoast](kerberoast.md), [delegowaniu z ograniczeniami opartemu na zasobach](resource-based-constrained-delegation.md), [certyfikatach AD / nadużyciach PKINIT](ad-certificates.md) lub [nadużyciach BadSuccessor / dMSA](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Najnowsze notatki o atakach (2024–2026)
- **Wzmocnienie zabezpieczeń RC4 zmieniło ustawienia domyślne, a nie sam Kerberos** – współczesne wzmacnianie zabezpieczeń kontrolerów domeny koncentruje się na **domyślnie zakładanych typach szyfrowania** dla kont, które **nie** ustawiają jawnie `msDS-SupportedEncryptionTypes`. Po wdrożeniu w 2026 r. na poprawionych kontrolerach domeny te konta coraz częściej domyślnie korzystają wyłącznie z **AES** , więc bezrefleksyjne założenia dotyczące Kerberoast z użyciem `/rc4` częściej okazują się błędne. Jednak **konta usług z jawnie włączonym RC4 nadal są doskonałymi celami ataków słownikowych offline**.<sup>[[1]](#references)</sup>
- **Wymuszanie walidacji PAC ma znaczenie w przypadku sfałszowanych biletów** – wzmocnienie zabezpieczeń podpisów PAC z 2024 r. oznacza, że **nadużycia w stylu golden/diamond/sapphire/extraSID** wymagają bardziej realistycznych danych PAC i właściwego kontekstu podpisywania. Niezałatane domeny lub domeny pozostawione w trybie zgodności/audytu pozostają łatwiejszymi celami.<sup>[[2]](#references)</sup>
- **Uwierzytelnianie Kerberos oparte na certyfikatach zmieniło się dwukrotnie**:
  - **Silne wiązanie certyfikatu** (harmonogram KB5014754) sprawia, że niedbałe mapowania certyfikatów na konta są mniej skuteczne w środowiskach, w których w pełni egzekwuje się te zabezpieczenia.
  - **CVE-2025-26647** wprowadziło dodatkową warstwę zabezpieczeń dla mapowań `altSecurityIdentities` korzystających z identyfikatora klucza podmiotu certyfikatu (Subject Key Identifier). Poziom aktualizacji, stan wymuszania lub audytu oraz konfiguracja jawnych mapowań mają zatem znaczenie przy ocenie pass-the-certificate i powiązanych ścieżek opartych na certyfikatach.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> W przypadku PKINIT, KDC weryfikuje również ścieżkę certyfikatu i sprawdza, czy wystawca jest zaufany za pośrednictwem magazynu NTAuth.<sup>[[8]](#references)</sup>
- **Nadużywanie delegacji między domenami / lasami nadal jest bardzo powszechne** – system Windows obsługuje nowoczesne przepływy **S4U2Self/S4U2Proxy** między obszarami, dlatego zapisywalne atrybuty delegacji w innej domenie nadal są cenne. Przeszkodą jest zwykle wierność narzędzi oraz szczegóły dotyczące zaufania i zasad, a nie obsługa protokołu.
- **Rekurencyjne RBCD w wielu domenach ma znaczenie operacyjne** – w lasach obejmujących co najmniej 3 domeny **S4U2Self/S4U2Proxy** może rekurencyjnie przechodzić przez odwołania do zaufanych domen, a nadużycie **bez SPN** może wymagać końcowego przeskoku **`S4U2Self+U2U`** oraz obsługi biletów zależnej od RC4. Zobacz [delegowanie ograniczone oparte na zasobach](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **W systemie Windows Server 2025 wprowadzono delegowane zarządzane konta usług (dMSA)** oraz mechanizm ich migracji. Jeśli w domenie z 2025 r. widzisz delegowane uprawnienia do jednostek organizacyjnych lub obiektów kont usług, sprawdź dedykowaną [stronę BadSuccessor](acl-persistence-abuse/BadSuccessor.md), zamiast traktować je jak „kolejne gMSA”.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Szybkie kontrole operatora w nowoczesnych domenach

Zanim wybierzesz ścieżkę ataku Kerberos, szybko odpowiedz na cztery pytania:

1. **Które konta nadal obsługują RC4?**
2. **Którzy użytkownicy nie wymagają wstępnego uwierzytelniania?**
3. **Które obiekty umożliwiają nadużycie delegowania?**
4. **Które części domeny są na tyle nowe, że wymuszają najnowsze zabezpieczenia?**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

Praktyczna interpretacja:
- Jeśli **interesujące konta SPN jawnie obsługują RC4**, Kerberoasting pozostaje tani i szybki.
- Jeśli większość kont usług **nie ma jawnej konfiguracji typów szyfrowania**, na zaktualizowanych kontrolerach domeny z 2026 r. należy spodziewać się działania **wyłącznie z AES** i przygotować się na wolniejsze łamanie offline lub wybrać inną ścieżkę.
- Jeśli występuje **RBCD / KCD / delegowanie nieograniczone** , S4U często jest skuteczniejsze niż atak siłowy.
- Jeśli w grę wchodzi **uwierzytelnianie certyfikatem** , pamiętaj, że niepowodzenie ścieżki PKINIT **nie** zawsze oznacza, że certyfikat jest bezużyteczny; w wielu środowiskach ten sam certyfikat nadal działa przy nadużyciu **Schannel/LDAPS** (zobacz [certyfikaty AD / nadużycie PKINIT](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Typowe błędy Kerberos, które zmieniają plan ataku
- **`KDC_ERR_ETYPE_NOTSUPP`** → Konto docelowe / kontroler domeny nie użyje żądanego typu szyfrowania. Przestań ponawiać próby wyłącznie z RC4; podaj **klucze AES** lub zamiast tego zażądaj materiału do roastingu **AES** .
- **`KRB_AP_ERR_MODIFIED`** → Prawdopodobnie masz **nieprawidłowy klucz usługi**, **nieprawidłowy SPN** albo sfałszowany bilet, który nie pasuje do konta usługi faktycznie go odszyfrowującego.
- **`KRB_AP_ERR_SKEW`** → Zegar jest źle ustawiony. Zsynchronizuj go z kontrolerem domeny, zanim zaczniesz diagnozować cokolwiek innego.
- **`KDC_ERR_BADOPTION`** podczas przepływów S4U / delegowania → często oznacza **użytkowników wrażliwych / niepodlegających delegowaniu**, niewłaściwy model delegowania albo próbę użycia **klasycznego KCD** , podczas gdy tylko **RBCD** zaakceptowałoby bilet S4U2Self bez przekazywania.

## <span class="translation-source-anchor" id="references"></span>Źródła
- [1] [Microsoft Learn — wykrywanie i eliminowanie użycia RC4 w Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Pomoc techniczna Microsoft — najnowsze wytyczne dotyczące wzmacniania zabezpieczeń systemu Windows i kluczowe daty](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Jak działa Kerberos? — teoria](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv — Wykorzystywanie RBCD w środowiskach międzydomenowych i międzylasowych: część 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Pomoc techniczna Microsoft — zmiany dotyczące uwierzytelniania opartego na certyfikatach w artykule KB5014754](https://support.microsoft.com/help/5014754)
- [6] [Microsoft — podatność CVE-2025-26647 dotycząca mapowania certyfikatów Kerberos](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn — omówienie delegowanych zarządzanych kont usług](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn — wymagania dotyczące certyfikatów kart inteligentnych i walidacja KDC](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
