# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Atak Golden gMSA/dMSA (offline’owe wyprowadzanie haseł zarządzanych kont usług)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Omówienie

Zarządzane konta usług Windows to podmioty domenowe przeznaczone do uruchamiania usług bez konieczności obsługiwania przez administratora hasła o długim okresie ważności:

1. **gMSA** (group Managed Service Account) może być używane przez komputery upoważnione za pośrednictwem `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. **dMSA** (delegated Managed Service Account) wprowadzono w **Windows Server 2025**. Wiąże ono zwykłe uwierzytelnianie z tożsamościami autoryzowanych komputerów i może zastąpić starsze konto usługi w ramach procesu migracji.

Nie należy mylić **Golden dMSA** z **BadSuccessor**. Golden dMSA wymaga przejęcia materiału klucza głównego KDS i wyprowadza klucze zarządzanych kont; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) wykorzystuje natomiast kontrolę nad obiektem dMSA i jego atrybutami migracji.

Kontroler domeny (DC) nie przechowuje niezależnie wygenerowanego hasła w postaci jawnego tekstu dla każdego gMSA. Wyprowadza hasło konta z **klucza głównego KDS**, klucza protokołu Group Key Distribution Protocol (GKDI) indeksowanego czasowo oraz SID konta. Obiekty klucza głównego to obiekty `msKds-ProvRootKey` znajdujące się poniżej `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; wrażliwą wartością jest `msKds-RootKeyData`. `msDS-ManagedPasswordId` **nie jest identyfikatorem GUID**: to binarny identyfikator klucza zawierający GUID klucza głównego KDS, indeksy GKDI `L0`/`L1`/`L2` oraz metadane domeny/lasu. DC stosuje KDF z etykietą `GMSA PASSWORD` i binarnym SID jako kontekstem, a następnie udostępnia `MSDS-MANAGEDPASSWORD_BLOB` wyłącznie podmiotom upoważnionym do pobierania hasła gMSA.<sup>[[2]](#references)</sup>

dMSA zwykle różni się pod względem działania: jego sekret powinien pozostać na DC, a KDC wydaje poświadczenia autoryzowanemu komputerowi. dMSA ponownie wykorzystują jednak bazowe wyprowadzanie haseł KDS/GKDI. Golden dMSA odtwarza ten sekret bezpośrednio, omijając w ten sposób zamierzony przepływ powiązany z komputerem oraz Credential Guard na hoście usługi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Atak Golden gMSA / Golden dMSA

Po wyodrębnieniu klucza głównego KDS atakujący może wyprowadzać hasła dla kont powiązanych z tym kluczem bez odczytywania `msDS-ManagedPassword`. Pozwala to ominąć listę ACL pobierania haseł dla poszczególnych kont i przetrwać zwykłe rotacje haseł zarządzanych, dopóki przejęty klucz główny pozostaje w użyciu. W przypadku gMSA czytelny atrybut `msDS-ManagedPasswordId` zwykle dostarcza dokładny identyfikator klucza. W przypadku dMSA z ograniczeniami ACL Golden dMSA redukuje brakujący identyfikator do zaledwie **1,024 kandydatów**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Wymagania wstępne

* Odpowiedni obiekt klucza głównego KDS, zwykle uzyskany dzięki uprawnieniom Enterprise Admin / Domain Admin w katalogu głównym lasu, uprawnieniom `SYSTEM` na zapisywalnym DC albo z ujawnionej bazy danych lub kopii zapasowej zapisywalnego DC.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* SID konta docelowego, domena DNS, nazwa lasu oraz `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* W przypadku bezpośredniego obliczania gMSA — zakodowany w base64 atrybut `msDS-ManagedPasswordId`; w przypadku Golden dMSA można go zamiast tego odgadnąć.<sup>[[1]](#references)[[2]](#references)</sup>
* Host Windows x64 z .NET Framework 4.7.2 dla [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Faza 1 - Wyodrębnienie klucza głównego KDS

`GoldenDMSA` i [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) eksportują pola obiektu klucza głównego jako blob base64. Bez argumentu domeny narzędzia odpytują katalog główny lasu i wymagają odpowiednich uprzywilejowanych uprawnień dostępu do katalogu.<sup>[[1]](#references)[[2]](#references)</sup> Z argumentem domeny/lasu konto `SYSTEM` na zapisywalnym DC może odpytwać lokalną replikę kontekstu nazewnictwa Configuration tego DC.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Zapisz zarówno GUID klucza głównego, jak i blob klucza głównego w formacie base64. Eksport uli rejestru `SECURITY`/`SYSTEM` sam w sobie nie jest kluczem głównym KDS: autorytatywne dane znajdują się w partycji Configuration usługi AD.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Faza 2 - Wyliczanie obiektów gMSA / dMSA

W przypadku gMSA pobierz `sAMAccountName`, `objectSid` oraz binarną wartość `msDS-ManagedPasswordId`. Ta ostatnia jest zwykle możliwa do odczytania nawet wtedy, gdy podmiot wykonujący zapytanie nie ma uprawnień do pobrania `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

Domyślna ACL dMSA może uniemożliwiać enumerację LDAP użytkownikom z niskimi uprawnieniami. `GoldenDMSA info` może wysyłać zapytania LDAP lub enumerować kandydatów RID i ustalać odpowiadające im SID-y za pomocą `LsaLookupSids` przez `\PIPE\lsarpc`, a następnie odróżniać dMSA od kont komputerów i gMSA.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Faza 3 - Odtwórz lub odgadnij `msDS-ManagedPasswordId`

Identyfikator klucza zawiera `L0Index`, `L1Index` i `L2Index`, a nie znacznik czasu utworzenia konta, po którym następują losowe bity. Semperis ustaliło, że ścieżka generowania hasła nie wykorzystuje kandydującego `L0Index`, a `L1Index` i `L2Index` mogą przyjmować wyłącznie wartości `0..31`. W konsekwencji atakujący znający GUID klucza głównego, domenę, las i SID może skonstruować wszystkie `32 * 32 = 1,024` możliwe identyfikatory.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Wyprowadzanie wartości odbywa się offline, ale zidentyfikowanie aktywnego kandydata zwykle wymaga prób uwierzytelnienia. Może to spowodować serię nieudanych prób wstępnego uwierzytelnienia Kerberos lub walidacji NTLM, zanim zostanie znaleziona prawidłowa wartość klucza. W przypadku kluczy AES Kerberos sól konta zarządzanego używana przez narzędzie to `UPPERCASE.DNS.DOMAIN` + `host` + nazwa UPN konta zapisana małymi literami, bez końcowego `$` (na przykład `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Faza 4 - Obliczenie i użycie hasła

Jeśli znany jest dokładny identyfikator, oblicz 256-bajtowy bufor hasła i przekonwertuj go na dane NTLM/AES. Wartość base64 wyświetlana przez te narzędzia to zakodowany bufor hasła, **a nie** sam `MSDS-MANAGEDPASSWORD_BLOB` z LDAP.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

Wynik NTLM można wykorzystać tam, gdzie akceptowany jest NTLM; klucza AES można użyć do overpass-the-hash / żądań TGT, gdy zarządzane konto obsługuje wyłącznie AES. Daje to uprawnienia, SPN-y, konfigurację delegowania i dostęp do zasobów skompromitowanego zarządzanego konta usługi bez dodawania maszyny atakującego do `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Wyprowadzenie offline z kopii zapasowej bazy danych kontrolera domeny

Informacje o pozyskiwaniu bazy danych znajdziesz w artykule [kradzież poświadczeń Windows](../stealing-credentials/).

Jeśli masz już kopię `ntds.dit` z **zapisywalnego** kontrolera domeny, DSInternals `Get-ADDBServiceAccount` odczytuje obiekty gMSA/dMSA i klucze główne KDS z tej kopii, a następnie wyprowadza skrót NT i klucze Kerberos zarządzanych kont bez zapytań LDAP ani internetowej pętli walidacji kandydatów dMSA.<sup>[[6]](#references)[[7]](#references)</sup> Nie potrzebuje gałęzi `SYSTEM` ani BootKey, ponieważ te dane wejściowe nie są zaszyfrowane w bazie danych.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` wybiera cykl klucza do wyprowadzenia, więc nawet starsza kopia zapasowa może pozwolić uzyskać bieżący lub przyszły klucz **jeśli** zawiera konto i główny klucz KDS, które nadal są używane.<sup>[[6]](#references)[[7]](#references)</sup> Nie jest to sposób na wykorzystanie kopii zapasowej RODC: `msKds-RootKeyData` należy do filtrowanego zestawu atrybutów RODC, a cmdlet nie obsługuje baz danych RODC.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Nadużycie partycji Configuration między domenami

Obiekty głównych kluczy KDS znajdują się w kontekście nazewnictwa Configuration lasu.<sup>[[5]](#references)</sup> Ich materiał kluczowy dociera do zapisywalnych kontrolerów domeny w domenach podrzędnych, ale `msKds-RootKeyData` jest filtrowany z kontrolerów RODC.<sup>[[5]](#references)[[6]](#references)</sup> W rezultacie `SYSTEM` na zapisywalnym kontrolerze domeny podrzędnej może odczytać materiał KDS z domeny głównej lasu z lokalnej repliki, mimo że administratorzy domeny podrzędnej nie mogą bezpośrednio odczytać tego obiektu z kontrolera domeny głównej lasu.<sup>[[5]](#references)</sup> Jeśli atakujący może również odczytać `msDS-ManagedPasswordId` konta gMSA z domeny nadrzędnej, GoldenGMSA może obliczyć hasło tego konta nadrzędnego; filtrowanie SID nie zapobiega temu atakowi kryptograficznemu.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Wykrywanie, powstrzymywanie i odzyskiwanie

* Skonfiguruj SACL dla kontenera **Master Root Keys**, dziedziczoną przez obiekty `msKds-ProvRootKey`, aby rejestrować pomyślne odczyty `msKds-RootKeyData`. Przy włączonym inspekcjonowaniu dostępu do usług katalogowych ekstrakcja online powoduje wygenerowanie zdarzenia Security **4662**; zbadaj podmioty, które nie są oczekiwanymi kontrolerami domeny ani operatorami Tier-0. Inspekcjonuj także zmiany tych SACL i list ACL obiektów kluczy głównych.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Atak z domeny podrzędnej do nadrzędnej odczytuje obiekt KDS z lokalnej repliki przejętego kontrolera domeny podrzędnej, więc domena główna lasu może nie odnotować tego odczytu. W domenie nadrzędnej inspekcjonuj pomyślne odczyty `msDS-ManagedPasswordId` (GUID schematu `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) na obiektach `msDS-GroupManagedServiceAccount` i badaj odczyty wykonywane przez podmioty z innej domeny.<sup>[[5]](#references)</sup>
* Koreluj dostęp do obiektów KDS z nietypowymi logowaniami kont zarządzanych oraz seriami nieudanych prób Kerberos/NTLM dla kont usług zakończonych znakiem `$`. Obliczenia offline wykonane po wcześniejszej kradzieży bazy danych lub kopii zapasowej nie są widoczne dla działającego kontrolera domeny.<sup>[[1]](#references)[[3]](#references)</sup>
* Zwykła rotacja haseł nie wystarczy po ujawnieniu klucza głównego. Obecna procedura odzyskiwania firmy Microsoft tworzy nowy klucz główny KDS, ponownie uruchamia KDS na wszystkich odpowiednich kontrolerach domeny i przenosi konta, których dotyczy problem, do tego klucza. Jeśli zakres lub czas ujawnienia jest nieznany, a oczekiwanie na bezpieczną rotację jest nieakceptowalne, zastąp każde konto gMSA, które używało przejętego klucza; jeśli zakres jest znany, Microsoft opisuje procedurę autorytatywnego przywracania, która wymusza bezpieczną rotację. Przed usunięciem starego klucza sprawdź nowy identyfikator GUID klucza w `msDS-ManagedPasswordId`.<sup>[[4]](#references)</sup>
* Traktuj dostęp do baz danych kontrolerów domeny i kopii zapasowych, replikację partycji Configuration oraz administrowanie kluczami głównymi KDS jako zasoby Tier-0. Zmniejszenie wartości `ManagedPasswordIntervalInDays` ogranicza niektóre okna odzyskiwania, ale nie unieważnia już przejętego klucza głównego.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Narzędzia

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - wyprowadzanie kluczy kont zarządzanych offline z kopii zapasowej bazy danych zapisywalnego kontrolera domeny.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - wyliczanie dMSA/gMSA, generowanie identyfikatorów, walidacja 1 024 kandydatów, obliczanie haseł oraz konwersja NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - wyliczanie gMSA/KDS oraz obliczanie haseł online, offline i między domenami.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) i [`Impacket`](https://github.com/fortra/impacket) - używaj lub weryfikuj wyprowadzone klucze NTLM/AES podczas autoryzowanych testów.



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Golden dMSA - obejście uwierzytelniania dla delegowanych kont usługi zarządzanej](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Ataki na gMSA w Active Directory](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Repozytorium GitHub Semperis/GoldenDMSA](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Jak odzyskać sprawność po ataku Golden gMSA](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [Filtrowanie SID jako granica bezpieczeństwa między domenami? Część 5 - atak Golden gMSA wykorzystujący relację zaufania](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - Wyciskanie ostatniej kropli z plików ntds.dit](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - dokumentacja Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
