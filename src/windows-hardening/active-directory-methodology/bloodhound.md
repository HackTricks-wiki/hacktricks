# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound i inne narzędzia do enumeracji Active Directory

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> UWAGA: Ta strona zawiera zestawienie najbardziej przydatnych narzędzi do **enumeracji** i **wizualizacji** relacji w Active Directory. Informacje o zbieraniu danych za pośrednictwem ukrytego kanału **Active Directory Web Services (ADWS)** znajdziesz w powyższym odnośniku.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) to zaawansowana **przeglądarka i edytor AD**, która umożliwia:

* przeglądanie drzewa katalogu w GUI
* edytowanie atrybutów obiektów i deskryptorów zabezpieczeń
* tworzenie i porównywanie migawek na potrzeby analizy offline

### <span class="translation-source-anchor" id="quick-usage"></span>Szybkie użycie

1. Uruchom narzędzie i połącz się z `dc01.corp.local` przy użyciu dowolnych poświadczeń domenowych.
2. Utwórz migawkę offline, wybierając `File ➜ Create Snapshot`.
3. Porównaj dwie migawki, wybierając `File ➜ Compare`, aby wykryć zmiany uprawnień.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) wyodrębnia dużą liczbę artefaktów z domeny (ACL, GPO, relacje zaufania, szablony CA …) i tworzy **raport w Excelu**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-wizualizacja-grafu"></span><span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (wizualizacja grafowa)

[BloodHound](https://github.com/SpecterOps/BloodHound) wykorzystuje teorię grafów, aby ujawniać ukryte relacje uprawnień w lokalnym AD, Entra ID oraz wszelkich dodatkowych danych dotyczących powierzchni ataku, które wczytasz za pomocą OpenGraph.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Wdrożenie (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Kolektory

* `SharpHound.exe` / `Invoke-BloodHound` – wariant natywny lub PowerShell
* `RustHound-CE` – wieloplatformowy kolektor CE dla systemów Linux, macOS i Windows
* `NetExec --bloodhound` – szybkie zbieranie danych z systemu Linux za pomocą LDAP
* `AzureHound` – enumeracja Entra ID
* **SoaPy + BOFHound** – zbieranie danych przez ADWS (zobacz link u góry)

> BloodHound CE `v8+` zmienił format danych wyjściowych kolektora po wprowadzeniu OpenGraph. Po aktualizacji ze starszej wersji BloodHound lub starszej instalacji CE ponownie uruchom wykrywanie przy użyciu aktualnych kolektorów przed zaimportowaniem danych.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Typowe tryby SharpHound

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Kolektory generują plik JSON, który jest wczytywany za pomocą GUI BloodHound.

#### <span class="translation-source-anchor" id="sharphound-z-hosta-windows-nieprzyłączonego-do-domeny"></span><span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound z hosta Windows nienależącego do domeny

Jeśli maszyna wirtualna operatora nie jest przyłączona do domeny docelowej, ustaw DNS na kontroler domeny (DC), uruchom powłokę działającą **wyłącznie w trybie sieciowym**, sprawdź, czy widzisz udziały `SYSVOL`/`NETLOGON` na kontrolerze domeny, a następnie przeprowadź zbieranie danych z domeny zdalnej:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Jest to przydatne w przypadku tymczasowych jump boxów lub stacji roboczych operatora, które nie powinny być dołączone do domeny.

#### <span class="translation-source-anchor" id="zbieranie-danych-między-platformami-z-systemów-linuxmacos"></span><span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Zbieranie danych międzyplatformowe z Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` to dobry domyślny wybór, gdy chcesz uzyskać dane wyjściowe zgodne z CE z hosta innego niż Windows.<sup>[[2]](#references)</sup> `NetExec` jest wygodny, gdy już używasz go do weryfikacji LDAP lub password sprayingu i chcesz szybko zaimportować graf. W przypadku zbiorów danych niezwiązanych z AD funkcjonalność BloodHound OpenGraph można rozszerzyć o kolektory, takie jak [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-priorytetyzacja-ścieżek-opengraph"></span><span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (priorytetyzacja ścieżek w OpenGraph)

[ADPathFinder](https://github.com/NetSPI/AD-PathFinder) działa w oparciu o BloodHound CE/OpenGraph, gdy graf jest zbyt duży, by ręcznie przechodzić po nim dalej. Zamiast pytać wyłącznie, czy jeden podmiot zabezpieczeń może dotrzeć do jednego celu, oblicza najkrótsze ścieżki od wielu użytkowników i komputerów o niskich uprawnieniach do obiektów o wysokiej wartości, grupuje ścieżki wykorzystujące te same krawędzie i wskazuje wspólny wąski gardło, które należy naprawić w pierwszej kolejności.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Po zaimportowaniu danych `MSSQLHound` i `ConfigManBearPig` jedno ustalenie może łączyć [AD CS](ad-certificates.md), [nadużycia AD przez MSSQL](abusing-ad-mssql.md) i [ścieżki ataku SCCM](sccm-management-point-relay-sql-policy-secrets.md), zamiast pozostawiać je jako oddzielne tropy.<sup>[[4]](#references)</sup> Przykładowa wspólna ścieżka:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Śledź **efektywny kontekst zabezpieczeń** na każdej krawędzi. Ścieżka staje się krytyczna dla domeny, gdy tylko jedna z przejściowych operacji zostanie wykonana w kontekście uprzywilejowanej tożsamości domenowej — nawet jeśli rozpoczęła się od zwykłego użytkownika.
- Zgrupowane ustalenia idealnie nadają się do **usuwania wąskich gardeł**: odebranie jednego uprawnienia do impersonacji SQL, zaufania do połączonego serwera, ścieżki nadużycia szablonu certyfikatu lub przypisania SCCM może jednocześnie wyeliminować wiele najkrótszych ścieżek.
- Nadaj ponownie priorytet ustaleniom o „średnim” poziomie ważności, uwzględniając **kontekst grafu**. Wyłączone podpisywanie SMB, narażenie WebClient, błędy konfiguracji delegowania lub serwery SQL podatne na przekaźnik NTLM zasługują na wyższy priorytet, gdy przejęty węzeł ma dalsze ścieżki do administratorów domeny, kontrolerów domeny, CA lub serwerów lokacji SCCM.
- Jeśli masz również dane wyjściowe `NTDS.dit` oraz plik potfile hashcat, `--pwd` koreluje złamane hasła z właściwościami BloodHound, dzięki czemu możesz szybko odróżnić zwykłe ponowne użycie haseł od złamanych poświadczeń należących do kont uprzywilejowanych, podatnych na Kerberoasting, podatnych na ataki AS-REP Roasting lub istotnych dla dalszych ścieżek.

### <span class="translation-source-anchor" id="zbieranie-uprawnień-i-praw-logowania"></span><span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Zbieranie informacji o uprawnieniach i prawach logowania

Uprawnienia **tokenów** systemu Windows (np. `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) mogą omijać kontrole DACL, dlatego mapowanie ich w całej domenie ujawnia lokalne ścieżki LPE, których nie widać w grafach opartych wyłącznie na ACL. **Prawa logowania** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` oraz ich odpowiedniki `SeDeny*`) są egzekwowane przez LSA, zanim token w ogóle powstanie, a odmowy mają pierwszeństwo, więc w istotny sposób ograniczają ruch boczny (logowanie przez RDP/SMB, zaplanowane zadanie lub usługę).<sup>[[3]](#references)</sup>

**Uruchamiaj kolektory z podwyższonymi uprawnieniami**, gdy to możliwe: UAC tworzy przefiltrowany token dla administratorów interaktywnych (za pomocą `NtFilterToken`), usuwając wrażliwe uprawnienia i oznaczając identyfikatory SID administratorów jako tylko do odmowy. Jeśli wyliczasz uprawnienia z niepodwyższonej powłoki, wartościowe uprawnienia pozostaną niewidoczne, a BloodHound nie zaimportuje krawędzi.<sup>[[3]](#references)</sup>

Obecnie istnieją dwie uzupełniające się strategie zbierania danych przez SharpHound:<sup>[[3]](#references)</sup>

- **Analiza GPO/SYSVOL (dyskretny sposób, niskie uprawnienia):**
  1. Wylicz GPO przez LDAP (`(objectCategory=groupPolicyContainer)`) i odczytaj każdy atrybut `gPCFileSysPath`.
  2. Pobierz z SYSVOL plik `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` i przeanalizuj sekcję `[Privilege Rights]`, która mapuje nazwy uprawnień/praw logowania na identyfikatory SID.
  3. Rozwiąż powiązania GPO za pomocą `gPLink` na jednostkach organizacyjnych, witrynach i domenach, wylistuj komputery w powiązanych kontenerach i przypisz im te prawa.
  4. Zaleta: działa przy użyciu zwykłego konta użytkownika i jest dyskretna; wada: wykrywa tylko prawa wdrożone za pomocą GPO (lokalne modyfikacje zostaną pominięte).

- **Wyliczanie przez LSA RPC (głośne, dokładne):**
  - Z kontekstu z uprawnieniami administratora lokalnego na celu otwórz lokalne zasady zabezpieczeń i wywołaj `LsaEnumerateAccountsWithUserRight` dla każdego uprawnienia/prawa logowania, aby wyliczyć przypisane podmioty zabezpieczeń przez RPC.
  - Zaleta: obejmuje prawa ustawione lokalnie lub poza GPO; wada: generuje głośny ruch sieciowy i wymaga uprawnień administratora na każdym hoście.

**Przykładowa ścieżka nadużycia ujawniona przez te krawędzie:** `CanRDP` ➜ host, na którym użytkownik ma również `SeBackupPrivilege` ➜ uruchom podwyższoną powłokę, aby uniknąć przefiltrowanych tokenów ➜ użyj semantyki kopii zapasowej, by odczytać gałęzie rejestru `SAM` i `SYSTEM` mimo restrykcyjnych list DACL ➜ wyeksportuj je i uruchom `secretsdump.py` w trybie offline, aby odzyskać lokalny skrót NT administratora i wykorzystać go do ruchu bocznego/podniesienia uprawnień.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="ustalanie-priorytetów-kerberoasting-z-bloodhound"></span><span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Nadawanie priorytetów Kerberoastingowi za pomocą BloodHound

Używaj kontekstu grafu, aby precyzyjnie ukierunkować Kerberoasting:

1. Przeprowadź jednokrotne zbieranie danych za pomocą kolektora zgodnego z ADWS i pracuj w trybie offline:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Zaimportuj plik ZIP, oznacz przejęty podmiot jako przejęty i uruchom wbudowane zapytania (*Kerberoastable Users*, *Shortest Paths to Domain Admins*), aby znaleźć konta SPN z uprawnieniami administratora/infrastruktury.
3. Ustal priorytety SPN na podstawie skali potencjalnych skutków; przed łamaniem haseł sprawdź `pwdLastSet`, `lastLogon` i dozwolone typy szyfrowania.
4. Zażądaj tylko wybranych biletów, złam je offline, a następnie ponownie odpytaj BloodHound, korzystając z nowych uprawnień:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) wylicza **Obiekty zasad grupy** i wskazuje błędne konfiguracje.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) przeprowadza **kontrolę kondycji** Active Directory i generuje raport HTML z punktacją ryzyka.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="odnośniki"></span><span class="translation-source-anchor" id="references"></span>Źródła

- [1] [BloodHound Community Edition v8 debiutuje z OpenGraph: ścieżki ataków na tożsamość wykraczające poza Active Directory i Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Poza ACL: mapowanie ścieżek eskalacji uprawnień w systemie Windows za pomocą BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: mapowanie ścieżek ataków OpenGraph w BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
