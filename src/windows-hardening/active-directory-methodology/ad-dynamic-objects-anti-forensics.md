# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>Obiekty dynamiczne AD (dynamicObject) — antyforensyka

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Mechanizmy i podstawy wykrywania

- Każdy obiekt utworzony przy użyciu klasy pomocniczej **`dynamicObject`** otrzymuje atrybuty **`entryTTL`** (odliczanie w sekundach) oraz **`msDS-Entry-Time-To-Die`** (bezwzględny czas wygaśnięcia). Gdy wartość `entryTTL` osiągnie 0 **i obiekt nie ma obiektów potomnych**, Garbage Collector usuwa go bez tworzenia tombstone ani umieszczania w Koszu, zacierając informacje o twórcy i znacznikach czasu oraz uniemożliwiając odzyskanie.<sup>[[4]](#references)</sup>
- **`entryTTL` jest atrybutem operacyjnym/konstruowanym**: należy jawnie uwzględnić go w zapytaniach LDAP. TTL można odświeżyć, aktualizując `entryTTL` przed jego wygaśnięciem albo za pomocą OID odświeżania TTL LDAP **`1.3.6.1.4.1.1466.101.119.1`**.
- Minimalny i domyślny TTL to wartości AVA obowiązujące w całym lesie, zapisane w **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` i `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft podaje **86400s** jako domyślny TTL, a **900s** jako domyślny minimalny prawidłowy TTL; zakres schematu `entryTTL` wynosi **1–31557600s** (od jednej sekundy do jednego roku).<sup>[[3]](#references)</sup> Obiekty dynamiczne są **nieobsługiwane w partycjach Configuration/Schema**.
- **Nie można przekonwertować obiektu statycznego na dynamiczny** , a po wygaśnięciu nie następuje faza tombstone. Zespoły reagowania na incydenty nie mogą polegać na mechanizmach obsługi usuniętych obiektów ani Koszu; muszą przechwycić obiekt i jego metadane, zanim Garbage Collector go usunie.
- Odświeżanie jest **zależne od repliki**: jeśli TTL zostanie odnowiony tuż przed wygaśnięciem, inna zapisywalna replika lub Garbage Collector nadal może lokalnie usunąć obiekt, zanim odświeżenie zostanie zreplikowane. Dlatego bardzo krótkie wartości TTL sprawdzają się najlepiej, gdy atakujący wie, który kontroler domeny (DC) obsłuży nadużycie, natomiast obrońcy powinni podczas wstępnej analizy sprawdzić **wszystkie konteksty nazewnictwa i repliki** .
- Na kontrolerach domeny działających krótko (<24h) usunięcie może opóźnić się o kilka minut, pozostawiając wąskie okno na odpytywanie i tworzenie kopii zapasowych atrybutów. Wykrywaj to, **generując alerty o nowych obiektach z atrybutami `entryTTL`/`msDS-Entry-Time-To-Die`** i korelując je z osieroconymi identyfikatorami SID lub uszkodzonymi łączami.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Przypadki brzegowe dotyczące wykresu wygaśnięcia i czyszczenia odwołań

- Każdy obiekt potomny obiektu dynamicznego również musi być dynamiczny. Wygasły obiekt nadrzędny typu dynamicznego jest usuwany przez Garbage Collector dopiero wtedy, gdy stanie się liściem; jeśli obiekt potomny ma późniejszą wartość `msDS-Entry-Time-To-Die`, kontroler domeny przesuwa wygaśnięcie obiektu nadrzędnego poza najpóźniejszy termin wygaśnięcia obiektów potomnych. W efekcie zapisywalne poddrzewo dynamiczne może **utrzymać lub wydłużyć życie obiektu nadrzędnego, który wydaje się bliski usunięcia**: wylicz całe poddrzewo i nie traktuj zaobserwowanej wartości `entryTTL` obiektu nadrzędnego jako terminu jego usunięcia.<sup>[[4]](#references)</sup>
- Czyszczenie po wygaśnięciu jest **świadome łączy schematu**. Repliki usuwają wartości atrybutów łączonych, które wskazują na usunięty obiekt dynamiczny, ale zachowują wartości niełączone. Należy oczekiwać, że zwykłe członkostwo w łączach bezpośrednich i zwrotnych zostanie wyczyszczone, natomiast odwołania w postaci liczb całkowitych, identyfikatorów SID lub ciągów tekstowych — takie jak `primaryGroupID`, identyfikatory SID osadzone w `nTSecurityDescriptor` czy tekst `gPLink` — mogą pozostać jako ślady kryminalistyczne.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Szybkie wyliczanie i analiza na żywo

- Odpytaj **wszystkie wartości `namingContexts` z RootDSE**, a nie tylko kontekst nazewnictwa domeny. Nadużycia obiektów dynamicznych mogą występować w **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) lub w partycjach aplikacji.
- Gdy obiekt nadal istnieje, natychmiast zrzutuj **metadane replikacji** oraz wszelkie powiązane atrybuty i listy ACL. Po wygaśnięciu mogą pozostać tylko **uszkodzone wartości `gPLink`, osierocone identyfikatory SID lub buforowane odpowiedzi DNS**.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Obejście MAQ za pomocą samousuwających się komputerów

- Domyślna wartość **`ms-DS-MachineAccountQuota` = 10** pozwala każdemu uwierzytelnionemu użytkownikowi tworzyć konta komputerów. Dodaj `dynamicObject` podczas tworzenia, aby komputer sam się usunął, **zwalniając miejsce w limicie** i jednocześnie zacierając ślady.
- Modyfikacja Powermad wewnątrz `New-MachineAccount` (lista objectClass):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- Jeśli żądany TTL jest **niższy niż `DynamicObjectMinTTL`**, należy spodziewać się korekty po stronie serwera lub odrzucenia żądania, zależnie od ścieżki tworzenia; w wielu domenach efektywny dolny limit wynosi **900s** , a wartością zapasową/dom yślną pozostaje **86400s**. ADUC może ukrywać `entryTTL`, ale zapytania LDP/LDAP go ujawniają.
- Dopóki obiekt istnieje, obrońcy mogą nadal ustalić nieuprzywilejowanego twórcę na podstawie **`msDS-CreatorSID`** w obiekcie komputera. Gdy wygaśnie obiekt komputera dynamicznego, wraz z nim znika możliwość przypisania go twórcy.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Ukryte członkostwo w grupie podstawowej

- Utwórz **dynamiczną grupę zabezpieczeń**, a następnie ustaw wartość **`primaryGroupID`** użytkownika na RID tej grupy, aby uzyskać efektywne członkostwo, które **nie jest widoczne w `memberOf`** , ale jest uwzględniane w tokenach Kerberos/dostępu.<sup>[[1]](#references)</sup>
- Wygaśnięcie TTL **usuwa grupę pomimo ochrony przed usunięciem grupy podstawowej**, pozostawiając użytkownika z nieprawidłową wartością `primaryGroupID` wskazującą nieistniejący RID i bez obiektu w koszu, który pozwoliłby zbadać, jak nadano uprawnienie.
- Raportowanie zależy od używanego narzędzia: **`Get-ADGroupMember` / `net group`** zazwyczaj uwzględniają członkostwo wynikające z grupy podstawowej, natomiast **`memberOf`** i **`Get-ADGroup -Properties member`** — nie. Więcej informacji o technikach wykorzystujących `primaryGroupID` znajdziesz na [tej stronie o nadużyciach DCShadow i PGID](dcshadow.md).
- W przypadku celów **niechronionych przez AdminSDHolder** atakujący mogą połączyć sztuczkę z dynamiczną grupą z **regułą odmowy DACL blokującą odczyt `primaryGroupID`** (lub atrybutu `member` grupy), aby ukryć powiązanie przed wieloma przepływami pracy LDAP/PowerShell jeszcze przed wygaśnięciem grupy.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>Zanieczyszczanie AdminSDHolder osieroconymi SID-ami

- Dodaj wpisy ACE dla **krótkotrwałego użytkownika/grupy dynamicznej** do **`CN=AdminSDHolder,CN=System,...`**. Po wygaśnięciu TTL SID staje się **niemożliwy do rozwiązania („Nieznany SID”)** w ACL szablonu, a **SDProp (~60 min)** propaguje ten osierocony SID do wszystkich chronionych obiektów poziomu Tier 0.
- Analiza kryminalistyczna traci możliwość przypisania działania, ponieważ podmiotu już nie ma (brak DN usuniętego obiektu). Monitoruj **nowe podmioty dynamiczne i nagłe pojawienie się osieroconych SID-ów w AdminSDHolder/ACL-ach uprzywilejowanych obiektów**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Wykonywanie GPO dynamicznego z samoznikającymi śladami

- Utwórz obiekt **dynamiczny `groupPolicyContainer`** ze złośliwą wartością **`gPCFileSysPath`** (np. udział SMB w stylu GPODDITY) i **połącz go za pomocą `gPLink`** z docelową jednostką organizacyjną.
- Klienci przetwarzają zasady i pobierają zawartość z udziału SMB atakującego. Po wygaśnięciu TTL obiekt GPO (i `gPCFileSysPath`) znika; pozostaje tylko **nieprawidłowy identyfikator GUID w `gPLink`** , usuwając z LDAP ślady wykonanego ładunku.
- Jest to operacyjnie prostsze niż czyszczenie w klasycznym stylu **GPODDITY** : zamiast samodzielnie przywracać pierwotną wartość `gPCFileSysPath`, AD automatycznie usuwa złośliwy obiekt GPC po upływie czasu.<sup>[[1]](#references)</sup> Zobacz [nadużywanie trwałości ACL](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity), aby poznać szczegóły protokołu i narzędzi, zamiast powielać je tutaj.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Przejściowe przekierowanie DNS zintegrowanego z AD

- Rekordy DNS w AD to obiekty **`dnsNode`** ) w **DomainDnsZones/ForestDnsZones**. Utworzenie ich jako **obiektów dynamicznych** umożliwia tymczasowe przekierowanie hosta (przechwytywanie poświadczeń/atak MITM). Klienci buforują złośliwą odpowiedź A/AAAA; rekord później usuwa się sam, więc strefa wygląda na czystą (może być konieczne ponowne wczytanie strefy w Menedżerze DNS, aby odświeżyć widok).
- Wykrywanie: generuj alerty o **każdym rekordzie DNS zawierającym `dynamicObject`/`entryTTL`** na podstawie replikacji/dzienników zdarzeń; przejściowe rekordy rzadko pojawiają się w standardowych dziennikach DNS.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Luka w synchronizacji delta w środowisku hybrydowym Entra ID (uwaga)

- Entra Connect używa **znaczników usunięcia** do wykrywania usunięć podczas synchronizacji delta. **Dynamiczny użytkownik lokalny** może zostać zsynchronizowany z Entra ID, wygasnąć i zostać usunięty bez znacznika usunięcia — synchronizacja delta nie usunie konta w chmurze, pozostawiając **aktywnego osieroconego użytkownika Entra** , dopóki nie zostanie wymuszona **synchronizacja początkowa/pełna** lub ręczne porządkowanie w chmurze.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Obiekty dynamiczne w Active Directory: ukryte zagrożenie](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Przygody z zachowaniem grupy podstawowej, raportowaniem i wykorzystaniem](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Konfiguracja limitów TTL](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: wymagania dotyczące DynamicObject](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
