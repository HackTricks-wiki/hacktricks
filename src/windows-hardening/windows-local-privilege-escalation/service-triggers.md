# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Okidači Windows servisa: enumeracija i zloupotreba

{{#include ../../banners/hacktricks-training.md}}

Okidači Windows servisa omogućavaju Upravljaču servisima (SCM) da pokrene/zaustavi servis kada nastupi određeni uslov (npr. IP adresa postane dostupna, pokuša se povezivanje sa imenovanom cevi ili se objavi ETW događaj). Čak i kada nemate prava SERVICE_START za ciljni servis, možda ćete ipak moći da ga pokrenete tako što ćete izazvati aktiviranje njegovog okidača.<sup>[[1]](#references)</sup>

Ova stranica se fokusira na enumeraciju pogodnu za napadače i jednostavne načine aktiviranja uobičajenih okidača.

> Savet: Pokretanje privilegovanog ugrađenog servisa (npr. RemoteRegistry, WebClient/WebDAV, EFS) može da otvori nove RPC/imenovane cevi i omogući dalje lance zloupotrebe.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Enumeracija okidača servisa

- sc.exe (lokalno)
  - Prikažite okidače servisa: `sc.exe qtriggerinfo <ServiceName>`
- Registar (lokalno)
  - Okidači se nalaze u: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Rekurzivno izlistajte: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32 API (lokalno)
  - Pozovite QueryServiceConfig2 sa SERVICE_CONFIG_TRIGGER_INFO (8) da biste preuzeli SERVICE_TRIGGER_INFO.
    - Dokumentacija: QueryServiceConfig2[W/A] i SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC preko MS‑SCMR (udaljeno)
  - SCM može da se upita udaljeno radi preuzimanja informacija o okidačima pomoću MS‑SCMR. TrustedSec-ov Titanis omogućava ovo: `Scm.exe qtriggers`.
  - Impacket definiše strukture u msrpc MS-SCMR; pomoću njih možete da implementirate udaljeni upit.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (masovna enumeracija)
  - Brzo izlistajte sve servise koji izlažu ključ `TriggerInfo`:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (programski)
  - Modul `NtObjectManager` autora Jamesa Forshawa omogućava korišćenje komande `Get-Win32ServiceTrigger` za raščlanjivanje metapodataka okidača bez prikupljanja izlaza komande `sc.exe`.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Najvrednije vrste okidača i kako ih aktivirati

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Okidači mrežnih krajnjih tačaka

Oni pokreću servis kada klijent pokuša da pristupi IPC krajnjoj tački. Korisni su za korisnike sa niskim privilegijama jer će SCM automatski pokrenuti servis pre nego što klijent zaista uspe da se poveže.<sup>[[1]](#references)</sup>

- Okidač imenovane cevi
  - Ponašanje: Pokušaj povezivanja klijenta na \\.\pipe\<PipeName> navodi SCM da pokrene servis kako bi mogao da počne da osluškuje.
  - Aktiviranje (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Napomena o internim detaljima: okidače imenovanih cevi podržava `npsvctrig.sys`, minifilter sistema datoteka koji nadgleda otvaranje registrovanih naziva cevi okidača. Zato pokušaj otvaranja može pokrenuti servis čak i pre nego što sam servis kreira cev ili počne da je osluškuje.<sup>[[5]](#references)</sup>
  - Pogledajte i: Lažno predstavljanje klijenta imenovane cevi za zloupotrebu nakon pokretanja.

- Okidač RPC krajnje tačke (Maper krajnjih tačaka)
  - Ponašanje: Upit Maperu krajnjih tačaka (EPM, TCP/135) za UUID interfejsa povezan sa servisom navodi SCM da ga pokrene kako bi mogao da registruje svoju krajnju tačku.
  - Aktiviranje (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Prilagođeni okidači (ETW)

Servis može da registruje okidač vezan za ETW dobavljača/događaj. Ako nisu podešeni dodatni filteri (ključna reč/nivo/binarni niz/tekstualni niz), svaki događaj tog dobavljača pokrenuće servis.<sup>[[1]](#references)</sup>

- Primer (WebClient/WebDAV): dobavljač {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Izlistajte okidač: `sc.exe qtriggerinfo webclient`
  - Proverite da li je dobavljač registrovan: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - Emitovanje odgovarajućih događaja obično zahteva kod koji beleži događaje kod tog dobavljača; ako nema filtera, dovoljan je bilo koji događaj.
  - Osnovni oblik C koda za emitovanje događaja dobavljača (kada nisu podešeni dodatni ETW filteri):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Okidači smernica grupe

Podtipovi: računar/korisnik. Na računarima pridruženim domenu na kojima postoji odgovarajuća smernica, okidač se aktivira pri pokretanju sistema. Sam `gpupdate` neće aktivirati okidač ako nema promena, ali:<sup>[[1]](#references)</sup>

- Aktiviranje: `gpupdate /force`
  - Ako postoji relevantni tip smernice, ovo pouzdano aktivira okidač i pokreće servis.

### <span class="translation-source-anchor" id="ip-address-available"></span>Dostupna IP adresa

Aktivira se kada se dobije prva IP adresa (ili izgubi poslednja). Često se aktivira pri pokretanju sistema.<sup>[[1]](#references)</sup>

- Aktiviranje: Isključite pa ponovo uključite povezivanje da biste ponovo aktivirali okidač, na primer:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Pojava interfejsa uređaja

Pokreće servis kada se pojavi odgovarajući interfejs uređaja. Ako nije navedena stavka podataka, okidač će aktivirati svaki uređaj koji odgovara GUID-u podtipa okidača. Proverava se pri pokретању система i pri povezivanju uređaja.<sup>[[1]](#references)</sup>

- Aktivacija: Povežite/umetnite uređaj (fizički ili virtuelni) koji odgovara klasi/hardverskom ID-u navedenom u podtipu okidača.

### <span class="translation-source-anchor" id="domain-join-state"></span>Stanje pridruživanja domenu

Uprkos zbunjujućoj formulaciji na MSDN-u, ovo proverava stanje domena pri pokretanju:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → pokreće uslugu ako je računar pridružen domenu
- DOMAIN_LEAVE_GUID → pokreće uslugu samo ako računar NIJE pridružen domenu

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Promena stanja sistema – WNF (nedokumentovano)

Neke usluge koriste nedokumentovane okidače zasnovane na WNF-u (SERVICE_TRIGGER_TYPE 0x7). Za aktivaciju je potrebno objaviti odgovarajuće WNF stanje; pojedinosti zavise od naziva stanja. Pozadinske informacije: interni mehanizmi Windows Notification Facility-ja.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Zbirni okidači usluge (nedokumentovano)

Primećeno na sistemu Windows 11 kod nekih usluga (npr. CDPSvc). Zbirna konfiguracija se čuva u:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

Vrednost Trigger neke usluge je GUID; potključ sa tim GUID-om definiše zbirni događaj. Pokretanje bilo kog od događaja koji ga čine pokreće uslugu.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Događaj porta zaštitnog zida (neobičnosti i rizik od uskraćivanja usluge)

Primećeno je da se okidač ograničen na određeni port/protokol aktivira pri svakoj promeni pravila zaštitnog zida (isključivanju, brisanju ili dodavanju), a ne samo za navedeni port. Još gore, konfigurisanje porta bez protokola može da ošteti pokretanje BFE-a nakon ponovnog pokretanja, što izaziva lanac otkaza mnogih usluga i onemogućava upravljanje zaštitnim zidom. Postupajte izuzetno oprezno.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Praktični tok rada

1) Izlistajte okidače za zanimljive usluge (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Ako postoji okidač mrežne krajnje tačke:
- Imenovana cev → pokušajte da otvorite klijentsku vezu ka \\.\pipe\<PipeName>
- RPC krajnja tačka → potražite interfejs UUID pomoću Endpoint Mapper-a

3) Ako postoji ETW okidač:
- Proverite dobavljača i filtere pomoću `sc.exe qtriggerinfo`; ako nema filtera, bilo koji događaj tog dobavljača pokrenuće uslugu

4) Za okidače grupnih smernica/IP-a/uređaja/domena:
- Upotrebite mogućnosti koje pruža okruženje: `gpupdate /force`, uključite i isključite mrežne adaptere, priključite uređaje dok je sistem uključen itd.

## <span class="translation-source-anchor" id="related"></span>Повезано

- Након покретања привилеговане услуге помоћу окидача Named Pipe, можда ћете моћи да се представите као та услуга:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Кратак преглед команди

- Приказ окидача (локално): `sc.exe qtriggerinfo <Service>`
- Приказ регистра: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32 API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- Удаљени RPC (Titanis): `Scm.exe qtriggers`
- Провера ETW добављача (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Замке / напомене за оператере

- Најпре проверите тип покретања услуге помоћу `sc.exe qc <Service>`. Ако је `DISABLED`, активирање окидача није довољно; најпре морате пронаћи начин да промените конфигурацију.
- Услуге које се покрећу окидачем могу поново да се зауставе када постану неактивне. Ако ваша наредна радња зависи од краткотрајног слушаоца (RPC/named pipe/WebDAV), одмах активирајте окидач и искористите га.
- `sc.exe qtriggerinfo` не разуме у потпуности сваки недокументовани тип окидача. За агрегатне окидаче на новијим верзијама Windows-а, проверите пратећи GUID и саставне догађаје у `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Напомене о откривању и ојачавању безбедности

- Успоставите основну конфигурацију и извршите ревизију TriggerInfo за све услуге. Такође проверите HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents за агрегатне окидаче.
- Надгледајте сумњиве EPM претраге UUID-ова привилегованих услуга и покушаје повезивања на именоване цеви који претходе покретању услуга.
- Ограничите ко може да мења окидаче услуга; неочекиване грешке BFE-а након измена окидача сматрајте сумњивим.

## <span class="translation-source-anchor" id="references"></span>Literatura
- [1] [Постоји више начина за покретање Windows услуге (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [Функција QueryServiceConfig2 (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Удаљени протокол Service Control Manager – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (пописивање окидача SCM-а)](https://github.com/trustedsec/Titanis)
- [5] [Реверзни инжењеринг npsvctrig.sys – окидачи услуге Named Pipe (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Програмско покретање услуге WebClient (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
