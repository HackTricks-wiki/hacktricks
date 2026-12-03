# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Windows-dienssnellers: Enumerasie en misbruik

{{#include ../../banners/hacktricks-training.md}}

Windows-dienssnellers stel die Service Control Manager (SCM) in staat om ’n diens te begin/stop wanneer ’n voorwaarde voorkom (bv. ’n IP-adres beskikbaar raak, ’n benoemde pypverbinding probeer word, of ’n ETW-gebeurtenis gepubliseer word). Selfs wanneer jy nie SERVICE_START-regte op ’n teikendiens het nie, kan jy dit dalk steeds begin deur die sneller daarvan te laat afgaan.<sup>[[1]](#references)</sup>

Hierdie bladsy fokus op aanvallervriendelike enumerasie en maklike maniere om algemene snellers te aktiveer.

> Wenk: Deur ’n bevoorregte ingeboude diens (bv. RemoteRegistry, WebClient/WebDAV, EFS) te begin, kan nuwe RPC-/benoemde-pypluisteraars blootgelê word en verdere misbruikkettings moontlik gemaak word.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Enumerasie van dienssnellers

- sc.exe (plaaslik)
  - Lys ’n diens se snellers: `sc.exe qtriggerinfo <ServiceName>`
- Register (plaaslik)
  - Snellers is hier geleë: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Voer ’n rekursiewe storting uit: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32-API (plaaslik)
  - Roep QueryServiceConfig2 met SERVICE_CONFIG_TRIGGER_INFO (8) aan om SERVICE_TRIGGER_INFO op te haal.
    - Dokumentasie: QueryServiceConfig2[W/A] en SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC oor MS‑SCMR (afgeleë)
  - Die SCM kan op afstand bevraagteken word om snellerinligting met MS‑SCMR op te haal. TrustedSec se Titanis bied dit: `Scm.exe qtriggers`.
  - Impacket definieer die strukture in msrpc MS-SCMR; jy kan dit gebruik om ’n afgeleë navraag te implementeer.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (massa-enumerasie)
  - Lys vinnig elke diens wat ’n `TriggerInfo`-sleutel blootstel:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (programmaties)
  - James Forshaw se `NtObjectManager`-module bied `Get-Win32ServiceTrigger` om sneller-metadata te ontleed sonder om `sc.exe`-afvoer te skraap.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Snellertipes met hoë waarde en hoe om hulle te aktiveer

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Netwerkeindpunt-snellers

Hierdie snellers begin ’n diens wanneer ’n kliënt probeer om met ’n IPC-eindpunt te kommunikeer. Dit is nuttig vir gebruikers met lae voorregte omdat die SCM die diens outomaties begin voordat jou kliënt werklik kan koppel.<sup>[[1]](#references)</sup>

- Benoemde pyp-sneller
  - Gedrag: ’n Kliëntverbindingpoging na \\.\pipe\<PipeName> veroorsaak dat die SCM die diens begin sodat dit kan begin luister.
  - Aktivering (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Interne nota: benoemde-pyp-snellers word aangedryf deur `npsvctrig.sys`, ’n lêerstelsel-minifilter wat openings van geregistreerde sneller-pypname dophou. Daarom kan die openingspoging die diens begin nog voordat die diens self die pyp geskep het of daarna luister.<sup>[[5]](#references)</sup>
  - Sien ook: Nabootsing deur ’n benoemde-pypkliënt vir misbruik ná opstart.

- RPC-eindpunt-sneller (Eindpuntkartering)
  - Gedrag: Wanneer die Eindpuntkartering (EPM, TCP/135) vir ’n koppelvlak-UUID navraag gedoen word wat met ’n diens geassosieer word, begin die SCM die diens sodat dit sy eindpunt kan registreer.
  - Aktivering (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Pasgemaakte (ETW-)snellers

’n Diens kan ’n sneller registreer wat aan ’n ETW-verskaffer/-gebeurtenis gekoppel is. As geen bykomende filters (sleutelwoord/vlak/binêr/string) ingestel is nie, sal enige gebeurtenis van daardie verskaffer die diens begin.<sup>[[1]](#references)</sup>

- Voorbeeld (WebClient/WebDAV): verskaffer {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Lys snellers: `sc.exe qtriggerinfo webclient`
  - Verifieer dat die verskaffer geregistreer is: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - Om passende gebeurtenisse uit te stuur, vereis gewoonlik kode wat by daardie verskaffer aanteken; as daar geen filters is nie, is enige gebeurtenis voldoende.
  - Minimale C-vorm om die verskaffer te aktiveer (wanneer geen bykomende ETW-filters ingestel is nie):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Groepbeleid-snellers

Subtipes: Masjien/Gebruiker. Op domeingekoppelde gashere waar die ooreenstemmende beleid bestaan, loop die sneller tydens opstart. `gpupdate` alleen sal dit nie aktiveer sonder veranderinge nie, maar:<sup>[[1]](#references)</sup>

- Aktivering: `gpupdate /force`
  - As die toepaslike beleidtipe bestaan, veroorsaak dit betroubaar dat die sneller afgaan en die diens begin.

### <span class="translation-source-anchor" id="ip-address-available"></span>IP-adres beskikbaar

Word geaktiveer wanneer die eerste IP-adres verkry word (of die laaste een verlore gaan). Word dikwels tydens opstart geaktiveer.<sup>[[1]](#references)</sup>

- Aktivering: Wissel konnektiwiteit om dit weer te aktiveer, byvoorbeeld:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Toestelkoppelvlak-aankoms

Begin ’n diens wanneer ’n ooreenstemmende toestelkoppelvlak aankom. As geen data-item gespesifiseer is nie, sal enige toestel wat met die sneller-subtipe-GUID ooreenstem, die sneller aktiveer. Word tydens opstart en wanneer toestelle ingeprop word, geëvalueer.<sup>[[1]](#references)</sup>

- Aktivering: Koppel aan/voeg ’n toestel (fisies of virtueel) in wat ooreenstem met die klas-/hardeware-ID wat deur die sneller-subtipe gespesifiseer word.

### <span class="translation-source-anchor" id="domain-join-state"></span>Domeinaansluitingstatus

Ondanks die verwarrende bewoording in MSDN, evalueer dit die domeinstatus tydens opstart:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → begin die diens as die toestel aan ’n domein gekoppel is
- DOMAIN_LEAVE_GUID → begin die diens slegs as die toestel NIE aan ’n domein gekoppel is nie

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Stelselstatusverandering – WNF (ongedokumenteer)

Sommige dienste gebruik ongedokumenteerde WNF-gebaseerde snellers (SERVICE_TRIGGER_TYPE 0x7). Aktivering vereis dat die relevante WNF-status gepubliseer word; die besonderhede hang af van die statusnaam. Agtergrondnavorsing: Windows Notification Facility-internals.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Geaggregeerde dienssnellers (ongedokumenteer)

Dit is op Windows 11 vir sommige dienste (bv. CDPSvc) waargeneem. Die geaggregeerde konfigurasie word hier gestoor:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

’n Diens se Trigger-waarde is ’n GUID; die subsleutel met daardie GUID definieer die geaggregeerde gebeurtenis. As enige samestellende gebeurtenis geaktiveer word, begin die diens.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Vuurmuurpoortgebeurtenis (eienaardighede en DoS-risiko)

Daar is waargeneem dat ’n sneller wat tot ’n spesifieke poort/protokol beperk is, by enige verandering aan ’n vuurmuurreël (deaktiveer/verwyder/voeg by) afgaan, nie net by die gespesifiseerde poort nie. Erger nog, die instel van ’n poort sonder ’n protokol kan BFE se opstart oor herbeginsels heen beskadig, wat tot talle diensfoute lei en vuurmuurbestuur onklaar maak. Wees uiters versigtig daarmee.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Praktiese werkvloei

1) Tel snellers op interessante dienste op (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) As ’n Network Endpoint-sneller bestaan:
- Benoemde pyp → probeer om ’n kliëntverbinding na \\.\pipe\<PipeName> te open
- RPC-eindpunt → doen ’n Endpoint Mapper-soektog vir die koppelvlak se UUID

3) As ’n ETW-sneller bestaan:
- Gaan die verskaffer en filters na met `sc.exe qtriggerinfo`; as daar geen filters is nie, sal enige gebeurtenis van daardie verskaffer die diens begin

4) Vir Groepbeleid-/IP-/toestel-/domeinsnellers:
- Gebruik omgewingsmeganismes: `gpupdate /force`, wissel NIC’s, koppel toestelle warm aan, ens.

## <span class="translation-source-anchor" id="related"></span>Verwant

- Nadat jy ’n bevoorregte diens via ’n Named Pipe-sneller begin het, kan jy dit moontlik naboots:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Vinnige opsomming van opdragte

- Lys snellers (plaaslik): `sc.exe qtriggerinfo <Service>`
- Registeraansig: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32-API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- Afgeleë RPC (Titanis): `Scm.exe qtriggers`
- ETW-verskafferkontrole (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Slaggate / Aantekeninge vir operateurs

- Kontroleer eers die diens se begintipe met `sc.exe qc <Service>`. As dit `DISABLED` is, is dit nie genoeg om die sneller af te vuur nie; jy moet eers ’n manier vind om die konfigurasie te verander.
- Dienste wat deur snellers begin word, kan weer stop wanneer hulle ledig raak. As jou opvolgaksie van ’n kortstondige luisteraar (RPC/genoemde pyp/WebDAV) afhanklik is, aktiveer die sneller en gebruik dit onmiddellik.
- `sc.exe qtriggerinfo` verstaan nie alle ongedokumenteerde snellertipes ten volle nie. Bevestig vir saamgestelde snellers op nuwer Windows-weergawes die ondersteunende GUID en samestellende gebeurtenisse in `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Notas oor opsporing en verharding

- Stel ’n basislyn op en oudit TriggerInfo oor dienste heen. Gaan ook HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents na vir saamgestelde snellers.
- Monitor verdagte EPM-opsoeke vir bevoorregte diens-UUID’s en pogings om met benoemde pype te verbind wat diensbegins voorafgaan.
- Beperk wie dienssnellers kan wysig; behandel onverwagte BFE-foute ná snellerveranderings as verdag.

## <span class="translation-source-anchor" id="references"></span>Verwysings
- [1] [Daar is meer as een manier om ’n Windows-diens te aktiveer (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [QueryServiceConfig2-funksie (Win32-API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Afgeleë protokol vir diensbeheerbestuurder – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (opsomming van SCM-snellers)](https://github.com/trustedsec/Titanis)
- [5] [Omgekeerde ontleding van npsvctrig.sys – Named Pipe-dienssnellers (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Programmatiese begin van die WebClient-diens (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
