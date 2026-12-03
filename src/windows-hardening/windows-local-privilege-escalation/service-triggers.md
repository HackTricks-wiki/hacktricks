# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Vichochezi vya Huduma za Windows: Kuhesabu na Kutumia Vibaya

{{#include ../../banners/hacktricks-training.md}}

Vichochezi vya Huduma za Windows huruhusu Kidhibiti cha Udhibiti wa Huduma (SCM) kuanzisha/kusimamisha huduma hali fulani inapotokea (kwa mfano, anwani ya IP inapopatikana, jaribio la kuunganisha kwenye bomba lenye jina linapofanywa, au tukio la ETW linapochapishwa). Hata kama huna haki za SERVICE_START kwenye huduma lengwa, bado unaweza kuianzisha kwa kusababisha kichochezi chake kuwashwa.<sup>[[1]](#references)</sup>

Ukurasa huu unaangazia mbinu za kuhesabu huduma zinazowafaa washambuliaji na njia rahisi za kuwasha vichochezi vya kawaida.

> Kidokezo: Kuanzisha huduma iliyojengewa ndani yenye mapendeleo ya juu (kwa mfano, RemoteRegistry, WebClient/WebDAV, EFS) kunaweza kufichua wasikilizaji wapya wa RPC/bomba lenye jina na kufungua njia zaidi za matumizi mabaya.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Kuhesabu Vichochezi vya Huduma

- sc.exe (kwenye mashine ya karibu)
  - Orodhesha vichochezi vya huduma: `sc.exe qtriggerinfo <ServiceName>`
- Sajili (kwenye mashine ya karibu)
  - Vichochezi viko chini ya: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Toa orodha ya kina: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- API ya Win32 (kwenye mashine ya karibu)
  - Iite QueryServiceConfig2 ukitumia SERVICE_CONFIG_TRIGGER_INFO (8) ili kupata SERVICE_TRIGGER_INFO.
    - Nyaraka: QueryServiceConfig2[W/A] na SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC kupitia MS‑SCMR (kwa mbali)
  - SCM inaweza kuulizwa kwa mbali ili kupata maelezo ya vichochezi kupitia MS‑SCMR. Titanis ya TrustedSec hutoa kipengele hiki: `Scm.exe qtriggers`.
  - Impacket inafafanua miundo hiyo katika msrpc MS-SCMR; unaweza kutekeleza swali la mbali ukitumia miundo hiyo.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (kuhesabu kwa wingi)
  - Orodhesha haraka kila huduma inayoonyesha ufunguo wa `TriggerInfo`:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (kwa njia ya kimfumo)
  - Moduli ya `NtObjectManager` ya James Forshaw hutoa `Get-Win32ServiceTrigger` kwa kuchanganua metadata ya vichochezi bila kuchanganua matokeo ya `sc.exe`.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Aina za Vichochezi Vyenye Thamani Kubwa na Jinsi ya Kuvianzisha

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Vichochezi vya Vituo vya Mtandao

Hivi huanzisha huduma mteja anapojaribu kuwasiliana na kituo cha IPC. Ni muhimu kwa watumiaji wenye mapendeleo ya chini kwa sababu SCM itaanzisha huduma kiotomatiki kabla mteja wako hajaweza kuunganisha.<sup>[[1]](#references)</sup>

- Kichochezi cha bomba lililotajwa
  - Tabia: Jaribio la muunganisho wa mteja kwa \\.\pipe\<PipeName> husababisha SCM kuanzisha huduma ili iweze kuanza kusikiliza.
  - Uanzishaji (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Dokezo la ndani: vichochezi vya mabomba yaliyotajwa hutegemea `npsvctrig.sys`, kichujio kidogo cha mfumo wa faili kinachofuatilia majaribio ya kufungua majina ya mabomba ya kichochezi yaliyosajiliwa. Ndiyo maana jaribio la kufungua linaweza kuanzisha huduma hata kabla huduma yenyewe haijaumba bomba au kuanza kulisikiliza.<sup>[[5]](#references)</sup>
  - Tazama pia: Ujifanyaji wa Mteja wa Bomba Lililotajwa kwa matumizi mabaya baada ya kuanzisha huduma.

- Kichochezi cha kikomo cha mwisho cha RPC (Kipangaji cha Vituo vya Mwisho)
  - Tabia: Kuuliza Kipangaji cha Vituo vya Mwisho (EPM, TCP/135) kuhusu UUID ya kiolesura inayohusishwa na huduma husababisha SCM kuianzisha ili iweze kusajili kituo chake cha mwisho.
  - Uanzishaji (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Vichochezi Maalum (ETW)

Huduma inaweza kusajili kichochezi kinachohusishwa na mtoa huduma/tukio la ETW. Ikiwa hakuna vichujio vya ziada (nenomsingi/k kiwango/mfumo wa jozi/mfuatano) vilivyosanidiwa, tukio lolote kutoka kwa mtoa huduma huyo litaanzisha huduma.<sup>[[1]](#references)</sup>

- Mfano (WebClient/WebDAV): mtoa huduma {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Orodhesha kichochezi: `sc.exe qtriggerinfo webclient`
  - Thibitisha kuwa mtoa huduma amesajiliwa: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - Kwa kawaida, kutoa matukio yanayolingana huhitaji msimbo unaorekodi kwenye mtoa huduma huyo; ikiwa hakuna vichujio, tukio lolote linatosha.
  - Muundo wa chini kabisa wa C wa kuanzisha mtoa huduma (wakati hakuna vichujio vya ziada vya ETW vilivyosaniwa):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Vichochezi vya Sera ya Kikundi

Aina ndogo: Mashine/Mtumiaji. Kwenye wapangishi waliojiunga na kikoa ambako sera husika ipo, kichochezi huendeshwa wakati wa kuwasha. `gpupdate` pekee haitakianzisha bila mabadiliko, lakini:<sup>[[1]](#references)</sup>

- Uanzishaji: `gpupdate /force`
  - Ikiwa aina ya sera husika ipo, hili husababisha kichochezi kuwaka na kuanzisha huduma kwa uhakika.

### <span class="translation-source-anchor" id="ip-address-available"></span>Anwani ya IP Inapatikana

Huwaka anwani ya kwanza ya IP inapopatikana (au ya mwisho inapopotea). Mara nyingi huwasha wakati wa kuanzisha mfumo.<sup>[[1]](#references)</sup>

- Uanzishaji: Badilisha muunganisho ili kuwasha tena kichochezi, kwa mfano:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Kifaa cha Kiolesura Kinapowasili

Huanzisha huduma kifaa cha kiolesura kinacholingana kinapowasili. Ikiwa kipengee cha data hakijabainishwa, kifaa chochote kinacholingana na GUID ya aina ndogo ya kichochezi kitakawasha kichochezi. Hukaguliwa wakati wa kuwasha mfumo na kifaa kinapounganishwa kikiwa kimewashwa.<sup>[[1]](#references)</sup>

- Uamilishaji: Unganisha/ingiza kifaa (halisi au pepe) kinacholingana na kitambulisho cha darasa/vifaa kilichobainishwa na aina ndogo ya kichochezi.

### <span class="translation-source-anchor" id="domain-join-state"></span>Hali ya Kujiunga na Kikoa

Licha ya maneno ya MSDN yanayoweza kutatanisha, kipengele hiki hutathmini hali ya kikoa wakati wa kuwasha:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → anzisha huduma ikiwa imejiunga na kikoa
- DOMAIN_LEAVE_GUID → anzisha huduma ikiwa tu HAJAJIUNGA na kikoa

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Mabadiliko ya Hali ya Mfumo – WNF (haijaandikwa rasmi)

Baadhi ya huduma hutumia vichochezi vinavyotegemea WNF ambavyo havijaandikwa rasmi (SERVICE_TRIGGER_TYPE 0x7). Uamilishaji unahitaji kuchapisha hali husika ya WNF; maelezo hutegemea jina la hali. Maelezo ya msingi ya utafiti: mambo ya ndani ya Windows Notification Facility.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Vichochezi Jumuishi vya Huduma (havijaandikwa rasmi)

Vimeonekana katika Windows 11 kwa baadhi ya huduma (kwa mfano, CDPSvc). Mipangilio iliyojumlishwa huhifadhiwa katika:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

Thamani ya Trigger ya huduma ni GUID; ufunguo mdogo wenye GUID hiyo hufafanua tukio lililojumlishwa. Kuchochea tukio lolote kati ya yale yanayojumuishwa huanzisha huduma.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Tukio la Mlango wa Firewall (hitilafu zisizotarajiwa na hatari ya DoS)

Kichochezi kinachohusishwa na mlango/itifaki mahususi kimeonekana kuwashwa kila sheria ya firewall inapobadilishwa (kuzima/kufuta/kuongeza), si tu kwa mlango uliobainishwa. Jambo baya zaidi, kusanidi mlango bila itifaki kunaweza kuharibu uanzishaji wa BFE katika kuwasha upya, na kusababisha mfululizo wa hitilafu nyingi za huduma na kuvuruga usimamizi wa firewall. Tumia kwa tahadhari kubwa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Mchakato wa Kivitendo

1) Orodhesha vichochezi vya huduma zinazokuvutia (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Ikiwa kichochezi cha Mwisho wa Mtandao kipo:
- Bomba lililopewa jina → jaribu kufungua kama mteja kwa \\.\pipe\<PipeName>
- Mwisho wa RPC → fanya utafutaji wa Endpoint Mapper kwa UUID ya kiolesura

3) Ikiwa kichochezi cha ETW kipo:
- Angalia mtoa huduma na vichujio kwa kutumia `sc.exe qtriggerinfo`; ikiwa hakuna vichujio, tukio lolote kutoka kwa mtoa huduma huyo litaanzisha huduma

4) Kwa vichochezi vya Group Policy/IP/Kifaa/Kikoa:
- Tumia njia za kubadilisha mazingira: `gpupdate /force`, geuza NIC, unganisha vifaa wakati mfumo unaendelea, n.k.

## <span class="translation-source-anchor" id="related"></span>Vinavyohusiana

- Baada ya kuanzisha huduma yenye mapendeleo kupitia kichochezi cha Named Pipe, huenda ukaweza kujifanya huduma hiyo:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Muhtasari wa haraka wa amri

- Orodhesha vichochezi (kwenye kompyuta ya ndani): `sc.exe qtriggerinfo <Service>`
- Mwonekano wa Usajili: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- API ya Win32: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- RPC ya mbali (Titanis): `Scm.exe qtriggers`
- Ukaguzi wa mtoa huduma wa ETW (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Mambo ya kuzingatia / Vidokezo kwa waendeshaji

- Kwanza angalia aina ya uanzishaji wa huduma kwa kutumia `sc.exe qc <Service>`. Ikiwa ni `DISABLED`, kuwasha kichochezi pekee hakutoshi; lazima kwanza utafute njia ya kubadilisha usanidi.
- Huduma zinazoanzishwa na kichochezi zinaweza kusimama tena zinapokuwa hazitumiki. Ikiwa hatua yako inayofuata inategemea kisikilizaji cha muda mfupi (RPC/named pipe/WebDAV), washa kichochezi na utumie huduma hiyo mara moja.
- `sc.exe qtriggerinfo` haielewi kikamilifu kila aina ya kichochezi isiyorekodiwa. Kwa vichochezi jumlishi katika matoleo mapya zaidi ya Windows, thibitisha GUID inayohusika na matukio yanayoiunda katika `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Vidokezo kuhusu utambuzi na uimarishaji wa usalama

- Weka msingi wa marejeleo na kagua TriggerInfo katika huduma zote. Pia kagua HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents kwa vichochezi jumlishi.
- Fuatilia utafutaji wa EPM unaotia shaka wa UUID za huduma zenye mapendeleo na majaribio ya kuunganisha kwenye named pipe yanayotangulia uanzishaji wa huduma.
- Zuia watu wasiostahili kubadilisha vichochezi vya huduma; chukulia hitilafu zisizotarajiwa za BFE baada ya mabadiliko ya vichochezi kuwa za kutia shaka.

## <span class="translation-source-anchor" id="references"></span>Marejeleo
- [1] [Kuna Zaidi ya Njia Moja ya Kuwasha Huduma ya Windows (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [Kitendakazi cha QueryServiceConfig2 (API ya Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Itifaki ya Mbali ya Kidhibiti cha Huduma – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (orodha ya vichochezi vya SCM)](https://github.com/trustedsec/Titanis)
- [5] [Kuchambua upya npsvctrig.sys - Vichochezi vya Huduma za Named Pipe (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Kuanzisha Huduma ya WebClient Kiprogramu (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
