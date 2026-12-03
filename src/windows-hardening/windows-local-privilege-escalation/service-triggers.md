# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Trigger dei servizi Windows: enumerazione e abuso

{{#include ../../banners/hacktricks-training.md}}

I trigger dei servizi Windows consentono al Service Control Manager (SCM) di avviare o arrestare un servizio quando si verifica una condizione (ad es. diventa disponibile un indirizzo IP, viene tentata una connessione a una named pipe o viene pubblicato un evento ETW). Anche se non disponi dei diritti SERVICE_START su un servizio di destinazione, potresti comunque riuscire ad avviarlo facendo scattare il relativo trigger.<sup>[[1]](#references)</sup>

Questa pagina si concentra sull'enumerazione utile agli attaccanti e sui metodi più semplici per attivare i trigger più comuni.

> Suggerimento: avviare un servizio privilegiato integrato (ad es. RemoteRegistry, WebClient/WebDAV, EFS) può esporre nuovi listener RPC/named pipe e aprire la strada ad ulteriori catene di abuso.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Enumerazione dei trigger dei servizi

- sc.exe (locale)
  - Elencare i trigger di un servizio: `sc.exe qtriggerinfo <ServiceName>`
- Registro (locale)
  - I trigger si trovano in: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Esportazione ricorsiva: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- API Win32 (locale)
  - Chiamare QueryServiceConfig2 con SERVICE_CONFIG_TRIGGER_INFO (8) per recuperare SERVICE_TRIGGER_INFO.
    - Documentazione: QueryServiceConfig2[W/A] e SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC tramite MS‑SCMR (remoto)
  - È possibile interrogare SCM in remoto per recuperare le informazioni sui trigger tramite MS‑SCMR. Titanis di TrustedSec offre questa funzionalità: `Scm.exe qtriggers`.
  - Impacket definisce le strutture in msrpc MS-SCMR; è possibile implementare una query remota usando tali strutture.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (enumerazione in blocco)
  - Elencare rapidamente tutti i servizi che espongono una chiave `TriggerInfo`:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (programmatico)
  - Il modulo `NtObjectManager` di James Forshaw mette a disposizione `Get-Win32ServiceTrigger` per analizzare i metadati dei trigger senza esaminare l'output di `sc.exe`.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Tipi di trigger di alto valore e come attivarli

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Trigger degli endpoint di rete

Questi avviano un servizio quando un client tenta di comunicare con un endpoint IPC. Sono utili agli utenti con privilegi limitati perché SCM avvia automaticamente il servizio prima che il client possa effettivamente connettersi.<sup>[[1]](#references)</sup>

- Trigger di named pipe
  - Comportamento: un tentativo di connessione da parte di un client a \\.\pipe\<PipeName> fa sì che SCM avvii il servizio, consentendogli di iniziare ad ascoltare.
  - Attivazione (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Nota interna: i trigger di named pipe si basano su `npsvctrig.sys`, un minifiltro del file system che monitora le aperture dei nomi delle pipe di trigger registrati. Per questo il tentativo di apertura può avviare il servizio anche prima che il servizio stesso abbia creato la pipe o iniziato ad ascoltarla.<sup>[[5]](#references)</sup>
  - Vedi anche: Impersonificazione dei client di named pipe per gli abusi successivi all'avvio.

- Trigger di endpoint RPC (Endpoint Mapper)
  - Comportamento: una query all'Endpoint Mapper (EPM, TCP/135) per un UUID di interfaccia associato a un servizio fa sì che SCM lo avvii, in modo che possa registrare il proprio endpoint.
  - Attivazione (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Trigger personalizzati (ETW)

Un servizio può registrare un trigger associato a un provider/evento ETW. Se non sono configurati filtri aggiuntivi (parola chiave/livello/binario/stringa), qualsiasi evento di quel provider avvierà il servizio.<sup>[[1]](#references)</sup>

- Esempio (WebClient/WebDAV): provider {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Elenca il trigger: `sc.exe qtriggerinfo webclient`
  - Verifica che il provider sia registrato: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - In genere, per generare eventi corrispondenti è necessario del codice che registri eventi nel provider; se non sono presenti filtri, è sufficiente qualsiasi evento.
  - Struttura C minima per generare un evento del provider (se non sono configurati filtri ETW aggiuntivi):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Trigger di Criteri di gruppo

Sottotipi: computer/utente. Negli host aggiunti a un dominio in cui è presente il criterio corrispondente, il trigger viene eseguito all'avvio. Il solo `gpupdate` non lo attiva in assenza di modifiche, ma:<sup>[[1]](#references)</sup>

- Attivazione: `gpupdate /force`
  - Se esiste il tipo di criterio pertinente, questo attiva in modo affidabile il trigger e avvia il servizio.

### <span class="translation-source-anchor" id="ip-address-available"></span>Indirizzo IP disponibile

Si attiva quando viene ottenuto il primo IP (o perso l'ultimo). Spesso si attiva all'avvio.<sup>[[1]](#references)</sup>

- Attivazione: alterna la connettività per riattivarlo, ad esempio:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Arrivo dell'interfaccia del dispositivo

Avvia un servizio quando arriva un'interfaccia del dispositivo corrispondente. Se non è specificato alcun elemento di dati, qualsiasi dispositivo che corrisponde al GUID del sottotipo del trigger lo attiva. La valutazione avviene all'avvio e al collegamento a caldo.<sup>[[1]](#references)</sup>

- Attivazione: collegare/inserire un dispositivo (fisico o virtuale) che corrisponda alla classe/ID hardware specificato dal sottotipo di trigger.

### <span class="translation-source-anchor" id="domain-join-state"></span>Stato di aggiunta al dominio

Nonostante la formulazione confusa di MSDN, questa opzione valuta lo stato del dominio all'avvio:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → avvia il servizio se il computer è aggiunto a un dominio
- DOMAIN_LEAVE_GUID → avvia il servizio solo se il computer NON è aggiunto a un dominio

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Modifica dello stato del sistema – WNF (non documentato)

Alcuni servizi usano trigger basati su WNF non documentati (SERVICE_TRIGGER_TYPE 0x7). Per attivarli è necessario pubblicare lo stato WNF pertinente; i dettagli dipendono dal nome dello stato. Per approfondire: i meccanismi interni di Windows Notification Facility.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Trigger di servizio aggregati (non documentati)

Rilevati in Windows 11 per alcuni servizi (ad es. CDPSvc). La configurazione aggregata è archiviata in:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

Il valore Trigger di un servizio è un GUID; la sottochiave con quel GUID definisce l'evento aggregato. L'attivazione di uno qualsiasi degli eventi che lo compongono avvia il servizio.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Evento della porta del firewall (comportamenti anomali e rischio DoS)

È stato osservato che un trigger limitato a una porta/protocollo specifico si attiva in seguito a qualsiasi modifica alle regole del firewall (disattivazione/eliminazione/aggiunta), non solo per la porta specificata. Peggio ancora, configurare una porta senza specificare un protocollo può compromettere l'avvio di BFE dopo i riavvii, causando a cascata il malfunzionamento di molti servizi e impedendo la gestione del firewall. Procedere con estrema cautela.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Procedura pratica

1) Elencare i trigger dei servizi di interesse (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Se è presente un trigger Network Endpoint:
- Named pipe → provare ad aprire una connessione client a \\.\pipe\<PipeName>
- Endpoint RPC → eseguire una ricerca nell'Endpoint Mapper per l'UUID dell'interfaccia

3) Se è presente un trigger ETW:
- Controllare il provider e i filtri con `sc.exe qtriggerinfo`; se non sono presenti filtri, qualsiasi evento del provider avvierà il servizio

4) Per i trigger Group Policy/IP/Device/Domain:
- Usare le leve ambientali: `gpupdate /force`, attivare/disattivare le schede di rete, collegare a caldo i dispositivi e così via.

## <span class="translation-source-anchor" id="related"></span>Correlati

- Dopo aver avviato un servizio con privilegi tramite un trigger Named Pipe, potresti riuscire a impersonarlo:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Riepilogo rapido dei comandi

- Elenca i trigger (locali): `sc.exe qtriggerinfo <Service>`
- Visualizzazione del Registro di sistema: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- API Win32: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- RPC remoto (Titanis): `Scm.exe qtriggers`
- Verifica del provider ETW (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Insidie e note operative

- Controlla prima il tipo di avvio del servizio con `sc.exe qc <Service>`. Se è `DISABLED`, attivare il trigger non basta: devi prima trovare un modo per modificare la configurazione.
- I servizi avviati da trigger potrebbero arrestarsi di nuovo quando diventano inattivi. Se l'azione successiva dipende da un listener di breve durata (RPC/named pipe/WebDAV), attivalo e usalo immediatamente.
- `sc.exe qtriggerinfo` non riconosce completamente tutti i tipi di trigger non documentati. Per i trigger aggregati nelle versioni più recenti di Windows, verifica il GUID di riferimento e gli eventi che lo compongono in `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Note su rilevamento e rafforzamento della sicurezza

- Crea una baseline e verifica TriggerInfo per tutti i servizi. Controlla anche HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents per i trigger aggregati.
- Monitora le ricerche EPM sospette degli UUID dei servizi con privilegi e i tentativi di connessione alle named pipe che precedono l'avvio dei servizi.
- Limita chi può modificare i trigger dei servizi; considera sospetti gli errori BFE imprevisti dopo le modifiche ai trigger.

## <span class="translation-source-anchor" id="references"></span>Riferimenti
- [1] [Esiste più di un modo per attivare un servizio Windows (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [Funzione QueryServiceConfig2 (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Protocollo remoto di Service Control Manager – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (enumerazione dei trigger SCM)](https://github.com/trustedsec/Titanis)
- [5] [Reverse engineering di npsvctrig.sys - Trigger di servizio Named Pipe (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Avvio programmatico del servizio WebClient (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
