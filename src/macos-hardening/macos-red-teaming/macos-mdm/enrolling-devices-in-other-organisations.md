# <span class="translation-source-anchor" id="enrolling-devices-in-other-organisations"></span>Iscrizione dei dispositivi in altre organizzazioni

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Introduzione

L’iscrizione automatizzata dei dispositivi Apple (in precedenza DEP) inizia identificando un dispositivo assegnato a un’organizzazione. La ricerca del 2018 qui riassunta ha mostrato che conoscere un numero di serie assegnato era sufficiente per recuperare i profili di iscrizione di alcune organizzazioni, perché queste non richiedevano un’autenticazione aggiuntiva adeguata. Si tratta di un risultato storico, non dell’affermazione che oggi sia possibile iscriversi a qualsiasi MDM conoscendo soltanto un numero di serie. I profili possono contenere certificati, applicazioni, credenziali Wi-Fi, impostazioni VPN e altre configurazioni sensibili.<sup>[[1]](#references)[[2]](#references)</sup>

**Di seguito è riportato un riepilogo della ricerca [https://duo.com/labs/research/mdm-me-maybe](https://duo.com/labs/research/mdm-me-maybe). Consultalo per ulteriori dettagli tecnici!**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="overview-of-dep-and-mdm-binary-analysis"></span>Panoramica dell’analisi binaria di DEP e MDM

La ricerca ha analizzato i binari associati a DEP e MDM nelle versioni di macOS correnti all’epoca. I nomi e le responsabilità dei componenti possono cambiare da una versione all’altra:

- **`mdmclient`**: comunica con i server MDM e avvia le comunicazioni di verifica DEP nelle versioni di macOS precedenti alla 10.13.4.
- **`profiles`**: gestisce i profili di configurazione e avvia le comunicazioni di verifica DEP nelle versioni di macOS 10.13.4 e successive.
- **`cloudconfigurationd`**: gestisce le comunicazioni con l’API DEP e recupera i profili di iscrizione dei dispositivi.

Le comunicazioni di verifica DEP utilizzano le funzioni `CPFetchActivationRecord` e `CPGetActivationRecord` del framework privato Configuration Profiles per recuperare il record di attivazione; `CPFetchActivationRecord` si coordina con `cloudconfigurationd` tramite XPC.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tesla-protocol-and-absinthe-scheme-reverse-engineering"></span>Reverse engineering del protocollo Tesla e dello schema Absinthe

Durante la verifica DEP, `cloudconfigurationd` invia un payload JSON crittografato e firmato a _iprofiles.apple.com/macProfile_. Il payload include il numero di serie del dispositivo e l’azione «RequestProfileConfiguration». Lo schema di crittografia è denominato internamente «Absinthe». Svelare i meccanismi di questo schema è complesso e richiede numerosi passaggi; per questo si sono esplorati metodi alternativi per inserire numeri di serie arbitrari nella richiesta del record di attivazione.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="proxying-dep-requests"></span>Instradamento tramite proxy delle richieste DEP

I tentativi di intercettare e modificare le richieste DEP dirette a _iprofiles.apple.com_ usando strumenti come Charles Proxy sono stati ostacolati dalla crittografia del payload e dalle misure di sicurezza SSL/TLS. Tuttavia, abilitando la configurazione `MCCloudConfigAcceptAnyHTTPSCertificate` è possibile ignorare la convalida del certificato del server, anche se la natura crittografata del payload continua a impedire di modificare il numero di serie senza la chiave di decrittazione.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="instrumenting-system-binaries-interacting-with-dep"></span>Strumentazione dei binari di sistema che interagiscono con DEP

La strumentazione di binari di sistema come `cloudconfigurationd` richiede di disabilitare la protezione dell’integrità del sistema (SIP) in macOS. Con SIP disabilitata, è possibile usare strumenti come LLDB per collegarsi ai processi di sistema e, potenzialmente, modificare il numero di serie utilizzato nelle interazioni con l’API DEP. Questo metodo è preferibile perché evita le complessità legate ai diritti di accesso e alla firma del codice.<sup>[[1]](#references)</sup>

**Sfruttamento tramite strumentazione binaria:**
Modificare il payload della richiesta DEP prima della serializzazione JSON in `cloudconfigurationd` si è rivelato efficace. Il processo prevedeva:

1. Collegare LLDB a `cloudconfigurationd`.
2. Individuare il punto in cui viene recuperato il numero di serie del sistema.
3. Inserire nella memoria un numero di serie arbitrario prima che il payload venga cifrato e inviato.

Questo metodo ha permesso ai ricercatori di recuperare i profili DEP associati ai numeri di serie forniti e assegnati. Non ha reso valido un numero di serie arbitrario non assegnato.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="automating-instrumentation-with-python"></span>Automatizzare la strumentazione con Python

Il processo di sfruttamento è stato automatizzato usando Python con l'API LLDB, rendendo possibile inserire numeri di serie arbitrari a livello di codice e recuperare i profili DEP corrispondenti.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2025-revisit-rogue-enrollment-from-a-vm"></span>Riesame del 2025: iscrizione fraudolenta da una VM

La ricerca presentata a Black Hat Asia 2025 ha dimostrato che il problema originario del confine di fiducia può essere rilevante ancora oggi a livello **MDM**: invece di modificare `cloudconfigurationd` con LLDB, i ricercatori hanno eseguito macOS sotto QEMU/KVM con OpenCore e hanno fornito l'identità candidata tramite SMBIOS della VM. Lo stack di iscrizione di macOS, non modificato, ha quindi eseguito lo scambio cifrato con Apple. È quindi possibile verificare numeri di serie divulgati pubblicamente e candidati dall'aspetto valido senza possedere il Mac fisico corrispondente; perché la verifica vada a buon fine, il numero di serie deve comunque essere assegnato a un'organizzazione e il relativo processo di iscrizione deve essere autenticato in modo insufficiente.<sup>[[3]](#references)</sup>

Per un dispositivo di laboratorio autorizzato, i valori pertinenti di `PlatformInfo` in OpenCore includono un modello di prodotto e un numero di serie (nelle distribuzioni reali, anche ROM e UUID devono essere coerenti tra loro):<sup>[[3]](#references)</sup>

```xml
<key>SystemProductName</key>
<string>iMacPro1,1</string>
<key>SystemSerialNumber</key>
<string>AUTHORIZED_TEST_SERIAL</string>
```

La stessa ricerca ha individuato lo stato `CheckProfilesFetchRateLimit` nel file privato `/var/db/ConfigurationProfiles/Settings/.profilesDEPTimerCheck`. Poiché il controllo veniva mantenuto sul client, modificare i valori temporali memorizzati lo aggirava. Questi percorsi non sono documentati e variano a seconda della versione, ma sono utili punti di partenza per il reverse engineering quando si esamina una versione attuale di macOS:<sup>[[3]](#references)</sup>

```bash
sudo plutil -p /var/db/ConfigurationProfiles/Settings/.profilesDEPTimerCheck 2>/dev/null
sudo plutil -p /var/db/ConfigurationProfiles/Settings/.cloudConfigRecordFound 2>/dev/null
```

Il secondo artefatto può rivelare il record di attivazione memorizzato nella cache, indicando se il flusso usa un `ConfigurationURL` diretto o un `ConfigurationWebURL` autenticato. Verificate sia il flusso dichiarato sia gli eventuali endpoint legacy di iscrizione specifici per MDM: abilitare SSO solo nel flusso web principale non protegge un endpoint diretto parallelo. Per la sequenza completa del protocollo, consultate la [panoramica su MDM per macOS](README.md).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="post-enrollment-secret-hunting"></span>Ricerca di segreti dopo l'iscrizione

Un'iscrizione fraudolenta è solo il punto di ingresso. Dopo l'iscrizione, esaminate ogni profilo distribuito, criterio di bootstrap, configurazione del repository dei pacchetti, script di installazione degli agenti e voce self-service. La ricerca del 2025 ha recuperato esempi di credenziali Wi-Fi, password condivise di amministratore locale, URL firmati per l'archiviazione cloud, URL di webhook, dati di attivazione degli agenti di sicurezza e credenziali MDM/API. Una credenziale API del tenant inserita in uno script distribuito può trasformare un endpoint compromesso nel punto d’accesso ad altri dispositivi gestiti; cerca quindi sia nel file system attivo sia nei contenuti dei criteri scaricati o memorizzati nella cache.<sup>[[3]](#references)</sup>

Tra gli elementi utili da esaminare figurano:<sup>[[3]](#references)</sup>

- I payload `.mobileconfig` installati e il database dei profili di configurazione.
- Gli script e i pacchetti PreStage/bootstrap che creano account o installano agenti EDR/VPN.
- Gli URL dei repository di pacchetti Munki o di altri sistemi, in particolare le stringhe di query contenenti firme in stile bearer/SAS.
- I cataloghi self-service e le API dei criteri su cui si basano, incluse le route legacy che potrebbero non applicare i criteri SSO di registrazione.
- La cronologia della shell e l’output dei criteri memorizzato nella cache, cercando `password`, `token`, `secret`, `Authorization`, nomi host di webhook ed endpoint API dei fornitori.

### <span class="translation-source-anchor" id="hardening-the-trust-boundary"></span>Rafforzare il perimetro di fiducia

Considera il numero di serie un attributo di inventario/instradamento, **non** una prova di possesso. Richiedi l’autenticazione dell’utente per la registrazione e il self-service, genera password di amministratore locale univoche per ogni dispositivo e non inserire mai credenziali API del tenant o segreti infrastrutturali riutilizzabili nei profili o negli script. Mantieni qualsiasi token di bootstrap inevitabile di breve durata e limitato alla singola azione e al dispositivo da configurare.<sup>[[3]](#references)</sup>

Sui Mac con chip Apple silicon che eseguono macOS 14 o versioni successive, l’attestazione del dispositivo gestito può associare crittograficamente l’identità al Secure Enclave. L’attestazione basata sulla radice di fiducia Apple può includere un nonce aggiornato, oltre al numero di serie, all’UDID, alla versione del sistema operativo, allo stato SIP e allo stato di avvio sicuro; ACME può quindi rilasciare un’identità client vincolata all’hardware. Usa tale identità per proteggere il canale MDM e controllare l’accesso a certificati di alto valore, alla VPN e ad altre risorse, mantenendo separata l’autenticazione dell’utente, poiché l’attestazione del dispositivo prova l’identità del dispositivo, non quella dell’operatore.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="potential-impacts-of-dep-and-mdm-vulnerabilities"></span>Possibili impatti delle vulnerabilità DEP e MDM

La ricerca ha evidenziato notevoli problemi di sicurezza:

1. **Divulgazione di informazioni**: fornendo un numero di serie registrato nel DEP, è possibile recuperare informazioni sensibili dell’organizzazione contenute nel profilo DEP.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Duo Labs — MDM Me Maybe: sicurezza del programma di registrazione dei dispositivi](https://duo.com/labs/research/mdm-me-maybe)
- [2] [Distribuzione delle piattaforme Apple — Registrazione automatizzata dei dispositivi](https://support.apple.com/guide/deployment/automated-device-enrollment-and-mdm-dep73069dd57/web)
- [3] [Black Hat Asia 2025 — Sindrome dell’impostore: violare gli MDM Apple tramite registrazioni di dispositivi fraudolente](https://i.blackhat.com/Asia-25/Asia-25-Molnar-Impostor-Syndrome-Hacking-Apple-MDMs.pdf)
- [4] [Sicurezza delle piattaforme Apple — Attestazione del dispositivo gestito](https://support.apple.com/guide/security/managed-device-attestation-sec8a37b4cb2/web)
{{#include ../../../banners/hacktricks-training.md}}
