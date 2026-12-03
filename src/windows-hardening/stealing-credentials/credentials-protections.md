# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Protezione delle credenziali di Windows

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Il protocollo [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), introdotto con Windows XP, è progettato per l'autenticazione tramite il protocollo HTTP ed è **abilitato per impostazione predefinita da Windows XP a Windows 8.0 e da Windows Server 2003 a Windows Server 2012**. Questa impostazione predefinita comporta la **memorizzazione delle password in testo normale in LSASS** (Local Security Authority Subsystem Service). Un utente malintenzionato può usare Mimikatz per **estrarre queste credenziali** eseguendo:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Per **attivare o disattivare questa funzionalità**, le chiavi del Registro di sistema _**UseLogonCredential**_ e _**Negotiate**_ in _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ devono essere impostate su "1". Se queste chiavi sono **assenti o impostate su "0"**, WDigest è **disabilitato**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>Protezione LSA (processi protetti PP e PPL)

**Protected Process (PP)** e **Protected Process Light (PPL)** sono **protezioni a livello kernel di Windows** progettate per impedire l'accesso non autorizzato a processi sensibili come **LSASS**. Introdotto in **Windows Vista**, il **modello PP** è stato creato originariamente per applicare il **DRM** e consentiva la protezione solo dei file binari firmati con uno **speciale certificato multimediale** . Un processo contrassegnato come **PP** è accessibile solo da altri processi che sono **anch'essi PP** e hanno un **livello di protezione uguale o superiore**; anche in tal caso, l'accesso è **limitato** , a meno che non sia esplicitamente consentito.

**PPL**, introdotto in **Windows 8.1**, è una versione più flessibile di PP. Consente **un più ampio ventaglio di casi d'uso** (ad esempio, LSASS e Defender) introducendo **"livelli di protezione"** basati sul campo **EKU (Enhanced Key Usage) della firma digitale** . Il livello di protezione è memorizzato nel campo `EPROCESS.Protection`, una struttura `PS_PROTECTION` che contiene:
- **Tipo** (`Protected` o `ProtectedLight`)
- **Firmatario** (ad esempio, `WinTcb`, `Lsa`, `Antimalware` e così via)

Questa struttura è memorizzata in un singolo byte e determina **chi può accedere a chi**:
- **I firmatari con valori più alti possono accedere a quelli con valori più bassi**
- **I processi PPL non possono accedere ai processi PP**
- **I processi non protetti non possono accedere ad alcun processo PPL o PP**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Cosa occorre sapere dal punto di vista offensivo

- Quando **LSASS viene eseguito come PPL**, i tentativi di aprirlo con `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` da un normale contesto amministrativo **non vanno a buon fine con `0x5 (Access Denied)`**, anche se `SeDebugPrivilege` è abilitato.
- Puoi **verificare il livello di protezione di LSASS** usando strumenti come Process Hacker o leggendo a livello programmatico il valore `EPROCESS.Protection`.
- In genere LSASS avrà `PsProtectedSignerLsa-Light` (`0x41`), accessibile **solo dai processi firmati con un signer di livello superiore**, come `WinTcb` (`0x61` o `0x62`).
- PPL è una **restrizione limitata allo spazio utente**; **il codice a livello kernel può aggirarla completamente**.
- Il fatto che LSASS sia protetto da PPL **non impedisce l'estrazione delle credenziali se puoi eseguire shellcode nel kernel** o **sfruttare un processo con privilegi elevati e accesso adeguato**.
- **Impostare o rimuovere PPL** richiede un riavvio o modifiche alle **impostazioni di Secure Boot/UEFI**, che possono mantenere l'impostazione PPL anche dopo aver annullato le modifiche al registro.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Creare un processo PPL all'avvio (API documentata)

Windows mette a disposizione un metodo documentato per richiedere un livello Protected Process Light per un processo figlio durante la creazione, utilizzando l'elenco degli attributi di avvio estesi. Ciò non aggira i requisiti di firma: l'immagine di destinazione deve essere firmata per la classe di signer richiesta.

Flusso minimo in C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Note e limitazioni:
- Usa `STARTUPINFOEX` con `InitializeProcThreadAttributeList` e `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, quindi passa `EXTENDED_STARTUPINFO_PRESENT` a `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Il `DWORD` di protezione può essere impostato su costanti come `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` o `PROTECTION_LEVEL_LSA_LIGHT`.
- Il processo figlio viene avviato come PPL solo se la sua immagine è firmata per quella classe di signer; altrimenti la creazione del processo non riesce, in genere con `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Non si tratta di un aggiramento: è un'API supportata, destinata alle immagini firmate in modo appropriato. È utile per rafforzare la sicurezza degli strumenti o convalidare configurazioni protette da PPL.

Esempio di CLI con un loader minimale:<sup>[[1]](#references)</sup>
- Signer antimalware: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- Signer LSA-light: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Opzioni per aggirare le protezioni PPL:**

Se vuoi eseguire il dump di LSASS nonostante PPL, hai 3 opzioni principali:
1. **Usare un driver kernel firmato (ad es. Mimikatz + mimidrv.sys)** per **rimuovere il flag di protezione di LSASS**:

![Output del driver mimidrv di Mimikatz che mostra l'interazione con la protezione delle credenziali](../../images/mimidrv.png)

2. **Usare un driver vulnerabile di propria scelta (BYOVD)** per eseguire codice kernel personalizzato e disattivare la protezione. Strumenti come **PPLKiller**, **gdrv-loader** o **kdmapper** rendono tutto questo possibile.
3. **Sottrarre un handle LSASS esistente** da un altro processo che lo ha aperto (ad es. un processo antivirus), quindi **duplicarlo** nel proprio processo. Questa è la base della tecnica `pypykatz live lsa --method handledup`.
4. **Abusare di un processo con privilegi elevati** che consenta di caricare codice arbitrario nel proprio spazio di indirizzamento o all'interno di un altro processo privilegiato, aggirando di fatto le restrizioni PPL. Puoi vedere un esempio in [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) o [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Verifica lo stato corrente della protezione LSA (PPL/PP) per LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Quando si esegue **`mimikatz privilege::debug sekurlsa::logonpasswords`**, probabilmente si verificherà un errore con codice `0x00000005` a causa di questa protezione.

- Per ulteriori informazioni su questo controllo, consulta [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard**, una funzionalità esclusiva di **Windows 10 (edizioni Enterprise ed Education)**, migliora la sicurezza delle credenziali del computer utilizzando **Virtual Secure Mode (VSM)** e **Virtualization Based Security (VBS)**. Sfrutta le estensioni di virtualizzazione della CPU per isolare i processi chiave in uno spazio di memoria protetto, al riparo dal sistema operativo principale. Questo isolamento garantisce che persino il kernel non possa accedere alla memoria in VSM, proteggendo efficacemente le credenziali da attacchi come **pass-the-hash**. L'**Autorità di sicurezza locale (LSA)** opera in questo ambiente sicuro come trustlet, mentre il processo **LSASS** nel sistema operativo principale funge semplicemente da comunicatore con la LSA di VSM.

Per impostazione predefinita, **Credential Guard** non è attivo e richiede l'attivazione manuale all'interno dell'organizzazione. È fondamentale per migliorare la protezione da strumenti come **Mimikatz**, che incontrano ostacoli nell'estrazione delle credenziali. Tuttavia, è ancora possibile sfruttare le vulnerabilità aggiungendo **Provider di supporto per la sicurezza (SSP)** personalizzati per acquisire le credenziali in chiaro durante i tentativi di accesso.

Per verificare lo stato di attivazione di **Credential Guard**, è possibile controllare la chiave del registro _**LsaCfgFlags**_ in _**HKLM\System\CurrentControlSet\Control\LSA**_ . Il valore "**1**" indica l'attivazione con **blocco UEFI**, "**2**" senza blocco e "**0**" indica che la funzionalità non è abilitata. Questo controllo del registro, pur essendo un forte indicatore, non è l'unico passaggio necessario per abilitare Credential Guard. Online sono disponibili istruzioni dettagliate e uno script PowerShell per abilitare questa funzionalità.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Per una panoramica completa e istruzioni su come abilitare **Credential Guard** in Windows 10 e sulla sua attivazione automatica nei sistemi compatibili con **Windows 11 Enterprise ed Education (versione 22H2)**, consulta la [documentazione Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Ulteriori informazioni sull'implementazione di SSP personalizzati per acquisire le credenziali sono disponibili in [questa guida](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>Modalità RDP RestrictedAdmin

**Windows 8.1 e Windows Server 2012 R2** hanno introdotto diverse nuove funzionalità di sicurezza, tra cui la _**modalità Restricted Admin per RDP**_. Questa modalità è stata progettata per migliorare la sicurezza riducendo i rischi associati agli attacchi [**pass the hash**](https://blog.ahasayen.com/pass-the-hash/).

Tradizionalmente, quando ci si connette a un computer remoto tramite RDP, le credenziali vengono archiviate nel computer di destinazione. Ciò comporta un rischio significativo per la sicurezza, soprattutto quando si utilizzano account con privilegi elevati. Tuttavia, con l'introduzione della _**modalità Restricted Admin**_, questo rischio si riduce notevolmente.

Quando si avvia una connessione RDP usando il comando **mstsc.exe /RestrictedAdmin**, l'autenticazione al computer remoto avviene senza che le credenziali vengano archiviate su di esso. Questo approccio garantisce che, in caso di infezione da malware o se un utente malintenzionato riesce ad accedere al server remoto, le credenziali non vengano compromesse, poiché non sono memorizzate sul server.

È importante notare che in modalità **Amministrazione con restrizioni**, i tentativi di accedere alle risorse di rete dalla sessione RDP non utilizzeranno le credenziali personali; verrà invece utilizzata l'**identità del computer** .

Questa funzionalità segna un importante passo avanti nella sicurezza delle connessioni desktop remoto e nella protezione delle informazioni sensibili dall'esposizione in caso di violazione della sicurezza.

![Diagramma della memoria RAM di Windows nel contesto dell'estrazione delle credenziali](../../images/RAM.png)

Per informazioni più dettagliate, visita [questa risorsa](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Credenziali memorizzate nella cache

Windows protegge le **credenziali di dominio** tramite la **Local Security Authority (LSA)**, supportando i processi di accesso con protocolli di sicurezza come **Kerberos** e **NTLM**. Una funzionalità fondamentale di Windows consiste nella possibilità di memorizzare nella cache gli **ultimi dieci accessi al dominio** , per consentire agli utenti di accedere comunque ai propri computer anche quando il **controller di dominio è offline**—un vantaggio per chi usa un portatile e si trova spesso lontano dalla rete aziendale.

Il numero di accessi memorizzati nella cache può essere modificato tramite una specifica **chiave del Registro di sistema o un criterio di gruppo**. Per visualizzare o modificare questa impostazione, si utilizza il comando seguente:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

L'accesso a queste credenziali memorizzate nella cache è strettamente controllato: solo l'account **SYSTEM** dispone delle autorizzazioni necessarie per visualizzarle. Gli amministratori che devono accedere a queste informazioni devono farlo con i privilegi dell'utente SYSTEM. Le credenziali sono memorizzate in: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

È possibile utilizzare **Mimikatz** per estrarre queste credenziali memorizzate nella cache con il comando `lsadump::cache`.

Per ulteriori dettagli, la [fonte](http://juggernaut.wikidot.com/cached-credentials) originale offre informazioni complete.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Utenti protetti

L'appartenenza al **gruppo Utenti protetti** offre diversi miglioramenti della sicurezza, garantendo agli utenti un livello di protezione più elevato contro il furto e l'uso improprio delle credenziali:

- **Delega delle credenziali (CredSSP)**: anche se l'impostazione dei Criteri di gruppo **Consenti la delega delle credenziali predefinite** è abilitata, le credenziali in testo normale degli Utenti protetti non verranno memorizzate nella cache.
- **Windows Digest**: a partire da **Windows 8.1 e Windows Server 2012 R2**, il sistema non memorizzerà nella cache le credenziali in testo normale degli Utenti protetti, indipendentemente dallo stato di Windows Digest.
- **NTLM**: il sistema non memorizzerà nella cache le credenziali in testo normale degli Utenti protetti né le funzioni unidirezionali NT (NTOWF).
- **Kerberos**: per gli Utenti protetti, l'autenticazione Kerberos non genererà chiavi **DES** o **RC4**, né memorizzerà nella cache credenziali in testo normale o chiavi a lungo termine oltre all'acquisizione iniziale del Ticket-Granting Ticket (TGT).
- **Accesso offline**: al momento dell'accesso o dello sblocco non verrà creato un verificatore memorizzato nella cache per gli Utenti protetti; pertanto, l'accesso offline non è supportato per questi account.

Queste protezioni si attivano non appena un utente appartenente al **gruppo Utenti protetti** accede al dispositivo. In questo modo si garantisce l'attivazione di misure di sicurezza fondamentali per proteggersi dai diversi metodi di compromissione delle credenziali.

Per informazioni più dettagliate, consulta la [documentazione](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group) ufficiale.<sup>[[10]](#references)</sup>

**Tabella tratta da** [**la documentazione**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003 versione RTM | Windows Server 2003 SP1 o versioni successive | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Operatori account       | Operatori account        | Operatori account                                                             | Operatori account            |
| Amministratore           | Amministratore            | Amministratore                                                                 | Amministratore                |
| Amministratori          | Amministratori           | Amministratori                                                                | Amministratori               |
| Operatori di backup        | Operatori di backup         | Operatori di backup                                                              | Operatori di backup             |
| Certificatori         |                          |                                                                               |                              |
| Amministratori di dominio           | Amministratori di dominio            | Amministratori di dominio                                                                 | Amministratori di dominio                |
| Controller di dominio      | Controller di dominio       | Controller di dominio                                                            | Controller di dominio           |
| Amministratori dell'organizzazione       | Amministratori dell'organizzazione        | Amministratori dell'organizzazione                                                             | Amministratori dell'organizzazione            |
|                         |                          |                                                                               | Amministratori delle chiavi dell'organizzazione        |
|                         |                          |                                                                               | Amministratori delle chiavi                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Operatori di stampa         | Operatori di stampa          | Operatori di stampa                                                               | Operatori di stampa              |
|                         |                          | Controller di dominio di sola lettura                                                  | Controller di dominio di sola lettura |
| Replicatore              | Replicatore               | Replicatore                                                                    | Replicatore                   |
| Amministratori dello schema           | Amministratori dello schema            | Amministratori schema                                                                 | Amministratori schema                |
| Operatori server        | Operatori server         | Operatori server                                                              | Operatori server             |

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [CreateProcessAsPPL – launcher di processi PPL minimale](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Struttura STARTUPINFOEX (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – contesto e funzionamento interno](https://itm4n.github.io/lsass-runasppl/)
- [6] [Modalità Amministrazione limitata per RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Credenziali memorizzate nella cache - Wiki Juggernaut AppSec](http://juggernaut.wikidot.com/cached-credentials)
- [8] [Autenticazione WDigest (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Gestire Windows Defender Credential Guard (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Gruppo di sicurezza Utenti protetti (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Appendice C: account e gruppi protetti in Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
