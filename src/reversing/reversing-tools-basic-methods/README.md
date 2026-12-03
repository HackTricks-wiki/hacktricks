# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Strumenti di reverse engineering e metodi di base

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>Strumenti di reverse engineering basati su ImGui

Software:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>Automazione di WinDbg in modalità utente

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Analisi delle macro nei documenti Office

Per i documenti Office sospetti, esamina [il codice spazzatura delle macro VBA e i controlli UserForm nascosti](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Flusso di controllo guidato dalle eccezioni di Windows

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Debug del kernel di Windows

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Decompiler Wasm / compilatore Wat

Online:

- Usa [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) per **decompilare** da wasm (binario) a wat (testo leggibile)
- Usa [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) per **compilare** da wat a wasm
- Puoi provare anche [web-wasmdec](https://wwwg.github.io/web-wasmdec/) per la decompilazione.

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Bytecode memorizzato nella cache di Node.js / V8

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Payload virtualizzati e macchine virtuali personalizzate

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>Decompiler .NET

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek è un decompiler che **decompila ed esamina diversi formati**, tra cui **librerie** (.dll), **file di metadati di Windows** (.winmd) ed **eseguibili** (.exe). Una volta decompilato, un assembly può essere salvato come progetto di Visual Studio (.csproj).

Il vantaggio è che, se è necessario recuperare il codice sorgente mancante da un assembly legacy, questa operazione può far risparmiare tempo. Inoltre, dotPeek offre una comoda navigazione nel codice decompilato, rendendolo uno degli strumenti ideali per l'**analisi degli algoritmi Xamarin.**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Grazie a un modello di componenti aggiuntivi completo e a un'API che estende lo strumento per adattarlo alle tue esigenze specifiche, .NET Reflector fa risparmiare tempo e semplifica lo sviluppo. Vediamo la vasta gamma di servizi di reverse engineering offerti da questo strumento:

- Fornisce informazioni sul flusso dei dati attraverso una libreria o un componente
- Fornisce informazioni sull'implementazione e l'utilizzo dei linguaggi e dei framework .NET
- Individua funzionalità non documentate e non esposte per sfruttare al meglio le API e le tecnologie utilizzate.
- Individua le dipendenze e i diversi assembly
- Individua con precisione la posizione degli errori nel codice, nei componenti di terze parti e nelle librerie.
- Esegue il debug direttamente nel codice sorgente di tutto il codice .NET con cui lavori.

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) e [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Plugin ILSpy per Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode): puoi usarlo con qualsiasi sistema operativo (puoi installarlo direttamente da VSCode, senza bisogno di scaricare il repository Git. Fai clic su **Estensioni** e **cerca ILSpy**).\
Se devi **decompilare**, **modificare** e **ricompilare** , puoi usare [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) oppure un fork che viene mantenuto attivamente, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (**Fai clic con il pulsante destro del mouse -> Modifica metodo** per modificare qualcosa all'interno di una funzione).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Ispezione gestita senza esecuzione con REA

**REA** può ispezionare i metadati PE/CLI e il CIL senza caricare l'assembly. Inizia dall'identità dell'artefatto, quindi esamina i membri e i limiti nativi dichiarati; è utile per analizzare chiamate sospette prima di usare un decompilatore o eseguire il programma.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Per confrontare le versioni, `compare_managed_members` usa l'identità grezza di CIL/firma e le impronte digitali delle istruzioni decodificate, invece di considerare stabili i token dei metadati tra una build e l'altra. Una dichiarazione P/Invoke non dimostra che sia stato eseguito codice nativo; `verify_managed_native_boundaries` richiede prove corrispondenti di un'esportazione nativa o di una funzione per verificare quel limite. Conserva insieme al risultato l'hash dell'artefatto, l'MVID e le mappature non risolte.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>Registrazione di log con DNSpy

Per fare in modo che **DNSpy registri alcune informazioni in un file**, puoi usare questo frammento di codice:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>Debug con DNSpy

Per eseguire il debug del codice con DNSpy, devi:

Per prima cosa, modifica gli **attributi dell'assembly** relativi al **debug**:

![Registrazione di log con DNSpy - Debug con DNSpy: Per prima cosa, modifica gli attributi dell'assembly relativi al debug](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Quindi fai clic su **Compila**:

![Registrazione di log con DNSpy - Debug con DNSpy: Quindi fai clic su Compila](<../../images/image (314) (1).png>)

Quindi salva il nuovo file tramite _**File >> Salva modulo...**_:

![Registrazione di log con DNSpy - Debug con DNSpy: Quindi salva il nuovo file tramite File Salva modulo](<../../images/image (602).png>)

Questo è necessario perché, in caso contrario, durante l'**esecuzione** verranno applicate al codice diverse **ottimizzazioni** e potrebbe accadere che, durante il debug, un **punto di interruzione non venga mai raggiunto** o che alcune **variabili non esistano**.

Quindi, se la tua applicazione .NET viene **eseguita** da **IIS** , puoi **riavviarla** con:

```
iisreset /noforce
```

Quindi, per avviare il debug, chiudi tutti i file aperti e, nella **scheda Debug** , seleziona **Associa al processo...**:

![Registrazione con DNSpy - Debugging con DNSpy: quindi, per avviare il debugging, chiudi tutti i file aperti e, nella scheda Debug, seleziona Attach to Process](<../../images/image (318).png>)

Quindi seleziona **w3wp.exe** per collegarti al **server IIS** e fai clic su **attach**:

![Registrazione con DNSpy - Debugging con DNSpy: quindi seleziona w3wp.exe per collegarti al server IIS e fai clic su attach](<../../images/image (113).png>)

Ora che stiamo eseguendo il debugging del processo, è il momento di interromperlo e caricare tutti i moduli. Per prima cosa fai clic su _Debug >> Break All_ , quindi fai clic su _**Debug >> Windows >> Modules**_:

![Registrazione con DNSpy - Debugging con DNSpy: ora che stiamo eseguendo il debugging del processo, è il momento di interromperlo e caricare tutti i moduli. Per prima cosa fai clic su Debug Break All, quindi fai clic su Debug Windows Modules](<../../images/image (132).png>)

![Registrazione con DNSpy - Debugging con DNSpy: ora che stiamo eseguendo il debugging del processo, è il momento di interromperlo e caricare tutti i moduli. Per prima cosa fai clic su Debug Break All, quindi fai clic su Debug Windows Modules](<../../images/image (834).png>)

Fai clic su un modulo qualsiasi in **Modules** e seleziona **Open All Modules**:

![Registrazione con DNSpy - Debugging con DNSpy: fai clic su un modulo qualsiasi in Modules e seleziona Open All Modules](<../../images/image (922).png>)

Fai clic con il pulsante destro del mouse su un modulo qualsiasi in **Assembly Explorer** e fai clic su **Sort Assemblies**:

![Registrazione con DNSpy - Debugging con DNSpy: fai clic con il pulsante destro del mouse su un modulo qualsiasi in Assembly Explorer e fai clic su Sort Assemblies](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Decompilatore Java

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>Debugging delle DLL

### <span class="translation-source-anchor" id="using-ida"></span>Uso di IDA

- **Carica rundll32** (64 bit in C:\Windows\System32\rundll32.exe e 32 bit in C:\Windows\SysWOW64\rundll32.exe)
- Seleziona il debugger **Windbg**
- Seleziona «**Suspend on library load/unload**»

![Debugging delle DLL - Uso di IDA: seleziona « Suspend on library load/unload »](<../../images/image (868).png>)

- Configura i **parametri** dell'esecuzione inserendo il **percorso della DLL** e la funzione che vuoi chiamare:

![Debugging delle DLL - Uso di IDA: configura i parametri dell'esecuzione inserendo il percorso della DLL e la funzione che vuoi chiamare](<../../images/image (704).png>)

Quindi, quando avvii il debugging, **l'esecuzione si interromperà al caricamento di ogni DLL**; quando rundll32 caricherà la tua DLL, l'esecuzione si interromperà.

Questo metodo si interrompe in corrispondenza degli eventi di caricamento dei moduli, ma raggiungere il punto di ingresso della DLL caricata è meno diretto rispetto al flusso di lavoro con x64dbg descritto di seguito.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>Uso di x64dbg/x32dbg

- **Carica rundll32** (64 bit in C:\Windows\System32\rundll32.exe e 32 bit in C:\Windows\SysWOW64\rundll32.exe)
- **Modifica la riga di comando** (_File --> Change Command Line_ ) e imposta il percorso della DLL e la funzione che vuoi chiamare, ad esempio: «C:\Windows\SysWOW64\rundll32.exe» «Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll»,DLLMain
- Modifica _Options --> Settings_ e seleziona «**DLL Entry**».
- Quindi **avvia l’esecuzione**: il debugger si fermerà a ogni DLL main e, a un certo punto, **si fermerà all’Entry della tua DLL**. Da lì, cerca i punti in cui vuoi inserire un breakpoint.

Nota che, quando l’esecuzione viene interrotta per qualsiasi motivo in win64dbg, puoi vedere **in quale codice ti trovi** guardando nella **parte superiore della finestra di win64dbg**:

![Using IDA - Using x64dbg/x32dbg: Nota che, quando l’esecuzione viene interrotta per qualsiasi motivo in win64dbg, puoi vedere in quale codice ti trovi guardando nella parte superiore della finestra di win64dbg](<../../images/image (842).png>)

Questo indicatore conferma che l’esecuzione si è fermata all’interno della DLL che vuoi sottoporre a debug.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>Applicazioni GUI / videogiochi

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) è un programma utile per trovare dove sono salvati nella memoria i valori importanti di un gioco in esecuzione e modificarli. Ulteriori informazioni:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) è un’interfaccia front-end e uno strumento di reverse engineering per GNU Project Debugger (GDB), pensato per i giochi. Tuttavia, può essere usato per qualsiasi attività relativa al reverse engineering.

[**Decompiler Explorer**](https://dogbolt.org/) è un’interfaccia web per diversi decompilatori. Questo servizio web consente di confrontare l’output di vari decompilatori su eseguibili di piccole dimensioni.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Decrittazione dei PCK di Godot e recupero dei progetti

Per un gioco Godot distribuito, individua il suo PCK in un file `.pck` autonomo, in un pacchetto aggiunto all’eseguibile o incorporato al suo interno, oppure nella directory `assets` di un APK. [gore](https://github.com/figurophobia/gore) può esaminare ed estrarre il pacchetto, mentre per ricostruire completamente gli script e le risorse sono necessari GDRE Tools (`gore setup` li installa, oppure usa `--gdre`). Per questo flusso di lavoro, lo strumento supporta i formati PCK v2–v4 di Godot 4.x; è in grado di rilevare le intestazioni v1, ma per v1 è necessaria una chiave fornita dall’utente.<sup>[[25]](#references)</sup>

Il recupero automatico della chiave richiede una tabella dei file crittografata; se sono crittografati solo i contenuti dei file, fornisci invece una chiave nota. Un tentativo di recupero non riuscito non dimostra che il pacchetto non sia crittografato.<sup>[[28]](#references)</sup>

La ricerca della chiave **non** è un attacco allo spazio delle chiavi AES-256. Una tabella dei file crittografata rivela l’MD5 del testo in chiaro, la lunghezza del testo in chiaro, l’IV e il testo cifrato AES-256-CFB.<sup>[[27]](#references)</sup> `gore` prova come chiavi candidate finestre di 32 byte dell’eseguibile del gioco o dei file adiacenti. Filtra le chiavi candidate in base alla lunghezza e al prefisso plausibili dei percorsi decrittati, quindi verifica i risultati della scansione binaria decrittando l’intera tabella e controllandone l’MD5.<sup>[[26]](#references)[[28]](#references)</sup> Cerca prima nelle sezioni di dati inizializzati PE/ELF e, se necessario, esegue una scansione dell’intero file; `--scan` aggiunge altri file candidati.<sup>[[28]](#references)</sup>

Se non viene trovata una chiave incorporata, viene provato un breve elenco di password integrato; `--wordlist` permette di specificare altri candidati. Ogni password viene provata nella rappresentazione della chiave derivata dalla password usata dal motore, come valore letterale con riempimento di zeri oppure come chiave di 64 caratteri esadecimali. A differenza dei risultati della scansione binaria, in questa implementazione i risultati ottenuti con una wordlist superano soltanto il filtro sulla struttura dei percorsi. Verificali aprendo il pacchetto e controllando le risorse estratte.<sup>[[26]](#references)[[28]](#references)</sup>

Una volta disponibile localmente il file del gioco, scegli la fase necessaria per l’analisi. `recover` usa GDRE per ricostruire un progetto apribile, mentre `extract` si limita a estrarre i file grezzi. `key` stampa una chiave candidata da usare con un altro strumento.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Indagine nativa basata su prove con REA

**REA** rende disponibili le analisi di Hopper, Ghidra e IDA tramite CLI e MCP. Richiede Node.js 22.x (almeno 22.19), 24.x (almeno 24.11) o 26+, oltre a npm. Configura prima un provider nativo esistente; controlla `rea providers --json` e seleziona esplicitamente un provider se più di uno supporta l'obiettivo. Sostituisci `0x1000` qui sotto con il nome o l'indirizzo di una funzione osservata nell'inventario.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Parti da una stringa caratteristica o da un simbolo, segui i riferimenti e i chiamanti, quindi esamina il dossier della funzione selezionata e il pseudocodice con `rea decompile`. REA associa una sessione al provider selezionato, invece di sostituirlo silenziosamente in caso di errore. Per query ripetibili, `--snapshot PATH` riutilizza solo i byte dell'artefatto, il provider, le impostazioni, l'operazione e i parametri corrispondenti; uno snapshot è una cache locale, non un database del provider salvato. Conserva le prove restituite e gli elementi esplicitamente sconosciuti, invece di trattare percorsi dedotti o il testo del decompilatore come codice sorgente originale.<sup>[[16]](#references)[[18]](#references)</sup>

Per i punti di ingresso JavaScript/Electron che conducono agli add-on nativi, consulta [Applicazioni desktop Electron](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea).

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Analisi scriptata di IDA e Ghidra con un bridge TCP locale

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) viene eseguito all'interno di un database IDA o di un programma CodeBrowser di Ghidra **già aperto** e consente a uno script separato di interrogare e modificare il database di analisi. Esegui `ID_Server.py` dalla CLI Python di IDA (`import ID_Server`) oppure `Ghidra_Server.py` dallo Script Manager di Ghidra. IDA si associa a `127.0.0.1` a partire dalla porta `5073` e controlla le porte successive. Lo script attuale di Ghidra parte dalla porta `5093` e prova dieci porte fino a `5102`; il socket Java si associa all'indirizzo wildcard, non solo all'interfaccia di loopback. Prima di connetterti, controlla la porta indicata dall'istanza. A differenza di un analizzatore headless, questo bridge opera sul programma attualmente aperto in quella istanza della GUI.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Invia **un comando per connessione, terminato da un carattere di nuova riga** , e leggi la risposta, anch'essa terminata da un carattere di nuova riga. Il risultato è normalmente JSON. Ad esempio, dopo aver trovato un'API importata pertinente a un percorso di input, `IMPORTXREF` individua i punti in cui viene chiamata; `DECOMP_XREF` decompila quindi in batch i chiamanti di un indirizzo selezionato. `FUNC` esamina una funzione, mentre `PCODE` restituisce la rappresentazione intermedia del decompilatore. Usa l'indirizzo del database attivo, non uno copiato da un binario con una base di caricamento diversa. L'esempio seguente usa la porta predefinita di IDA; per Ghidra, usa la porta indicata dal suo script.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

Lo stesso canale può **modificare il database di analisi**: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` e `PATCH` modificano nomi, tipi, definizioni di strutture, limiti delle funzioni o byte memorizzati. `PATCH` è una modifica al database, **non** una prova di una patch applicata a un processo in esecuzione. Nessuno dei due listener documenta l'autenticazione. IDA è limitato all'interfaccia di loopback, ma Ghidra potrebbe essere raggiungibile tramite interfacce di rete; limita l'accesso al listener di Ghidra quando lo usi. `QUIT` arresta entrambi i listener, e IDA espone anche `ida_bridge_stop()`.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM e MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Shellcode

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Debug del shellcode con BlobRunner

[**BlobRunner**](https://github.com/OALabs/BlobRunner) alloca lo **shellcode**, ne stampa l’**indirizzo di memoria** e mette in pausa l’esecuzione.\
Collega un debugger, ad esempio IDA o x64dbg, imposta un breakpoint all’indirizzo stampato e riprendi l’esecuzione per eseguire il debug dello shellcode.

La pagina delle release su GitHub contiene gli archivi ZIP con le versioni compilate: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Puoi trovare una versione leggermente modificata di BlobRunner al link seguente. Per compilarlo, ti basta **creare un progetto C/C++ in Visual Studio Code, copiare e incollare il codice e compilarlo**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Debug dello shellcode con jmp2it

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) è simile a BlobRunner. Alloca lo shellcode ed entra in un ciclo infinito. Collega il debugger, riprendi l’esecuzione per **2–5 secondi**, mettila in pausa all’interno del ciclo e avanza fino alla chiamata successiva, che trasferisce l’esecuzione allo shellcode allocato.

![Debugger in pausa nel ciclo infinito di jmp2it, immediatamente prima della chiamata allo shellcode allocato](<../../images/image (509).png>)

Puoi scaricare una versione compilata di [jmp2it nella pagina delle release](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Debug dello shellcode con Cutter

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) è l’interfaccia grafica di radare. Con Cutter puoi emulare lo shellcode e analizzarlo dinamicamente.

Nota che Cutter consente di scegliere «Open File» e «Open Shellcode». Nel mio caso, quando ho aperto lo shellcode come file, lo ha decompilato correttamente, mentre quando l’ho aperto come shellcode non ci è riuscito:

![Cutter mostra risultati di analisi diversi aprendo gli stessi byte come file o come shellcode](<../../images/image (562).png>)

Per avviare l’emulazione nel punto desiderato, imposta lì un breakpoint: a quanto pare Cutter avvierà automaticamente l’emulazione da quel punto:

![Impostazione di un breakpoint nel punto di ingresso desiderato dello shellcode prima di avviare l’emulazione di Cutter](<../../images/image (589).png>)

![Emulatore di Cutter in pausa sul breakpoint selezionato dello shellcode](<../../images/image (387).png>)

Ad esempio, puoi visualizzare lo stack in un dump esadecimale:

![Visualizzazione dello stack dello shellcode emulato nel dump esadecimale di Cutter](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Deoffuscare lo shellcode e individuare le funzioni eseguite

Dovresti provare [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152).\
Ti dirà, ad esempio, **quali funzioni** usa lo shellcode e se si sta **decodificando** in memoria.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg include anche un launcher grafico che consente di selezionare le opzioni desiderate ed eseguire lo shellcode

![Launcher grafico di scDbg per selezionare le opzioni di emulazione e tracciamento dello shellcode](<../../images/image (258).png>)

L’opzione **Create Dump** scarica lo shellcode finale se viene apportata dinamicamente in memoria una modifica allo shellcode (utile per scaricare lo shellcode decodificato). L’opzione **start offset** può essere utile per avviare lo shellcode da un offset specifico. L’opzione **Debug Shell** è utile per eseguire il debug dello shellcode usando il terminale di scDbg (tuttavia, per questo scopo trovo più valide le opzioni spiegate in precedenza, perché consentono di usare Ida o x64dbg).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Disassemblaggio con CyberChef

Carica il file dello shellcode come input e usa la seguente ricetta per decompilarlo: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>Deoffuscazione dell’offuscamento MBA

L’offuscamento **Mixed Boolean-Arithmetic (MBA)** nasconde espressioni semplici come `x + y` dietro formule che combinano operatori aritmetici (`+`, `-`, `*`) e bit a bit (`&`, `|`, `^`, `~`, shift). L’aspetto importante è che queste identità sono in genere corrette solo con l’**aritmetica modulare a larghezza fissa**, quindi riporti e overflow sono rilevanti:

```c
(x ^ y) + 2 * (x & y) == x + y
```

Se semplifichi questo tipo di espressione con strumenti di algebra generica, puoi facilmente ottenere un risultato errato, perché la semantica della larghezza in bit è stata ignorata.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Procedura pratica

1. **Mantieni la larghezza originale in bit** del codice sollevato/IR/output del decompilatore (`8/16/32/64` bit).
2. **Classifica l’espressione** prima di provare a semplificarla:
   - **Lineare**: somme ponderate di atomi bit a bit
   - **Semilineare**: lineare più maschere costanti, come `x & 0xFF`
   - **Polinomiale**: compaiono prodotti
   - **Mista**: prodotti e logica bit a bit sono intrecciati, spesso con sottoespressioni ripetute
3. **Verifica ogni riscrittura candidata** con test casuali o una dimostrazione SMT. Se non è possibile dimostrarne l’equivalenza, mantieni l’espressione originale invece di procedere per tentativi.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Eludere il flusso di controllo appiattito con una porzione di esecuzione circoscritta

Spesso non è necessario ricostruire il grafo completo del flusso di controllo. In presenza di appiattimento del flusso di controllo, predicati opachi, dispatcher di grandi dimensioni o codice ricco di MBA, segui i riferimenti dai blob cifrati e dai buffer di output fino alla routine più piccola che li trasforma. Quindi riproduci solo quella porzione del flusso di dati, oppure eseguila in modo indipendente; il dispatcher non è necessario per la soluzione se lo stato pertinente può essere inizializzato direttamente.<sup>[[7]](#references)</sup>

Un flusso di lavoro pratico è:<sup>[[7]](#references)</sup>

1. Inventaria le sezioni eseguibili e dati, le rilocazioni e i riferimenti incrociati. Estrai le tabelle candidate da `.rodata`, preservandone l’ordine dei byte e la larghezza degli elementi.
2. Individua l’ultima routine che scrive il testo in chiaro o il buffer di output. Registra i suoi input, le tabelle a cui fa riferimento, le chiamate importate e lo stato globale richiesto.
3. Trasponi in un modello Python a larghezza fissa soltanto quelle operazioni. Se la porzione dipende ancora da troppo stato, esegui la routine con Unicorn, QEMU o un debugger e intercetta le importazioni irrilevanti, invece di emulare l’intero programma.
4. Verifica che l’estrattore ricavi davvero l’output dal binario fornito: elimina i fallback silenziosi, cerca risposte incorporate al suo interno e provalo su build inedite con stringhe, chiavi, identificatori, layout e seed di offuscamento modificati.

Alcuni comandi utili per una prima analisi sono:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Rilevare espressioni MBA che mascherano costanti

Un’espressione di byte apparentemente dipendente dall’input potrebbe annullare completamente il suo effetto. Dopo aver estratto le tabelle, valuta l’espressione sull’intero dominio a 8 bit: un insieme di output con un solo elemento dimostra che quel byte è costante, senza dover recuperare la macchina a stati circostante.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Mantieni la maschera finale, perché l’addizione originale prevede il riporto circolare alla larghezza di un byte. Per un dominio più ampio, chiedi a un risolutore SMT se `f(x1) != f(x2)` è soddisfacibile per due input simbolici della stessa larghezza: `unsat` dimostra l’invarianza, mentre `sat` fornisce un controesempio e indica che l’input non può essere ignorato.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Riconoscere la decodifica vincolata all’ambiente

I controlli anti-analisi non devono necessariamente causare un salto o un arresto anomalo. Un decoder può incorporare il risultato di un sensore in un bit della chiave, in una costante di un predicato opaco o nello stato di un dispatcher appiattito, proseguire normalmente e produrre testo in chiaro plausibile ma falso in un emulatore. Pertanto, correggere soltanto i rami di errore visibili non basta; traccia le dipendenze dei dati dalle sonde ambientali allo stato del decoder, confronta la stessa porzione sul dispositivo autentico e nell’emulatore, e verifica come cambia il buffer finale forzando ciascun risultato del sensore.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) è uno strumento pratico per semplificare le espressioni MBA nell’analisi del malware e nel reverse engineering di binari protetti. Classifica l’espressione e la indirizza a pipeline specializzate, anziché applicare un’unica passata di riscrittura generica a tutto.<sup>[[2]](#references)</sup>

Uso rapido:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Casi utili:

- **MBA lineare**: CoBRA valuta l’espressione su input booleani, ne ricava una firma e mette a confronto vari metodi di recupero, come il pattern matching, la conversione in ANF e l’interpolazione dei coefficienti.
- **MBA semilineare**: gli atomi mascherati da costanti vengono ricostruiti con una ricostruzione partizionata per bit, così da preservare la correttezza delle regioni mascherate.
- **MBA polinomiale/mista**: i prodotti vengono scomposti in componenti fondamentali e le sottoespressioni ripetute possono essere estratte in variabili temporanee prima di semplificare la relazione esterna.

Esempio di identità mista che spesso vale la pena provare a recuperare:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Si può ridurre a:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Note di reverse engineering

- Preferisci eseguire CoBRA su **espressioni IR sollevate** o sull’output del decompilatore, dopo aver isolato il calcolo esatto.
- Usa esplicitamente `--bitwidth` quando l’espressione deriva da operazioni aritmetiche mascherate o da registri a larghezza ridotta.
- Se ti serve un passaggio di dimostrazione più rigoroso, consulta qui gli appunti locali su Z3:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA è disponibile anche come **plugin pass di LLVM** (`libCobraPass.so`), utile quando vuoi normalizzare l’IR LLVM ricco di MBA prima di applicare ulteriori pass di analisi.
- I residui non supportati, sensibili al riporto e con domini misti, vanno considerati un segnale per mantenere l’espressione originale e analizzare manualmente il percorso del riporto.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>Recuperare il flattening del flusso di controllo con stato XOR

Un flattener in stile OLLVM può mantenere lo stato del blocco di base corrente in due registri a 64 bit e ricostruirlo con XOR in un dispatcher. Ogni blocco originale scrive la coppia corrispondente allo stato successivo e torna al dispatcher con un salto. Un blocco condizionale può usare `CMOVcc` per sostituire una metà della coppia in base ai flag della CPU; quindi, seguendo solo le istruzioni di salto visibili, si perdono di vista i due successori. A differenza di un dispatcher con salto indiretto, questa struttura può usare archi di ritorno diretti ovunque.<sup>[[19]](#references)[[20]](#references)</sup>

Per recuperare il grafo, individua l’albero dei confronti del dispatcher e i due registri di stato, associa ogni stato XOR confrontato al relativo blocco di destinazione, quindi segui le scritture raggiungibili nella coppia di registri in ciascun blocco originale. Per le scritture condizionali, includi l’istruzione che imposta i flag e i due possibili esiti di `CMOVcc`. Riscrivi l’uscita di ciascun blocco verso il dispatcher indirizzandola al successore diretto risolto o al salto condizionale; così il dispatcher diventa irraggiungibile senza modificare il binario. Questo approccio considera l’intero CFG; se ti interessa un solo decoder, il [flusso di lavoro con slice di esecuzione ristretta](#bypass-flattened-control-flow-with-a-narrow-execution-slice) descritto sopra potrebbe essere più rapido.<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) automatizza questa struttura in Binary Ninja. Copia `plugins/DispatchThis` nella directory dei plugin utente di Binary Ninja e riavvialo. Nella funzione interessata, apri **Impostazioni funzione** e seleziona `OLLVM_XOR_64`; se l’analisi non si avvia, usa **Analisi → Rianalizza tutte le funzioni**. Questa modalità riscrive gli archi del flusso di controllo MLIL, non i byte del file, e non richiede Z3 né il risolutore dei salti indiretti. È stata testata con Binary Ninja 5.3.9757+; non elimina le scritture di stato morte presenti nei singoli blocchi, quindi non confonderle con transizioni ancora attive.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Questo offuscatore sostituisce le operazioni del programma con sequenze di istruzioni basate su `mov` e usa la gestione di segnali/eccezioni per modificare il flusso di controllo. Per maggiori dettagli:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Per i binari supportati, [demovfuscator](https://github.com/kirschju/demovfuscator) può deoffuscare il risultato. Richiede diverse dipendenze.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

E [installa keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Se stai partecipando a una **CTF, questo espediente per trovare la flag** potrebbe esserti molto utile: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Per trovare l’**punto di ingresso** , cerca le funzioni con `::main`, come in:

![Individuare un punto di ingresso Rust in Ghidra cercando i nomi delle funzioni con doppio due punti e main](<../../images/image (1080).png>)

In questo caso il binario si chiamava authenticator, quindi è abbastanza ovvio che questa sia la funzione main interessante.\
Una volta ottenuto il **nome** delle **funzioni** chiamate, cercale su **Internet** per scoprirne gli **input** e gli **output**.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Recuperare le stringhe Rust dal firmware ELF

Nei binari **ELF Rust** , molte stringhe statiche non sono referenziate come puntatori terminati da NUL in stile C. Un layout comune di `rustc` è una **coppia puntatore/lunghezza** in **`.data.rel.ro`** che punta al blocco della stringa effettiva memorizzato in **`.rodata`**:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Ciò significa che `strings` o l’analisi predefinita di Ghidra possono unire stringhe adiacenti o non rilevare affatto i riferimenti incrociati.<sup>[[3]](#references)</sup>

Flusso di lavoro rapido:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Ottieni l’indirizzo virtuale e la dimensione di **`.rodata`**.
2. Esamina **`.data.rel.ro`** una parola alla volta.
3. Considera ogni valore compreso nell’intervallo di indirizzi di `.rodata` come un possibile puntatore a una stringa.
4. Considera la parola successiva come la lunghezza candidata.
5. Applica filtri di plausibilità (ad esempio, mantieni le lunghezze tra **4** e **100** byte).
6. Leggi esattamente `length` byte da `.rodata` invece di continuare la scansione fino a `0x00`.

Logica minima dell’estrattore:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Questo è particolarmente utile nel reverse engineering del firmware, perché le stringhe Rust recuperate spesso rivelano **percorsi HTTP, nomi RPC, messaggi di log, asserzioni, nomi di file, chiavi di configurazione, gestori di comandi e logica relativa all’autenticazione**.

Se Ghidra non rileva queste stringhe, esegui uno script o un plugin personalizzato che applichi la stessa euristica e crei dati stringa agli offset referenziati di `.rodata`. Gli strumenti `rust-strings` e `RustStrings.py` pubblicati da Pen Test Partners sono ottimi riferimenti per adattare l’idea ad altre **dimensioni delle parole, endianness e layout delle sezioni**.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Per i binari compilati con Delphi puoi usare [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)

Se devi eseguire il reverse engineering di un binario Delphi, ti consiglio di usare il plugin per IDA [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

Premi **Alt+F7** in IDA per caricare un plugin Python, quindi seleziona il file del plugin.

Questo plugin eseguirà il binario e risolverà dinamicamente i nomi delle funzioni all’avvio del debug. Dopo aver avviato il debug, premi di nuovo il pulsante Start (quello verde o F9): scatterà un breakpoint all’inizio del codice effettivo.

Se premi un pulsante nell’applicazione grafica, il debugger può fermarsi nella funzione richiamata da quel pulsante.

## Golang

Per i normali binari Go, [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) può recuperare le strutture di runtime e migliorare i nomi delle funzioni in IDA. Carica il suo plugin Python con **Alt+F7**.

Se devi effettuare il reverse engineering di un binario Golang, ti consiglio di usare il plugin per IDA [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)

Premi **Alt+F7** in IDA per caricare un plugin Python, quindi seleziona il file del plugin.

In questo modo verranno risolti i nomi delle funzioni.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Recuperare i metadati senza la tabella dei simboli

Un eseguibile Go stripped necessita comunque dei metadati di runtime per mappare i contatori di programma alle funzioni. [GoReSym](https://github.com/mandiant/GoReSym) individua e analizza strutture come `pclntab` e `moduledata` usando codice derivato dal runtime di Go. Questo consente di recuperare i limiti delle funzioni, i nomi, i percorsi dei sorgenti, i tipi e i dettagli della build senza dipendere dalla tradizionale tabella dei simboli.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Un offuscatore può lasciare utilizzabili queste strutture, sostituendo però i nomi recuperati. Garble, ad esempio, calcola hash degli identificatori e dei percorsi dei package e rimuove le informazioni di build, modulo e debug.<sup>[[12]](#references)</sup> Il token offuscato del package deve rimanere coerente tra le funzioni di quel package. Raggruppa le funzioni in base al token ripetuto, deduci un package dai suoi chiamanti, dalle stringhe e dalle API, quindi propaga l’etichetta del package a tutto il gruppo.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Recuperare i nomi di Garble con GoResolver

[GoResolver](https://github.com/volexity/GoResolver) combina l’estrazione dei simboli di runtime con la generazione di riferimenti non offuscati e il confronto dei grafi di flusso di controllo (CFG). Segui questa sequenza:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Identifica la versione del compilatore.** Prova prima `BuildInfo` e le stringhe di versione incorporate. Se l’offuscatore le ha rimosse, confronta parti del runtime Go incluso con runtime di riferimento associati alle diverse versioni. Nei test di Volexity, circa il `2%` del runtime era sufficiente a distinguere le versioni principali di Go. Consideralo un’ottimizzazione empirica, non una soglia universale.<sup>[[13]](#references)</sup>
2. **Genera riferimenti per il confronto.** Crea binari non offuscati per la versione di Go identificata, l’architettura di destinazione e le librerie probabili. Usare la stessa toolchain riduce le differenze nei CFG generati dal compilatore.<sup>[[10]](#references)[[13]](#references)</sup>
3. **Confronta le funzioni.** GoGrapher confronta i CFG delle funzioni e produce punteggi normalizzati da `0.0` a `1.0`. Il confronto dei blocchi di base si basa su una comparazione ponderata delle istruzioni simili. Le corrispondenze ad alta affidabilità associano le funzioni con nomi randomizzati all’implementazione non offuscata. Le corrispondenze meno affidabili possono comunque identificare un package o un modulo.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Convalida e importa.** Verifica i nomi proposti usando le relazioni tra chiamate, le costanti, le stringhe e gli effetti collaterali, quindi importa il report JSON con il plugin GoResolver per IDA o Ghidra.<sup>[[10]](#references)[[13]](#references)</sup>

Installa la toolchain ed esegui l’estrattore combinato e il matcher dei grafi:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

La soglia predefinita per le corrispondenze significative è `0.9`. Le opzioni `--extract` e `--graph` permettono di isolare ciascuna fase, mentre per impostazione predefinita vengono eseguite entrambe, poiché i metadati di runtime recuperati e gli indizi CFG si completano a vicenda.<sup>[[10]](#references)</sup> I punteggi CFG sono euristici: l’inlining, i flag di compilazione, le differenze di architettura e di versione delle librerie possono modificare la struttura del grafo; è quindi preferibile mantenere le funzioni non risolte anziché assegnare nomi con un basso livello di confidenza.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Recupero della tabella delle stringhe Go

I binari Go collocano in un’unica tabella contigua i byte delle stringhe di tutti i pacchetti collegati. Le voci non terminano con NUL e le strutture di runtime non espongono né la base né le dimensioni della tabella. Tuttavia, il compilatore ordina le voci prima per lunghezza e poi alfabeticamente, su tutti i sistemi operativi e le architetture. Dopo aver individuato una voce, un analista può quindi scorrere quelle adiacenti e usare i riferimenti incrociati ai dati per associare le stringhe al codice.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) automatizza questo flusso di lavoro in IDA Pro e Ghidra. Attendi prima il completamento dell’analisi automatica, perché il plugin si basa sui riferimenti incrociati del segmento dati. Il suo riferimento iniziale predefinito è la stringa di runtime `entersyscall`; da lì può eseguire la scansione in entrambe le direzioni, definire nel database le stringhe recuperate ed esportare una mappatura JSON delle stringhe e delle funzioni che vi fanno riferimento.<sup>[[14]](#references)</sup>

Filtra il rapporto in base al pacchetto della funzione che fa riferimento alla stringa, per separare il codice dell’applicazione o del malware dal rumore delle librerie collegate. Questa tecnica non può recuperare i valori letterali eliminati da tecniche di offuscamento come la trasformazione `-literals` di Garble. Può comunque organizzare le stringhe di runtime che sono rimaste non offuscate.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Recupero dei tipi del runtime Go

Go incorpora informazioni sui tipi del runtime, utilizzate da funzionalità come la garbage collection. Quando le informazioni di compilazione vengono rimosse o il disassemblatore non analizza questi metadati, le istruzioni possono sembrare caricare indirizzi dati arbitrari e la regione di destinazione rimane senza tipo. Recuperare i metadati trasforma questi indirizzi in riferimenti ai tipi leggibili e facilita la comprensione delle funzionalità dei pacchetti.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) può estrarre i simboli e analizzare i tipi del runtime generando un rapporto JSON. L’interfaccia a riga di comando attuale usa il sottocomando `resolve`:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

L’opzione `-y`/`--types` abilita l’analisi dei tipi. Importa il rapporto con il plugin di GoResolver per IDA Pro o Ghidra per definire i tipi recuperati e applicare i relativi riferimenti nel database di analisi. Nel formato del rapporto introdotto con questa funzionalità, se si omette `-y`, i campi dell’indirizzo RTTI e dei tipi recuperati rimangono null.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver supporta campioni PE, ELF e Mach-O per x86, AMD64, ARM e ARM64; lo stesso flusso di lavoro si applica quindi ai binari Go per Windows, Linux e macOS.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Python compilato

In questa pagina puoi scoprire come estrarre il codice Python da un binario ELF/EXE compilato da Python:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA - Game Boy avanzato

Se ottieni il **binario** di un gioco per GBA, puoi usare diversi strumenti per **emularlo** e **fare il debug** :

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Scarica la versione di debug_) - Include un debugger con interfaccia
- [**mgba** ](https://mgba.io)- Include un debugger CLI
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Plugin per Ghidra
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Plugin per Ghidra

In [**no$gba**](https://problemkaputt.de/gba.htm), in _**Options --> Emulation Setup --> Controls**_ puoi vedere come premere i **pulsanti** del Game Boy Advance

![Configurazione dei controlli di no$gba con la mappatura dei pulsanti del Game Boy Advance](<../../images/image (581).png>)

Quando viene premuto, ogni **tasto ha un valore** che lo identifica:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

Quindi, in questo tipo di programma, la parte interessante è **come il programma gestisce l'input dell'utente**. All'indirizzo **0x4000130** troverai la funzione comunemente presente: **KEYINPUT**.

![Vista di Ghidra di un binario GBA con un riferimento a KEYINPUT all'indirizzo 0x4000130](<../../images/image (447).png>)

Nell'immagine precedente puoi vedere che la funzione viene chiamata da **FUN_080015a8** (indirizzi: _0x080015fa_ e _0x080017ac_).

In quella funzione, dopo alcune operazioni di inizializzazione (senza alcuna importanza):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

Si trova questo codice:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

L'ultimo if controlla che **`uVar4`** sia tra gli **ultimi tasti** e non sia il tasto attuale; ciò equivale a rilasciare un pulsante (il tasto attuale è memorizzato in **`uVar1`**).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

Nel codice precedente puoi vedere che confrontiamo **uVar1** (dove si trova il **valore del pulsante premuto** ) con alcuni valori:

- Per prima cosa, viene confrontato con il **valore 4** (il pulsante **SELECT** ): in questa challenge il pulsante cancella lo schermo
- Poi confronta il valore con **8** (il pulsante **START** ); in questa challenge, quel percorso controlla se il codice inserito è valido.
  - In questo caso la variabile **`DAT_030000d8`** viene confrontata con 0xf3 e, se il valore corrisponde, viene eseguito del codice.
- In ogni altro caso, viene controllato e incrementato un contatore (`DAT_030000d4`).\
  Finché il contatore è inferiore a 8, i valori dei tasti premuti vengono accumulati in `DAT_030000d8`.

Quindi, in questa challenge, conoscendo i valori dei pulsanti, dovevi **premere una combinazione di lunghezza inferiore a 8 la cui somma risultasse 0xf3.**

**Riferimento per questo tutorial:** [soluzione archiviata della challenge Nostalgia](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Corsi

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Deoffuscamento binario)

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Semplificare l’offuscamento MBA con CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Repository CoBRA di Trail of Bits](https://github.com/trailofbits/CoBRA)
- [3] [Decodificare le stringhe Rust - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/reverse-engineering - stringhe Rust](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - Tutorial di reverse engineering per GBA (archiviato)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Sconfiggere il reverse engineering assistito dall’IA, o almeno provarci](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Un approccio al confronto dei grafi del flusso di controllo basato sull’abbinamento dei blocchi di base](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Repository GoResolver di Volexity](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Meccanismo di offuscamento Garble](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: usare la similarità dei grafi del flusso di controllo per deoffuscare automaticamente i binari Golang](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Repository GoStringExtractor di Volexity](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: aggiornamenti agli strumenti Golang di Volexity](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: fare reverse engineering di qualsiasi cosa](https://github.com/morluto/rea)
- [17] [Analisi del codice gestito con REA](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [Guida alla CLI e alle evidenze di REA](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: flusso di lavoro per rimuovere l’appiattimento del flusso di controllo in Binary Ninja](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: intrusione zero-day in PaperCut MF, loader Java, web shell e AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [README di IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Implementazione del server bridge di IDA](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Implementazione del server bridge di Ghidra](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) associa all'indirizzo wildcard](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: toolkit per il reverse engineering di Godot](https://github.com/figurophobia/gore)
- [26] [implementazione del recupero delle chiavi di gore](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [formato dei blob crittografati di gore](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [implementazione dei comandi e del recupero di gore](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
