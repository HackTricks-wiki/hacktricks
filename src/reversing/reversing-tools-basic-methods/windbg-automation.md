# <span class="translation-source-anchor" id="windbg-automation-for-targeted-instrumentation"></span>Automazione di WinDbg per l'instrumentazione mirata

{{#include ../../banners/hacktricks-training.md}}

WinDbg e WinDbgX possono eseguire comandi del debugger all'avvio, in caso di eccezioni e quando scattano i breakpoint. In questo modo, una sessione di fuzzing o di reverse engineering può raccogliere lo stato solo in prossimità di un percorso attivato dall'input, invece di fermarsi manualmente a ogni evento.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="start-at-a-useful-exception"></span>Inizia da un'eccezione utile

`-c` esegue i comandi al primo arresto del debugger. Aggiungi `;g` per riprendere dopo la configurazione. Per un'esecuzione non presidiata di WinDbg Classic, `-logo` scrive la finestra dei comandi in un file di log, `-Q` disabilita il salvataggio automatico dell'area di lavoro e `-G` ignora il breakpoint finale, così la sessione termina quando termina il processo di destinazione. Anche WinDbgX accetta `-c`; i comandi di avvio configurati vengono eseguiti successivamente.<sup>[[1]](#references)[[7]](#references)</sup>

```text
windbg.exe -c "sxd av;g" -logo C:\logs\triage.txt C:\path\target.exe
```

Per le violazioni di accesso, **`sxe av` interrompe l'esecuzione alla prima eccezione**, **`sxd av` salta la prima eccezione ma si interrompe alla seconda eccezione non gestita** e **`sxi av` ignora entrambe le eccezioni**. Qui le descrizioni di `sxi`/`sxd` dell'articolo sono invertite: Microsoft documenta `sxd` come filtro per la seconda eccezione e `sxi` come opzione per ignorarla. Usa `-c` per un comando alla prima eccezione e `-c2` per un comando alla seconda; un gestore `-c` per la prima eccezione non diventa un gestore per la seconda solo perché il filtro è `sxd`. Verifica i filtri attivi con `sx`.<sup>[[1]](#references)[[2]](#references)</sup>

```text
sxd -c2 "r;kv;!analyze -v" av
sxe -c "lm" ld
```

Il primo comando acquisisce registri, traccia dello stack e analisi dell'eccezione solo per una violazione di accesso non gestita. Il secondo esegue `lm` quando viene caricato un modulo. Gli eventi di breakpoint (`bp`), caricamento del modulo (`ld`) e violazione di accesso (`av`) hanno cicli di vita diversi; quindi, non ignorare globalmente `bp` se fai affidamento sui breakpoint del debugger.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="gate-expensive-breakpoints-with-a-controlled-trigger"></span>Limita i breakpoint costosi con un trigger controllato

Scegli una funzione accessibile tramite script o controllabile in altro modo tramite l'input, che possa essere chiamata subito prima del percorso di interesse. Imposta **breakpoint d'azione** sulle chiamate dell'allocatore, del parser o delle API da esaminare. Disabilitali per ID con `bd`. Imposta un **breakpoint trigger** il cui comando associato abiliti quegli ID con `be`, quindi riprenda l'esecuzione con `g`; un secondo trigger controllato può disabilitarli di nuovo. Controlla gli ID con `bl` prima di configurare il trigger, perché dipendono dall'ordine di creazione dei breakpoint. In questo modo, i punti di controllo poco costosi sono separati dal tracing oneroso e si limitano le modifiche alla temporizzazione e al layout dell'heap del processo di destinazione.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Dopo aver risolto i due simboli, usa il modello di comandi riportato di seguito. Sostituisci i simboli tra parentesi quadre e l'ID del breakpoint d'azione restituito da `bl`; non dare per scontato che sia zero.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

```text
bp <action-symbol> "r;g"
bl
bd <action-id>
bp <trigger-symbol> "be <action-id>;g"
```

I comandi dei breakpoint d'azione possono stampare `@$ip` e `%y` (indirizzo con simboli), scaricare gli argomenti o la memoria selezionati e poi continuare. Se un breakpoint condizionale registra solo i puntatori in un intervallo selezionato, verifica innanzitutto che l'intervallo includa effettivamente l'input di test; una condizione errata fa perdere le prove senza avvisi.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="find-a-trigger-with-symbols"></span>Trova un trigger usando i simboli

Cerca in tutti i moduli caricati se non conosci il modulo che contiene l'implementazione. `bm` imposta breakpoint su ogni simbolo corrispondente; richiama la funzione accessibile tramite script e verifica quale breakpoint scatta. Ad esempio, il codice sorgente attiva `Math.cos(0)` nel renderer sottoposto a debug, non in un qualsiasi processo del browser.<sup>[[1]](#references)[[5]](#references)</sup>

```text
x *!*math*cos*
bm *edge*!*math*cos* ".printf \"%y called\n\", @$ip;g"
g
```

Una volta che un hit identifica la funzione esatta, usa `lm a <symbol>` per individuare l’immagine che la contiene e `? <symbol> - <module>` per calcolare un offset relativo al modulo. WinDbg può visualizzare lo stesso nome breve del modulo per un eseguibile e una DLL; verifica quindi il percorso dell’immagine prima di usare l’offset in un altro processo. Restringi i breakpoint con wildcard al simbolo verificato per evitare overhead.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="find-a-candidate-without-symbols"></span>Trova un candidato senza simboli

Lo script `corelan_trigscan.py` di Corelan, basato su Frida, analizza un modulo selezionato del processo alla ricerca di pattern di istruzioni in virgola mobile, SSE, AVX e trigonometriche. Genera comandi di breakpoint per WinDbg nel file `corelan_trigscan.bps` e in file `.bps` numerati più piccoli. Eseguilo con Python e `frida-tools` sul processo di destinazione **senza un altro debugger collegato**; successivamente collega WinDbg allo stesso processo/modulo e carica un gruppo di breakpoint gestibile.<sup>[[1]](#references)[[6]](#references)</sup>

```text
py -3.9-64 corelan_trigscan.py -p msedge.exe -m msedge.dll --min-density 0.5 --min-relevant 50 --min-total 20 --min-trig 1
$$><C:\logs\msedge.dll\corelan_trigscan_0001.bps
```

Per un offset relativo al modulo noto, verifica che superi le soglie prima di importare tutti i breakpoint generati:<sup>[[1]](#references)[[6]](#references)</sup>

```text
py -3.9-64 corelan_trigscan.py -p msedge.exe -m msedge.dll --min-density 0.15 --min-relevant 8 --min-total 45 --check-offset 00e13dc0 --min-icall 1
```

`--min-density` indica la densità delle istruzioni pertinenti, `--min-relevant` e `--min-total` impostano i conteggi minimi di istruzioni e `--min-trig` richiede segnali di tipo trigonometrico marcati. Se non viene individuata una funzione nota, passa il suo offset **relativo al modulo** a `--check-offset` per esaminare il prologo, la densità, i conteggi e le chiamate indirette. Un wrapper sottile può avere una densità bassa e nessuna istruzione trigonometrica. Abbassa le soglie e, se cerchi wrapper, usa l’opzione effettiva dello script `--min-icall 1` (non `--min-ical`); le funzioni chiamate direttamente vengono analizzate, ma non è possibile seguire in modo affidabile i target indiretti. Gruppi più piccoli con `--splitsize` sono utili quando molti breakpoint generati rallentano WinDbg. Un candidato non è convalidato finché l’input previsto non fa scattare il suo breakpoint.<sup>[[1]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="small-debugger-programs-and-pykd"></span>Piccoli programmi per il debugger e PyKD

Usa `.if` quando una condizione è affidabile, `.foreach` per iterare sull’output delimitato da spazi e `.for` con pseudoregistri per scorrere la memoria o le strutture. `.foreach` **non** preserva le colonne: l’output a larghezza variabile di `lm`, per esempio, è un input inadatto, mentre `lm 1m` restituisce un nome di modulo per token. Registra prima i dati non filtrati se una condizione ipotizzata potrebbe nascondere il percorso che causa il problema.<sup>[[1]](#references)</sup>

```text
.foreach (mod { lm 1m }) { .echo ${mod} }
r $t0 = 0
.for ( ; @$t0 < 5 ; r $t0 = @$t0 + 1 ) { .printf "i = %d\n", @$t0 }
```

Gli alias creati con `as name value` sono sostituzioni testuali, non variabili tipizzate. `al` li elenca, `ad name` ne elimina uno e `${name}` forza un’espansione non ambigua. Evita nomi come `bp`, `x` o `r`, perché un alias può nascondere un comando integrato. Le espressioni MASM sono adatte all’aritmetica dei puntatori, per esempio `poi(@$t0)`; `@@c++(...)` può accedere ai campi tipizzati quando sono disponibili i simboli, evitando offset hardcoded nelle strutture.<sup>[[1]](#references)</sup>

Inserisci le sequenze di comandi più lunghe in un file di comandi. `$$><filename` unisce le righe in un unico blocco di comandi e consente di aggiungere un comando del debugger separato da punto e virgola. Le strutture di controllo multilinea possono comunque essere fragili; scrivi ogni istruzione `.if` o `.for` su una sola riga. Lo stesso file può essere richiamato all’avvio tramite `-c`.<sup>[[1]](#references)[[8]](#references)</sup>

Per la logica che risulta macchinosa nel linguaggio dei comandi, PyKD espone a Python strutture tipizzate, registri, memoria e output del debugger. Ad esempio, `pykd.typedVar("ntdll!_PEB", pykd.getCurrentProcess())` accede ai campi del PEB, `pykd.loadBytes(address, size)` legge la memoria e `pykd.dbgCommand("lm")` restituisce l'output del debugger da analizzare. Per i dati che potrebbero non essere terminati, preferisci `loadChars`/`loadWChars` con limiti anziché leggere stringhe senza limiti. PyKD `disasm(address).asm(instruction)` **scrive i byte assemblati a quell'indirizzo**, quindi, se lo usi per ottenere gli opcode in un processo attivo, conserva e ripristina il contenuto originale della memoria.<sup>[[1]](#references)</sup>

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Corelan: Debugging - Automazione e scripting di WinDBG(X) - Parte 1](https://corelan.be/index.php/2026/04/17/debugging-windbgx-automation-scripting-part-1)
- [2] [Microsoft: sx, sxd, sxe, sxi, sxn, sxr, sx- (Imposta eccezioni)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [3] [Microsoft: be (Abilitazione del breakpoint)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/be--breakpoint-enable-)
- [4] [Microsoft: bd (Disabilitazione del breakpoint)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/bd--breakpoint-disable-)
- [5] [Microsoft: bp, bu, bm (Imposta punto di interruzione)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/bp--bu--bm--set-breakpoint-)
- [6] [Codice sorgente di Corelan trigscan](https://github.com/corelan/blogposts/blob/main/debugging/scripts/frida/corelan_trigscan.py)
- [7] [Microsoft: opzioni della riga di comando di WinDbg](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/windbg-command-line-options)
- [8] [Microsoft: eseguire un file di script](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-----------------------a---run-script-file-)
