# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) è un programma utile per trovare dove vengono salvati i valori importanti nella memoria di un gioco in esecuzione e modificarli.\
Quando lo scarichi e lo avvii, ti viene **presentato** un **tutorial** su come usare lo strumento. Se vuoi imparare a usare lo strumento, è caldamente consigliato completarlo.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>Che cosa stai cercando?

![Cheat Engine - Che cosa stai cercando?: Che cosa stai cercando?](<../../images/image (762).png>)

Questo strumento è molto utile per trovare **dove è memorizzato un valore** (di solito un numero) **nella memoria** di un programma.\
**Di solito i numeri** sono memorizzati nel formato **a 4 byte** , ma potresti trovarli anche nei formati **double** o **float** , oppure potresti voler cercare qualcosa di **diverso da un numero**. Per questo motivo devi assicurarti di **selezionare** ciò che vuoi **cercare**:

![Cheat Engine - Che cosa stai cercando?: Di solito i numeri sono memorizzati nel formato a 4 byte, ma potresti trovarli anche nei formati double o float, oppure potresti voler cercare qualcosa...](<../../images/image (324).png>)

Puoi anche indicare **diversi** tipi di **ricerca**:

![Cheat Engine - Che cosa stai cercando?: Puoi anche indicare diversi tipi di ricerca](<../../images/image (311).png>)

Puoi anche selezionare la casella per **fermare il gioco durante la scansione della memoria**:

![Cheat Engine - Che cosa stai cercando?: Puoi anche selezionare la casella per fermare il gioco durante la scansione della memoria](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Tasti di scelta rapida

In _**Modifica --> Impostazioni --> Tasti di scelta rapida**_ puoi impostare diversi **tasti di scelta rapida** per scopi diversi, ad esempio per **fermare** il **gioco** (cosa molto utile se a un certo punto vuoi scansionare la memoria). Sono disponibili anche altre opzioni:

![Che cosa stai cercando? - Tasti di scelta rapida: In Modifica -- Impostazioni -- Tasti di scelta rapida puoi impostare diversi tasti di scelta rapida per scopi diversi, ad esempio per fermare il gioco (cosa molto utile se a un certo punto...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Modificare il valore

Una volta **individuato** dove si trova il **valore** che stai **cercando** (ne saprai di più nei passaggi successivi), puoi **modificarlo** facendoci doppio clic, quindi facendo doppio clic sul suo valore:

![Tasti di scelta rapida - Modificare il valore: Una volta individuato dove si trova il valore che stai cercando (ne saprai di più nei passaggi successivi), puoi modificarlo facendoci doppio clic, quindi facendo doppio clic...](<../../images/image (563).png>)

Infine, **seleziona la casella** per applicare la modifica alla memoria:

![Tasti di scelta rapida - Modificare il valore: Infine, seleziona la casella per applicare la modifica alla memoria](<../../images/image (385).png>)

La **modifica** alla **memoria** verrà **applicata** immediatamente (tieni presente che il valore **non verrà aggiornato nel gioco** finché il gioco non lo utilizzerà di nuovo).

## <span class="translation-source-anchor" id="searching-the-value"></span>Cercare il valore

Quindi, supponiamo che ci sia un valore importante (come la vita del tuo personaggio) che vuoi aumentare e che tu stia cercando questo valore nella memoria)

### <span class="translation-source-anchor" id="through-a-known-change"></span>Tramite una modifica nota

Supponendo che tu stia cercando il valore 100, **esegui una scansione** cercando quel valore e trovi molte corrispondenze:

![Ricerca del valore - Tramite una modifica nota: supponendo che tu stia cercando il valore 100, esegui una scansione cercando quel valore e trovi molte corrispondenze](<../../images/image (108).png>)

Poi fai qualcosa affinché il **valore cambi**, quindi **metti in pausa** il gioco ed **esegui** una **scansione successiva**:

![Ricerca del valore - Tramite una modifica nota: poi fai qualcosa affinché il valore cambi, quindi metti in pausa il gioco ed esegui una scansione successiva](<../../images/image (684).png>)

Cheat Engine cercherà i **valori** che **sono passati da 100 al nuovo valore**. Complimenti, hai **trovato** l'**indirizzo** del valore che stavi cercando; ora puoi modificarlo.\
_Se hai ancora diversi valori, fai qualcosa per modificare di nuovo quel valore ed esegui un'altra «scansione successiva» per filtrare gli indirizzi._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Valore sconosciuto, modifica nota

Se **non conosci il valore** , ma sai **come farlo cambiare** (e persino di quanto), puoi cercare il numero.

Perciò, inizia eseguendo una scansione del tipo «**Valore iniziale sconosciuto**»:

![Tramite una modifica nota - Valore sconosciuto, modifica nota: perciò, inizia eseguendo una scansione del tipo «Valore iniziale sconosciuto»](<../../images/image (890).png>)

Poi fai cambiare il valore, indica **come** è **cambiato** il **valore** (nel mio caso è diminuito di 1) ed esegui una **scansione successiva**:

![Tramite una modifica nota - Valore sconosciuto, modifica nota: poi fai cambiare il valore, indica come è cambiato il valore (nel mio caso è diminuito di 1) ed esegui una scansione successiva](<../../images/image (371).png>)

Ti verranno mostrati **tutti i valori che sono stati modificati nel modo selezionato**:

![Tramite una modifica nota - Valore sconosciuto, modifica nota: ti verranno mostrati tutti i valori che sono stati modificati nel modo selezionato](<../../images/image (569).png>)

Una volta trovato il valore, puoi modificarlo.

Tieni presente che ci sono **molte modifiche possibili** e puoi ripetere questi **passaggi tutte le volte che vuoi** per filtrare i risultati:

![Tramite una modifica nota - Valore sconosciuto, modifica nota: tieni presente che ci sono molte modifiche possibili e puoi ripetere questi passaggi tutte le volte che vuoi per filtrare i risultati](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Indirizzo di memoria casuale - Trovare il codice

Finora abbiamo imparato a trovare un indirizzo che memorizza un valore, ma è molto probabile che **nelle diverse esecuzioni del gioco quell'indirizzo si trovi in punti diversi della memoria**. Scopriamo quindi come trovare sempre quell'indirizzo.

Usando alcuni dei trucchi menzionati, trova l'indirizzo in cui il gioco attuale memorizza il valore importante. Poi (se vuoi, mettendo in pausa il gioco) fai **clic con il tasto destro** sull'**indirizzo** trovato e seleziona «**Scopri cosa accede a questo indirizzo**» oppure «**Scopri cosa scrive a questo indirizzo**»:

![Valore sconosciuto, modifica nota - Indirizzo di memoria casuale - Trovare il codice: usando alcuni dei trucchi menzionati, trova l'indirizzo in cui il gioco attuale memorizza il valore importante. Poi...](<../../images/image (1067).png>)

La **prima opzione** è utile per sapere quali **parti** del **codice** stanno **utilizzando** questo **indirizzo** (utile anche per altre cose, come **sapere dove puoi modificare il codice** del gioco).\
La **seconda opzione** è più **specifica** e sarà più utile in questo caso, perché ci interessa sapere **da dove viene scritto questo valore**.

Dopo aver selezionato una di queste opzioni, il **debugger** verrà **collegato** al programma e apparirà una nuova **finestra vuota** . Ora **gioca** al **gioco** e **modifica** quel **valore** (senza riavviare il gioco). La **finestra** dovrebbe **riempirsi** con gli **indirizzi** che **modificano** il **valore**:

![Valore sconosciuto, variazione nota - Indirizzo di memoria casuale - Individuare il codice: dopo aver selezionato una di queste opzioni, il debugger verrà collegato al programma e apparirà una nuova finestra vuota...](<../../images/image (91).png>)

Ora che hai trovato l'indirizzo che modifica il valore, puoi **modificare il codice come preferisci** (Cheat Engine ti permette di modificarlo rapidamente inserendo dei NOP):

![Valore sconosciuto, variazione nota - Indirizzo di memoria casuale - Individuare il codice: ora che hai trovato l'indirizzo che modifica il valore, puoi modificare il codice come preferisci (Cheat Engine...](<../../images/image (1057).png>)

Quindi puoi modificarlo in modo che il codice non influisca sul tuo numero, oppure che influisca sempre in modo positivo.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Indirizzo di memoria casuale - Individuare il puntatore

Seguendo i passaggi precedenti, trova dove si trova il valore che ti interessa. Poi, usando "**Scopri cosa scrive su questo indirizzo**", individua quale indirizzo scrive questo valore e fai doppio clic su di esso per aprire la vista di disassemblaggio:

![Indirizzo di memoria casuale - Individuare il codice - Indirizzo di memoria casuale - Individuare il puntatore: seguendo i passaggi precedenti, trova dove si trova il valore che ti interessa. Poi, usando "Scopri cosa...](<../../images/image (1039).png>)

Poi esegui una nuova scansione **cercando il valore esadecimale compreso tra "\[]"** (in questo caso, il valore di $edx):

![Indirizzo di memoria casuale - Individuare il codice - Indirizzo di memoria casuale - Individuare il puntatore: poi esegui una nuova scansione cercando il valore esadecimale compreso tra " ()" (in questo caso, il valore di $edx)](<../../images/image (994).png>)

(_Se ne compaiono diversi, in genere serve quello con l'indirizzo più basso_)\
Ora abbiamo tr**ovato il puntatore che modificherà il valore che ci interessa**.

Fai clic su "**Aggiungi indirizzo manualmente**":

![Indirizzo di memoria casuale - Individuare il codice - Indirizzo di memoria casuale - Individuare il puntatore: fai clic su "Aggiungi indirizzo manualmente"](<../../images/image (990).png>)

Ora seleziona la casella "Pointer" e inserisci l'indirizzo trovato nella casella di testo (in questo caso, l'indirizzo trovato nell'immagine precedente era "Tutorial-i386.exe"+2426B0):

![Indirizzo di memoria casuale - Individuare il codice - Indirizzo di memoria casuale - Individuare il puntatore: ora seleziona la casella "Pointer" e inserisci l'indirizzo trovato nella casella di testo (in questo caso,...](<../../images/image (392).png>)

(Nota che il primo "Indirizzo" viene compilato automaticamente con l'indirizzo del puntatore inserito.)

Fai clic su OK e verrà creato un nuovo puntatore:

![Indirizzo di memoria casuale - Individuare il codice - Indirizzo di memoria casuale - Individuare il puntatore: fai clic su OK e verrà creato un nuovo puntatore](<../../images/image (308).png>)

Ora, ogni volta che modifichi quel valore, **modifichi il valore importante anche se l'indirizzo di memoria in cui si trova è diverso.**

### <span class="translation-source-anchor" id="code-injection"></span>Iniezione di codice

L'iniezione di codice è una tecnica che consiste nell'inserire una porzione di codice nel processo di destinazione e reindirizzare l'esecuzione in modo che passi attraverso il codice scritto da te (per esempio, assegnandoti punti invece di sottrarli).

Immagina di aver trovato l'indirizzo che sottrae 1 alla vita del tuo personaggio:

![Indirizzo di memoria casuale - Trovare il puntatore - Iniezione di codice: Immagina di aver trovato l'indirizzo che sottrae 1 alla vita del tuo personaggio](<../../images/image (203).png>)

Fai clic su Show disassembler per ottenere il **codice disassemblato**.\
Quindi, premi **CTRL+a** per aprire la finestra Auto assemble e seleziona _**Template --> Code Injection**_

![Indirizzo di memoria casuale - Trovare il puntatore - Iniezione di codice: Quindi, premi CTRL+a per aprire la finestra Auto assemble e seleziona Template -- Code Injection](<../../images/image (902).png>)

Inserisci l'**indirizzo dell'istruzione che vuoi modificare** (di solito viene compilato automaticamente):

![Indirizzo di memoria casuale - Trovare il puntatore - Iniezione di codice: Inserisci l'indirizzo dell'istruzione che vuoi modificare (di solito viene compilato automaticamente)](<../../images/image (744).png>)

Verrà generato un modello:

![Indirizzo di memoria casuale - Trovare il puntatore - Iniezione di codice: Verrà generato un modello](<../../images/image (944).png>)

Inserisci il tuo nuovo codice assembly nella sezione "**newmem**" e rimuovi il codice originale da "**originalcode**" se non vuoi che venga eseguito. In questo esempio, il codice iniettato aggiungerà 2 punti invece di sottrarne 1:

![Indirizzo di memoria casuale - Trovare il puntatore - Iniezione di codice: Inserisci il tuo nuovo codice assembly nella sezione " newmem " e rimuovi il codice originale da " originalcode " se non vuoi...](<../../images/image (521).png>)

**Fai clic su Execute e così via: il codice dovrebbe essere iniettato nel programma, modificando il comportamento della funzionalità!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Iniezione di codice sicura rispetto al rilocamento con firme AOB

Uno script che aggancia `game.exe+123456` può smettere di funzionare dopo l'attivazione di ASLR o un aggiornamento del software. Una **firma Array of Bytes (AOB)** individua l'istruzione usando invece il codice macchina circostante. Usa `aobscanmodule` per limitare la ricerca a un singolo modulo. La firma deve essere abbastanza lunga da restituire un solo risultato. Usa caratteri jolly per i byte di rilocazione, gli indirizzi e gli altri byte che potrebbero cambiare. Non usare caratteri jolly per l'intera istruzione che devi ripristinare.<sup>[[4]](#references)</sup>

In Memory View, seleziona l'istruzione e usa **Tools → Auto Assemble → Template → AOB Injection**. Il blocco `[DISABLE]` generato è importante. Deve ripristinare tutti i byte sovrascritti e liberare l'allocazione.<sup>[[4]](#references)</sup>

<details>
<summary>Struttura scheletrica minima di un'iniezione AOB x64</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Prima di abilitare lo script, verifica quanto segue:

1. La scansione AOB restituisce un solo indirizzo: **uno** . Se ne restituisce più di uno, aggiungi istruzioni stabili su entrambi i lati.
2. Il salto sostituisce istruzioni complete. Non dividere mai un’istruzione.
3. L’area di memoria allocata è raggiungibile tramite il salto generato. Su x64, un’allocazione distante potrebbe richiedere un salto di 14 byte.
4. Il codice iniettato preserva i registri, i flag e l’allineamento dello stack previsti dalla funzione originale.
5. Il blocco di disattivazione ripristina esattamente i byte originali. Prova più volte l’attivazione e la disattivazione prima di salvare la tabella.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Un flusso di lavoro affidabile per i puntatori

Un puntatore trovato in una singola esecuzione è solo un candidato. Crea mappe dei puntatori in diverse esecuzioni avviate da zero e ripeti la scansione confrontandole tutte. Riavvia il programma di destinazione tra un’acquisizione e l’altra, così cambieranno l’ASLR e le allocazioni nell’heap. Preferisci i percorsi la cui base è un modulo o un altro simbolo stabile. Scarta i percorsi che funzionano solo con un determinato salvataggio, livello o istanza di un oggetto.

Il filtro **il puntatore deve terminare con offset specifici** e la relativa opzione di deviazione possono mantenere percorsi utili quando un campo vicino si sposta da una build all’altra. Anche la versione 7.5 ha introdotto questo controllo della deviazione. È un filtro, non una prova della stabilità di una catena di puntatori.<sup>[[1]](#references)</sup>

Quando una struttura si sposta troppo spesso perché la scansione dei puntatori sia efficace, aggancia l’istruzione che vi accede. Acquisisci il puntatore all’oggetto attivo da un registro e memorizzalo in un simbolo allocato. Spesso è un metodo più affidabile per gli elenchi di entità e gli oggetti gestiti.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Tracciare il codice invece di scansionare i valori

Usa **Scopri cosa scrive a questo indirizzo** quando il valore viene modificato direttamente. Usa **Scopri cosa accede a questo indirizzo** quando ti serve l’oggetto proprietario o quando la scrittura avviene tramite dati copiati. Esegui una sola azione nel programma di destinazione. Poi confronta il numero di risultati e lo stato dei registri.

**Ultimap 2** usa Intel Processor Trace sulle CPU Intel supportate. Registra il flusso di controllo eseguito, interrompendo l’esecuzione meno spesso rispetto all’analisi passo passo di ogni istruzione. Filtra il codice eseguito durante l’azione di interesse ed escludi quello eseguito anche durante un’acquisizione a riposo. Intel PT non è una funzione stealth. Il programma di destinazione può comunque rilevare il tracciamento, le variazioni nei tempi o Cheat Engine stesso.<sup>[[1]](#references)</sup>

Cheat Engine 7.5 ha aggiunto anche un’interfaccia per Intel PT fornita da Windows. La modalità Ultimap precedente, basata su DBVM, e la modalità Intel PT hanno requisiti hardware e di sistema operativo diversi. Non dare per scontato che una CPU compatibile con DBVM supporti Intel PT.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Scelta del debugger e dei breakpoint

Scegli il debugger meno invasivo tra quelli che funzionano:

- **Debugger di Windows** : è semplice, ma genera normali eventi di debug. I controlli anti-debug possono rilevarlo.
- **Debugger VEH** : gestisce i breakpoint tramite un gestore di eccezioni vettoriali. Evita alcuni controlli anti-debug di base, ma non è invisibile.
- **Breakpoint hardware** : non modificano i byte delle istruzioni, ma x86/x64 offre solo pochi slot nei registri di debug.
- **Breakpoint software** : sostituiscono un byte con `INT3`. Sono facili da rilevare e possono entrare in conflitto con i controlli di integrità.
- **Il debugger DBVM** sposta alcune operazioni al di sotto del sistema operativo guest. Dispone di privilegi molto più elevati e, se configurato in modo errato, può causare un arresto anomalo dell'host.

Cheat Engine 7.5 può usare un salto di un byte basato su un gestore di eccezioni e su `INT3` quando non c'è spazio sufficiente per un normale salto relativo. Consideralo come un breakpoint software. Verifica il flusso delle eccezioni e non dare per scontato che aggiri i controlli anti-manomissione.<sup>[[1]](#references)</sup>

DBVM è un hypervisor, non un interruttore universale per diventare invisibili. Usalo solo in un ambiente di test sacrificabile. Non esporre la sua interfaccia di controllo a codice non attendibile. Gli strumenti anti-cheat a livello kernel e i prodotti per la protezione degli endpoint potrebbero comunque rilevare il driver, lo stato dell'hypervisor o la memoria modificata.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Beheerde runtimes en recente functies in 7.6/7.7

Per i target Mono, IL2CPP, .NET e Java, quando disponibili, preferisci i metadati di runtime alle scansioni alla cieca. Apri **Mono → Attiva le funzionalità Mono** o la finestra corrispondente con le informazioni sul runtime. Individua prima la classe, il campo o il metodo. Poi usa il disassemblato nativo quando il metodo gestito è compilato JIT.

La versione 7.6 ha introdotto `AOBSCANEX` per le firme limitate alla memoria eseguibile, un'interfaccia debugger `gdbserver`, l'ispezione dei metadati Java, un'enumerazione IL2CPP più rapida e un'opzione per la scansione dei puntatori che ignora il byte più significativo del puntatore, usato dal tagging della memoria ARM. La versione 7.7 ha introdotto build native per Linux, `HOOK`/`UNHOOK`, `aobscanfunction`, una ricerca generica dei metodi Mono migliorata, un supporto migliorato per le strutture PDB e una dissezione di base delle strutture di Unreal Engine.<sup>[[3]](#references)</sup>

Deze toevoegingen maken de volgende workflow mogelijk:

1. Zoek een beheerde methode of statisch veld op aan de hand van metadata.
2. Traceer of disassembleer de native code die voor die methode is gegenereerd.
3. Gebruik `AOBSCANEX` of `aobscanfunction` om een stabiele uitvoerbare signature te vinden.
4. Genereer een omkeerbare hook. Bewaar de oorspronkelijke instructies en controleer of uitschakelen goed werkt.
5. Ricontrolla la firma dopo ogni aggiornamento del target. Una corrispondenza riuscita non garantisce che la logica circostante abbia ancora lo stesso significato.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Doelen op afstand met `ceserver`

`ceserver` geeft de Cheat Engine-GUI toegang tot procesenumeratie, geheugentoegang en debugging. Le build ufficiali sono disponibili per Linux e Android. Esegui sul target la versione con l'architettura corrispondente e connettiti tramite la scheda **Rete** . Op Android voorkom je blootstelling aan het netwerk door de standaardpoort door te sturen:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

Il bridge di terze parti `frida-ceserver` può fornire un'interfaccia compatibile con Cheat Engine per i target iOS. Non è il `ceserver` ufficiale e le operazioni supportate potrebbero essere diverse.<sup>[[2]](#references)</sup>

Considera che il protocollo concede accesso a livello di debugger. Associalo all'interfaccia loopback oppure instrada la connessione tramite un tunnel SSH/ADB. Non esporre mai la porta TCP 52736 a una rete non attendibile. Arresta il server al termine della sessione.

## <span class="translation-source-anchor" id="operational-safety"></span>Veilig werken

Connettiti solo a software di tua proprietà o che sei autorizzato a testare. Non eseguire Cheat Engine accanto a un gioco online o a un endpoint di produzione. Le scritture in memoria, il codice iniettato, i driver e DBVM possono causare arresti anomali o danneggiare il target.<sup>[[3]](#references)</sup>

Scarica le build dal sito ufficiale oppure compila il codice sorgente pubblicato. I prodotti di sicurezza spesso classificano gli editor di memoria, i debugger e i relativi driver come strumenti di hacking. Non disattivare globalmente la protezione dell'host. Usa una VM dedicata o un host di test e verifica l'artefatto prima di eseguirlo.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Releaseopmerkingen van Cheat Engine 7.5](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [frida-ceserver-bridge voor doelen op afstand](https://github.com/gmh5225/frida-ceserver)
- [3] [Notizie ufficiali sulle versioni di Cheat Engine](https://www.cheatengine.org/)
- [4] [Wiki di Cheat Engine: AOB di Auto Assembler](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
