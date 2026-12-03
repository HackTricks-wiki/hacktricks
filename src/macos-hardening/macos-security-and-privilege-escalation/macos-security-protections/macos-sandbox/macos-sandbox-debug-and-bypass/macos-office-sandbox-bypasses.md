# <span class="translation-source-anchor" id="macos-office-sandbox-bypasses"></span>Elusioni della sandbox di Office per macOS

{{#include ../../../../../banners/hacktricks-training.md}}

Di seguito sono riportate **storiche evasioni della sandbox di Microsoft Office per Mac**. Documentano errori riutilizzabili nella gestione dei confini di fiducia, ma non si deve presumere che le versioni di Office/macOS corrette siano vulnerabili senza riprodurre esattamente la versione e i criteri.

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-launchagents"></span>Elusione della sandbox di Word tramite LaunchAgents

L'applicazione interessata utilizzava una regola sandbox personalizzata tramite `com.apple.security.temporary-exception.sbpl`. Consentiva i file regolari il cui nome base iniziava con `~$`: `(require-any (require-all (vnode-type REGULAR-FILE) (regex #"(^|/)~$[^/]+$")))`.<sup>[[1]](#references)</sup>

Pertanto, evadere la sandbox era semplice come **scrivere un `plist`** LaunchAgent in `~/Library/LaunchAgents/~$escape.plist`.

Consulta qui il [**report originale**](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zip"></span>Elusione della sandbox di Word tramite elementi di login e zip

Ricorda che, dalla prima evasione, Word può scrivere file arbitrari il cui nome inizia con `~$`, anche se dopo la correzione della vulnerabilità precedente non era possibile scrivere in `/Library/Application Scripts` o in `/Library/LaunchAgents`.

La sandbox interessata consentiva di creare un **elemento di login**, che viene avviato quando l'utente accede. Il percorso dimostrato richiedeva un'applicazione con firma e notarizzazione accettabili e non consentiva argomenti arbitrari, quindi aggiungere `bash` con un argomento per una shell inversa non era sufficiente.<sup>[[2]](#references)</sup>

Dopo la precedente elusione della sandbox, Microsoft ha disabilitato la possibilità di scrivere file in `~/Library/LaunchAgents`. Tuttavia, si è scoperto che se si aggiunge un **file zip come elemento di login** , l'`Archive Utility` lo **decomprime** semplicemente nella posizione corrente. Quindi, poiché per impostazione predefinita la cartella `LaunchAgents` in `~/Library` non viene creata, era possibile **inserire in uno zip un plist in `LaunchAgents/~$escape.plist`** e **collocare** il file zip in **`~/Library`** , così che, decomprimendolo, raggiungesse la destinazione di persistenza.

Consulta qui il [**report originale**](https://objective-see.org/blog/blog_0x4B.html).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zshenv"></span>Elusione della sandbox di Word tramite elementi di login e .zshenv

(Ricorda che, dalla prima evasione, Word può scrivere file arbitrari il cui nome inizia con `~$`).

Tuttavia, la tecnica precedente aveva un limite: se la cartella **`~/Library/LaunchAgents`** esisteva perché era stata creata da un altro software, non funzionava. Per questo è stata scoperta una diversa sequenza di elementi di login.

Un aggressore potrebbe creare **`.bash_profile`** e **`.zshenv`** contenenti il payload e archiviarli, e scrivere il file ZIP nella directory home della **vittima** come **`~/~$escape.zip`**.

Quindi, aggiungere il file ZIP e **Terminale** come elementi di login. Al successivo accesso, Utility di archiviazione estrae i file nascosti nella directory home dell'utente e la shell di Terminale valuta il file di avvio applicabile (`.bash_profile` per il percorso Bash dimostrato oppure `.zshenv` per Zsh).<sup>[[3]](#references)</sup>

Consulta qui il [**report originale**](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-env-variables"></span>Elusione della sandbox di Word con open e variabili d'ambiente

I processi in sandbox potevano comunque richiedere l'avvio di applicazioni tramite **`open`**. L'applicazione avviata veniva eseguita nel proprio contesto di sicurezza, anziché ereditare esattamente il profilo sandbox di Word.<sup>[[4]](#references)</sup>

L'utility `open` interessata disponeva di un'opzione **`--env`** per specificare variabili d'ambiente. L'exploit creava `.zshenv` all'interno della sandbox, impostava `HOME` su quella directory e avviava Terminale affinché Zsh lo valutasse. La catena segnalata impostava anche la variabile privata con un errore di battitura `__OSINSTALL_ENVIROMENT`; mantieni esattamente questa grafia quando riproduci la PoC storica.<sup>[[4]](#references)</sup>

Consulta qui la [**segnalazione originale**](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/).<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-stdin"></span>Elusione della sandbox di Word con Open e stdin

L’utility **`open`** supportava anche il parametro **`--stdin`** (e, dopo la precedente elusione, non era più possibile usare `--env`).

Sebbene l’applicazione Python di Apple rifiutasse uno script in quarantena, il flusso di lavoro vulnerabile poteva fornire lo stesso script tramite lo standard input, aggirando il controllo di quarantena basato sui file:<sup>[[5]](#references)</sup>

1. Crea un file **`~$exploit.py`** contenente comandi Python arbitrari.
2. Esegui `open --stdin='~$exploit.py' -a Python`. L’applicazione Python avviata riceve il codice fornito tramite lo standard input e, nelle versioni vulnerabili, viene eseguita al di fuori della sandbox di Word perché LaunchServices la crea sotto `launchd`.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Uscire dalla sandbox – Microsoft Office su macOS](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)
- [2] [Office Drama su macOS](https://objective-see.org/blog/blog_0x4B.html)
- [3] [Elusione della sandbox di Office365 su macOS](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [4] [Analisi tecnica di CVE-2021-30864](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)
- [5] [Alla scoperta di una vulnerabilità di evasione dalla sandbox delle app di macOS: approfondimento su CVE-2022-26706 - Blog sulla sicurezza Microsoft](https://www.microsoft.com/en-us/security/blog/2022/07/13/uncovering-a-macos-app-sandbox-escape-vulnerability-a-deep-dive-into-cve-2022-26706/)

{{#include ../../../../../banners/hacktricks-training.md}}
