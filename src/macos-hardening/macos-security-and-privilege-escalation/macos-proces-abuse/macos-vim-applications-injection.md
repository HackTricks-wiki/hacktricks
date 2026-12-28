# <span class="translation-source-anchor" id="macos-vimneovim-applications-injection"></span>Iniezione nelle applicazioni Vim/Neovim su macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Il linguaggio di scripting di Vim (Vimscript) può eseguire **comandi Ex arbitrari e comandi shell all'avvio** tramite variabili d'ambiente. Se un processo con privilegi maggiori (un flusso di manutenzione/root, un `sudo vim …`, un editor avviato da un altro strumento, `crontab -e`, `visudo`, `git`/`less` che richiama un editor, …) avvia Vim/Neovim con un ambiente influenzato da un utente malintenzionato, quest'ultimo ottiene l'esecuzione di codice in quel contesto.

## `VIMINIT`

Durante l'inizializzazione Vim legge ed esegue i comandi Ex in **`VIMINIT`**. I comandi Ex includono `:!cmd` (esegue un comando shell) e `:call system(...)`, quindi una singola variabile consente l'esecuzione di codice arbitrario prima che venga modificato qualsiasi file.<sup>[[1]](#references)</sup>

```bash
echo "hi" > /tmp/victim.txt

# Shell command via Ex ':!'
printf ':qa!\n' | VIMINIT='silent! !touch /tmp/vim-executed' vim /tmp/victim.txt
ls -la /tmp/vim-executed

# Pure Vimscript: write the marker and exit without reading stdin
VIMINIT='call writefile(["x"], "/tmp/vim-vimscript")|qall!' vim /tmp/victim.txt
```

Il `:qa!` fornito tramite stdin nel primo esempio chiude l'editor solo dopo l'esecuzione del payload; in uno scenario reale, la vittima può aprire Vim normalmente.

`VIMINIT` viene interpretato come **un'unica riga di comando Ex**. Separare una sequenza con `|` (o con un carattere di nuova riga letterale). Ha la precedenza sul vimrc dell'utente e su `EXINIT`, quindi un payload non necessita di un file di configurazione malevolo e viene eseguito prima della normale configurazione utente.<sup>[[1]](#references)[[2]](#references)</sup>

## `EXINIT`

Se `VIMINIT` non è impostata, Vim (e i binari compatibili con `vi`/`ex`) ripiega su **`EXINIT`**, che viene eseguito allo stesso modo. È la variante classica dell'era vi dello stesso meccanismo.<sup>[[1]](#references)</sup>

```bash
printf ':qa!\n' | EXINIT='silent! !touch /tmp/exinit-executed' vim /tmp/victim.txt
ls -la /tmp/exinit-executed
```

## <span class="translation-source-anchor" id="project-local-rc-with-vim-exrc"></span>File rc locale al progetto con Vim `exrc`

Questa è un'alternativa basata su file a `VIMINIT`. Se la vittima ha abilitato `set exrc` nella propria configurazione utente, Vim carica anche `.vimrc` (quindi `_vimrc` o `.exrc`) dalla **directory di lavoro**, non soltanto dalla directory del file in modifica. Inserire un `.vimrc` locale al progetto e fare in modo che la vittima avvii Vim da quel progetto. Su Unix, Vim applica restrizioni `secure` a un file rc locale appartenente a un altro utente, ma un archivio estratto dalla vittima assegna normalmente al file inserito la proprietà della vittima, aggirando così il controllo.<sup>[[1]](#references)</sup>

Questo indicatore isolato mostra l'attivazione all'avvio senza modificare la configurazione reale dell'utente:<sup>[[1]](#references)</sup>

```bash
lab=$(mktemp -d)
mkdir -p "$lab/home" "$lab/project"
printf 'set exrc\n' > "$lab/home/.vimrc"
printf 'call writefile(["loaded"], "%s/hit")\n' "$lab" > "$lab/project/.vimrc"
(cd "$lab/project" && env -u VIMINIT -u EXINIT HOME="$lab/home" vim -c 'qa!' >/dev/null 2>&1)
test -e "$lab/hit" && echo 'project rc loaded'
rm -r "$lab"
```

Neovim è diverso: le versioni attuali richiedono che i file `.nvim.lua`, `.nvimrc` o `.exrc` locali al progetto siano considerati attendibili prima dell'esecuzione. La fiducia è associata all'hash del contenuto del file, quindi modificare un file già considerato attendibile richiede una nuova decisione di fiducia. Un utente malintenzionato che può soltanto inserire un file in un repository non può presumere che venga eseguito in modo silenzioso tramite `exrc`; distinguere questo percorso con consenso esplicito e vincolato alla fiducia dal percorso `require()` Lua della directory corrente descritto di seguito.<sup>[[4]](#references)[[5]](#references)</sup>

Per un vimrc **utente** scrivibile, anziché uno locale al progetto, vedere [Configurazione di avvio di Vim su macOS](../../macos-auto-start-locations.md#vim-startup-configuration).

## <span class="translation-source-anchor" id="startup-suppression-and-exploitability"></span>Disattivazione dell'avvio e sfruttabilità

Questo meccanismo richiede un **avvio normale**. `vim -u NONE` / `nvim -u NONE` ignorano l'inizializzazione dell'ambiente/utente (e i plugin), mentre `-u <file>` usa quel file. Anche Vim `-es`/`-Es` e Neovim `-es`, `-Es` o `-l` ignorano questi passaggi di inizializzazione. Non confondere `--headless` con una modalità sicura: un normale avvio headless di Neovim elabora comunque `VIMINIT`.<sup>[[1]](#references)[[2]](#references)</sup>

Di conseguenza, convalidare l'intera catena di avvio: la variabile deve superare il wrapper, i criteri di `sudo`, il runner dei processi e la selezione dell'editor; inoltre, il comando finale non deve imporre `-u NONE`/`NORC` né la modalità batch. Un payload affidabile può terminare da sé con `|qall!`, rendendo anche più semplice testare i wrapper che non forniscono un TTY.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="neovim-current-directory-lua-module-hijacking"></span>Dirottamento dei moduli Lua della directory corrente di Neovim

Un primitivo di iniezione distinto di Neovim interessa le build in cui `package.path`/`package.cpath` di Lua contengono ancora modelli che puntano alla directory corrente, come `./?.lua` o `./?.so`. Avviare Neovim da solo non basta: una configurazione o un plugin deve chiamare `require("name")` e nessun loader precedente deve riuscire a risolvere quel nome. Un caso comune è il **controllo di una dipendenza facoltativa** , ad esempio `pcall(require, "optional_dep")`; collocando `optional_dep.lua` in una directory di lavoro controllata da un aggressore, il file viene eseguito senza attivare la funzionalità separata di configurazione locale `'exrc'`. I moduli di base `vim.*` e quelli già trovati in `'runtimepath'` in genere non possono essere oscurati; individua quindi le chiamate effettive a `require()` per moduli mancanti o facoltativi, invece di indovinare i nomi.<sup>[[3]](#references)</sup>

Quanto segue riproduce il primitivo del loader con un marcatore innocuo:<sup>[[3]](#references)</sup>

```bash
mkdir -p /tmp/nvim-cwd-hijack
cat > /tmp/nvim-cwd-hijack/optional_dep.lua <<'LUA'
vim.fn.writefile({"loaded"}, "/tmp/nvim-cwd-hit")
return {}
LUA

cd /tmp/nvim-cwd-hijack
nvim --clean --headless '+lua require("optional_dep")' +qa
cat /tmp/nvim-cwd-hit
```

Controlla la build in esecuzione, invece di affidarti solo alla stringa della versione:<sup>[[3]](#references)</sup>

```bash
nvim --clean --headless '+lua io.write(package.path)' +qa 2>&1 | tr ';' '\n'
```

Il progetto a monte sta lavorando alla rimozione del fallback alla directory corrente durante il normale avvio dell'editor, mantenendo il comportamento degli script Lua (`nvim -l`). Finché la build installata continua a esporre questo comportamento, inserisci questo codice all'**inizio** di `init.lua` (rimuove intenzionalmente i modelli relativi alla directory corrente per i moduli Lua/C, quindi non applicarlo ai flussi di lavoro che ne hanno bisogno):<sup>[[3]](#references)</sup>

```lua
local function drop_cwd(path)
  local keep = {}
  for entry in path:gmatch("[^;]+") do
    if not entry:match("^%./") then keep[#keep + 1] = entry end
  end
  return table.concat(keep, ";")
end
package.path = drop_cwd(package.path)
package.cpath = drop_cwd(package.cpath)
```

## <span class="translation-source-anchor" id="notes-and-caveats"></span>Note e avvertenze

- **Neovim** riconosce sia `VIMINIT` sia il fallback `EXINIT`, ma la normale configurazione utente è `init.vim` o `init.lua`.<sup>[[2]](#references)</sup>
- Il percorso tramite variabile d'ambiente non richiede alcun file scrivibile. L'hijacking dei file rc locali e dei moduli nella directory corrente sono primitivi distinti, basati su file.<sup>[[1]](#references)[[3]](#references)</sup>
- I file rc specifici del progetto sono distinti dai modeline e dal fallback di `require()` alla directory corrente descritto sopra. Vim e Neovim applicano controlli diversi; consulta il flusso di lavoro `exrc` per i singoli progetti illustrato sopra.<sup>[[1]](#references)[[4]](#references)</sup>
- Le variabili di selezione dell'editor determinano soltanto quale programma viene avviato; non garantiscono che `VIMINIT` raggiunga il processo finale. Controlla l'ambiente e gli argomenti esatti al confine di esecuzione di Vim/Neovim.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="hardening"></span>Rafforzamento della sicurezza

- Rimuovi esplicitamente le variabili prima di avviare editor con privilegi elevati o automatizzati: `env -u VIMINIT -u EXINIT /usr/bin/vim -u NONE -- "$file"`. `-u NONE` è importante quando il chiamante deve ignorare tutte le fonti di avvio dell'utente.<sup>[[1]](#references)[[2]](#references)</sup>
- Imposta `EDITOR`/`VISUAL` su percorsi assoluti attendibili, evita di eseguire editor interattivi come root con un ambiente utente ereditato e assicurati che i wrapper non possano ripristinare `VIMINIT`/`EXINIT` dopo la sanificazione.<sup>[[1]](#references)[[2]](#references)</sup>
- Per Neovim, aggiorna a una build che rimuove i modelli di ricerca Lua/C della directory corrente in modalità editor, oppure eliminali prima di caricare i plugin. Quando apri repository non attendibili, controlla nel codice dei plugin le chiamate facoltative a `pcall(require, ...)`.<sup>[[3]](#references)</sup>
- Considera il controllo dell'ambiente dell'editor, della directory di lavoro o della configurazione di avvio di un obiettivo come un potenziale primitivo di esecuzione del codice nel contesto di sicurezza dell'editor.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione di Vim — `starting.txt` (inizializzazione, `VIMINIT`, `EXINIT`)](https://vimhelp.org/starting.txt.html#initialization)
- [2] [Documentazione di Neovim — avvio e inizializzazione](https://neovim.io/doc/user/starting/)
- [3] [Issue #38966 di Neovim — fallback alla directory corrente in `require()`](https://github.com/neovim/neovim/issues/38966)
- [4] [Opzioni di Neovim — `exrc` specifico del progetto e requisito di attendibilità](https://neovim.io/doc/user/options/#%27exrc%27)
- [5] [Modifica di file in Neovim — file attendibili e `:trust`](https://neovim.io/doc/user/editing/#trust)
{{#include ../../../banners/hacktricks-training.md}}
