# <span class="translation-source-anchor" id="macos-python-application-injection"></span>Iniezione di applicazioni Python su macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="via-the-pythonwarnings-and-browser-environment-variables"></span>Tramite le variabili d’ambiente `PYTHONWARNINGS` e `BROWSER`

Se un utente malintenzionato può controllare l’ambiente di un processo Python, la combinazione di `PYTHONWARNINGS` e `BROWSER` può provocare l’esecuzione di comandi quando Python importa il modulo `antigravity` durante l’elaborazione di un’opzione di avviso appositamente predisposta. La tecnica si basa sull’apertura di un URL da parte di `antigravity` tramite il modulo Python `webbrowser`, che rispetta la variabile d’ambiente `BROWSER`.<sup>[[1]](#references)</sup>

```bash
# Generate an example Python script.
echo "print('hi')" > /tmp/script.py

# Create /tmp/hacktricks through the inherited environment.
PYTHONWARNINGS="all:0:antigravity.x:0:0" BROWSER="/bin/sh -c 'touch /tmp/hacktricks' #%s" python3 /tmp/script.py

# With isolated mode, inject the warning rule using -W instead.
BROWSER="/bin/sh -c 'touch /tmp/hacktricks' #%s" python3 -I -W all:0:antigravity.x:0:0 /tmp/script.py
```

## <span class="translation-source-anchor" id="via-pythonpath-and-sitecustomizepy"></span>Tramite `PYTHONPATH` e `sitecustomize.py`

Durante il normale avvio, il modulo Python `site` aggiunge i percorsi specifici del sito e poi tenta di importare un modulo denominato `sitecustomize`. Inserendo per primo in `PYTHONPATH` una directory leggibile dall’attaccante, un utente malintenzionato che controlla l’ambiente del processo può fare in modo che Python importi un payload prima dello script di destinazione. Il flag `-S` disabilita l’inizializzazione automatica di `site`, mentre la modalità isolata (`-I`) ignora `PYTHONPATH` e implica `-s` e `-E`.<sup>[[2]](#references)[[3]](#references)</sup>

```bash
mkdir -p /tmp/python-startup
cat >/tmp/python-startup/sitecustomize.py <<'EOF'
from pathlib import Path
Path('/tmp/python-sitecustomize-executed').touch()
EOF

PYTHONPATH=/tmp/python-startup python3 /tmp/script.py
```

Per ottenere persistenza tramite un sito utente scrivibile anziché tramite un `PYTHONPATH` ereditato, consulta [File di avvio Python `.pth`, `.start` e `usercustomize`](../../macos-auto-start-locations.md#python-startup-files-pth--usercustomize--sitecustomize).

## <span class="translation-source-anchor" id="via-pythoninspect-and-pythonstartup-after-a-script"></span>Tramite `PYTHONINSPECT` e `PYTHONSTARTUP` dopo uno script

A partire da CPython 3.13, uno script avviato con `PYTHONINSPECT=1` apre una sessione interattiva al termine dell’esecuzione. Se lo standard input è un terminale ed è disponibile PyREPL, la sessione esegue il file indicato da `PYTHONSTARTUP` **dopo** lo script di destinazione e prima del prompt. Un utente malintenzionato che controlla entrambe le variabili ereditate e un file di avvio leggibile può quindi eseguire codice nel processo di destinazione senza modificare lo script. Si tratta di un trigger successivo allo script, non di un normale hook di avvio.<sup>[[3]](#references)[[5]](#references)[[6]](#references)</sup>

```bash
cat >/tmp/python-post.py <<'EOF'
from pathlib import Path
Path('/tmp/python-post-executed').touch()
EOF

# Run from a terminal using CPython 3.13+; exit the resulting prompt with Ctrl-D.
PYTHONINSPECT=1 PYTHONSTARTUP=/tmp/python-post.py python3.13 /tmp/script.py
```

Questa catena non esegue il file di avvio nelle versioni precedenti di CPython, quando lo standard input non è un terminale o quando `PYTHON_BASIC_REPL` forza la REPL di base. `-E` e `-I` ignorano le variabili `PYTHON*`. Verifica l’interprete effettivo e il contesto del terminale prima di affidarti a questo percorso.<sup>[[3]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="via-pythonbreakpoint"></span>Tramite `PYTHONBREAKPOINT`

A partire da Python 3.7 (PEP 553), la funzione integrata `breakpoint()` importa e chiama ciò a cui punta `sys.breakpointhook`; tale destinazione viene ricavata dalla variabile d’ambiente **`PYTHONBREAKPOINT`** (`package.module.callable`). Sia l’importazione del modulo indicato sia la chiamata dell’oggetto richiamabile avvengono prima che normalmente compaia il debugger; pertanto, un utente malintenzionato che controlla l’ambiente di un processo che raggiunge una chiamata a `breakpoint()` (una situazione comune negli script di manutenzione/debug, e talvolta ancora presente nei percorsi di produzione) ottiene l’esecuzione di codice.<sup>[[4]](#references)</sup>

```bash
cat >/tmp/bp.py <<'EOF'
import sys
print("before")
breakpoint(*sys.argv[1:])
EOF

# breakpoint() invokes the chosen callable with its arguments
PYTHONBREAKPOINT="os.system" python3 /tmp/bp.py "touch /tmp/py-bp-executed"
ls -la /tmp/py-bp-executed
```

A differenza di `PYTHONWARNINGS`/`PYTHONPATH`, in questo caso è necessario che il programma raggiunga effettivamente una chiamata a `breakpoint()`, ma è sufficiente anche il **caricamento del modulo e i suoi effetti collaterali** (basta indicare un modulo importabile qualsiasi — ad esempio uno inserito per primo in `PYTHONPATH` — il cui codice viene eseguito al livello superiore). Impostando `PYTHONBREAKPOINT=0` si disabilita completamente l’hook.



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Hacking con le variabili d’ambiente - elttam](https://www.elttam.com/blog/env/)
- [2] [sito — Hook di configurazione specifico per il sito](https://docs.python.org/3/library/site.html)
- [3] [Riga di comando e ambiente Python](https://docs.python.org/3/using/cmdline.html)
- [4] [PEP 553 — breakpoint() integrato e PYTHONBREAKPOINT](https://peps.python.org/pep-0553/)
- [5] [Instradamento della REPL dell’interprete CPython (`Modules/main.c`)](https://github.com/python/cpython/blob/v3.15.2/Modules/main.c)
- [6] [Esecuzione del file di avvio di PyREPL in CPython (`Lib/_pyrepl/main.py`)](https://github.com/python/cpython/blob/v3.15.2/Lib/_pyrepl/main.py)
{{#include ../../../banners/hacktricks-training.md}}
