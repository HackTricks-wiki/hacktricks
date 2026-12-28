# <span class="translation-source-anchor" id="macos-nodejs-applications-injection"></span>Iniezione nelle applicazioni Node.js su macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Se un utente malintenzionato può controllare l'ambiente di un processo che finisce per avviare **Node.js** (direttamente il binario `node` o qualsiasi CLI basata su Node, come `npm`, `npx`, `yarn`, `pnpm`, `eslint`, `tsc`, `next`, …), diverse variabili d'ambiente fanno sì che il runtime **carichi ed esegua JavaScript controllato dall'utente malintenzionato prima dell'avvio del programma bersaglio**. Si tratta di una primitiva di esecuzione di codice equivalente alle famiglie `PERL5OPT`/`RUBYOPT`/`_JAVA_OPTIONS` degli altri runtime.

Il codice precaricato viene eseguito **nello stesso processo** , con lo stesso UID, ambiente, descrittori di file e diritti del processo vittima; è quindi un vettore diretto di iniezione/innalzamento dei privilegi ogni volta che un processo con privilegi maggiori avvia Node con un ambiente ereditato o influenzato dall'utente malintenzionato.

## <span class="translation-source-anchor" id="node_options----require-file-backed"></span>`NODE_OPTIONS` — `--require` (basato su file)

`NODE_OPTIONS` viene analizzata come se il suo contenuto fosse composto da flag aggiuntivi della riga di comando. `--require` (`-r`) precarica un modulo CommonJS **prima** del punto d'ingresso, quindi il suo codice di primo livello viene eseguito per primo.<sup>[[1]](#references)</sup>

```bash
# Target script
echo "console.log('target script ran')" > /tmp/victim.js

# Attacker-controlled preload module
echo "require('fs').writeFileSync('/tmp/node-require-executed','x'); console.log('[require preload]')" > /tmp/preload.js

NODE_OPTIONS="--require /tmp/preload.js" node /tmp/victim.js
# [require preload]
# target script ran
```

## <span class="translation-source-anchor" id="node_options----import-with-a-data-url-fileless"></span>`NODE_OPTIONS` — `--import` con un URL `data:` (senza file)

A partire da **Node 20.6** , `--import` accetta un URL `data:text/javascript,<code>`, consentendo di precaricare JavaScript come modulo ES **in linea, senza file su disco né directory di moduli**. Il codice deve essere **codificato interamente nell'URL** (uno spazio o un `#` non codificato tronca l'URL data e genera un `SyntaxError`).<sup>[[1]](#references)[[2]](#references)</sup>

```bash
# Build a fully URL-encoded data: URL payload
node -e 'const js="import(\"fs\").then(f=>f.writeFileSync(\"/tmp/node-import-executed\",\"x\"));console.log(\"[import preload]\")"; console.log("data:text/javascript,"+encodeURIComponent(js))' > /tmp/dataurl.txt

NODE_OPTIONS="--import $(cat /tmp/dataurl.txt)" node /tmp/victim.js
# [import preload]
# target script ran
```

Questa è la tecnica abusata nel cloud, ad esempio iniettando `NODE_OPTIONS` nella configurazione di una funzione AWS Lambda (`lambda:UpdateFunctionConfiguration`, senza necessità di `iam:PassRole`) per eseguire codice con il ruolo di esecuzione.

> [!TIP]
> `NODE_OPTIONS` **non può** eseguire codice direttamente: flag come `--eval`/`-e`, `-p` o un percorso di script vengono esplicitamente rifiutati (`node: --eval is not allowed in NODE_OPTIONS`). Usa `--require`/`--import` per indicare il codice.

## <span class="translation-source-anchor" id="node_options--custom-loaders--other-startup-flags"></span>`NODE_OPTIONS` — loader personalizzati/altri flag di avvio

`NODE_OPTIONS` supporta anche altri flag che influiscono sull'avvio e il cui effetto collaterale è l'esecuzione di codice dell'utente malintenzionato, ad esempio un hook del loader ESM:

```bash
# Node >= 20.6 (loader hooks run in a separate thread)
NODE_OPTIONS="--import ./hooks.mjs" node app.mjs
# Older Node
NODE_OPTIONS="--experimental-loader ./hooks.mjs" node app.mjs
```

Qualsiasi launcher basato su Node che avvia un processo figlio `node` in genere **propaga `NODE_OPTIONS`**, quindi un'unica iniezione può influenzare un'intera toolchain (`npm run …`, `npx`, strumenti di build, runner di test, server linguistici).

## `NODE_REPL_EXTERNAL_MODULE`

Quando Node avvia una **REPL interattiva** , carica il modulo indicato da `NODE_REPL_EXTERNAL_MODULE`, eseguendone il codice di primo livello. È utile quando la vittima avvia una shell interattiva `node`/`node -i` (strumenti di sviluppo, console di manutenzione).<sup>[[3]](#references)</sup>

```bash
echo "require('fs').writeFileSync('/tmp/node-repl-executed','x'); module.exports={};" > /tmp/replmod.js
printf '.exit\n' | NODE_REPL_EXTERNAL_MODULE=/tmp/replmod.js node -i
ls -la /tmp/node-repl-executed
```

> [!WARNING]
> `NODE_REPL_EXTERNAL_MODULE` viene intenzionalmente **ignorata** quando si usa la protezione [`kDisableNodeOptionsEnv`](https://nodejs.org/api/cli.html) per avviare un processo figlio, ma una REPL interattiva avviata direttamente la rispetta.

## Electron (`ELECTRON_RUN_AS_NODE`)

Le applicazioni Electron espongono nuovamente l'intero runtime Node se avviate con **`ELECTRON_RUN_AS_NODE=1`**; in tal caso, tutti i vettori `NODE_OPTIONS` descritti sopra si applicano al binario Electron, spesso firmato e dotato di diritti. Vedi:

{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

## <span class="translation-source-anchor" id="other-js-runtimes"></span>Altri runtime JavaScript

- **Bun** legge `NODE_OPTIONS` per compatibilità e supporta il proprio `--preload` (configurabile tramite `bunfig.toml`).
- **Deno** non rispetta `NODE_OPTIONS`; richiede invece flag espliciti (`--import`, `--preload`), quindi non è vulnerabile a un `NODE_OPTIONS` ereditato.

Conferma sempre la versione e l’ambiente di esecuzione esatti, poiché le opzioni accettate cambiano da una release all’altra.

## <span class="translation-source-anchor" id="hardening"></span>Rafforzamento della sicurezza

- Rimuovi `NODE_OPTIONS`, `NODE_REPL_EXTERNAL_MODULE` ed `ELECTRON_RUN_AS_NODE` dall’ambiente prima di avviare Node da un contesto con privilegi maggiori; avvia i processi figli con un ambiente ripulito.
- Considera la possibilità di impostare l’ambiente di destinazione (iniezione della configurazione, `launchd`/`launchctl setenv`, plist/`EnvironmentVariables`, variabili CI, configurazione di Lambda/container) equivalente all’esecuzione di codice in qualsiasi processo Node avviato.
- Monitora l’esecuzione dei processi per rilevare queste variabili, proprio come [Shield](https://github.com/theevilbit/Shield) segnala `ELECTRON_RUN_AS_NODE` e le variabili di iniezione dyld.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione della CLI di Node.js — `NODE_OPTIONS`, `--require`, `--import`](https://nodejs.org/api/cli.html#node_optionsoptions)
- [2] [ESM di Node.js — `--import` e URL `data:`](https://nodejs.org/api/esm.html#data-imports)
- [3] [REPL di Node.js — `NODE_REPL_EXTERNAL_MODULE`](https://nodejs.org/api/repl.html#environment-variable-options)

{{#include ../../../banners/hacktricks-training.md}}
