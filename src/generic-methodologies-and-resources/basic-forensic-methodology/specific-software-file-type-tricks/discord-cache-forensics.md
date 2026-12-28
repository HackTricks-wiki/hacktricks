# <span class="translation-source-anchor" id="discord-cache-forensics-chromium-disk-cache"></span>Analisi forense della cache di Discord (cache su disco di Chromium)

{{#include ../../../banners/hacktricks-training.md}}

Questa pagina riassume come eseguire il triage degli artefatti della cache di Discord Desktop per individuare contenuti multimediali memorizzati localmente, endpoint webhook e correlazioni delle attività. Il client desktop di Discord usa Electron, che memorizza i dati di sessione, come la cache su disco, in `sessionData`.<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="where-to-look-windowsmacoslinux"></span>Dove cercare (Windows/macOS/Linux)

- Windows: `%AppData%\discord\Cache\Cache_Data`
- macOS: `~/Library/Application Support/discord/Cache/Cache_Data`
- Linux: `~/.config/discord/Cache/Cache_Data`

Questi sono i percorsi predefiniti usati dal parser in questione; Electron consente a un'applicazione di sostituire `sessionData`, quindi verifica il percorso effettivo del profilo durante l'acquisizione.<sup>[[2]](#references)[[4]](#references)</sup>

La struttura `index` + `data_#` + `f_######` corrisponde al backend della cache su disco blockfile di Chromium; non classificarla come Simple Cache senza aver verificato il backend, perché Chromium documenta implementazioni di cache distinte.<sup>[[5]](#references)</sup>

Principali strutture su disco all'interno di `Cache_Data`:
- `index`: indice della cache blockfile usato per individuare le voci.
- `data_#`: file a blocchi di dimensione fissa che possono contenere metadati della cache, intestazioni HTTP e dati delle risposte.
- `f_######`: file separati usati per i dati che superano il limite dei file a blocchi; questi file contengono i dati memorizzati senza le intestazioni dei file a blocchi.

L'eliminazione di messaggi, canali o server non garantisce la rimozione dei byte già memorizzati localmente nella cache, ma Chromium può espellere o ricreare i file della cache in qualsiasi momento. Considera gli artefatti residui come prove fortuite e usa gli orari di modifica dei file solo come indicazioni approssimative di scritture locali, da correlare con altri dati telemetrici.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="what-can-be-recovered"></span>Cosa è possibile recuperare

A seconda di ciò che è stato scaricato e non ancora espulso, il triage può consentire di recuperare allegati, contenuti multimediali, URL e hash di file memorizzati nella cache; la sola cache non dimostra che un elemento sia stato esfiltrato.<sup>[[1]](#references)[[2]](#references)[[5]](#references)</sup>

- Allegati e miniature a cui fanno riferimento gli URL della CDN di Discord.
- Immagini, GIF e video (ad esempio, `.jpg`, `.png`, `.gif`, `.webp`, `.mp4` e `.webm`).
- URL di webhook come `https://discord.com/api/webhooks/...`.<sup>[[2]](#references)[[7]](#references)</sup>
- Chiamate API di Discord come `https://discord.com/api/vX/...`.<sup>[[2]](#references)</sup>
- Hash SHA-256 dei contenuti multimediali recuperati, da confrontare con dataset noti o feed di intelligence.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="quick-triage-manual"></span>Triage rapido (manuale)

- Cerca nella cache gli artefatti ad alto valore indicativo. Questi pattern rispecchiano le espressioni URL del parser in questione e sono filtri di triage, non indicatori esaustivi.<sup>[[2]](#references)</sup>
  - Endpoint webhook:
    - Windows: findstr /S /I /C:"https://discord.com/api/webhooks/" "%AppData%\discord\Cache\Cache_Data\*"
    - Linux/macOS: strings -a Cache_Data/* | grep -i "https://discord.com/api/webhooks/""
  - URL degli allegati/CDN:
    - strings -a Cache_Data/* | grep -Ei "https://(cdn|media)\.discordapp\.com/attachments/"
  - Chiamate API di Discord:
    - strings -a Cache_Data/* | grep -Ei "https://discord(app)?\.com/api/v[0-9]+/"
- Ordina le voci memorizzate nella cache in base all'ora di modifica per ricostruire una sequenza approssimativa; mtime è un indicatore del file system e da solo non stabilisce quando un oggetto Discord è stato recuperato o inviato.<sup>[[2]](#references)[[5]](#references)[[6]](#references)</sup>
  - Windows PowerShell: Get-ChildItem "$env:AppData\discord\Cache\Cache_Data" -File -Recurse | Sort-Object LastWriteTime | Select-Object LastWriteTime, FullName

## <span class="translation-source-anchor" id="parsing-f_-entries-http-body--headers"></span>Analisi delle voci f_* (corpo e intestazioni HTTP)

Nel layout blockfile, i file `f_######` sono flussi di dati separati e non è garantito che inizino con una risposta HTTP completa. Se un file acquisito contiene intestazioni HTTP serializzate seguite da `\r\n\r\n`, dividi al primo delimitatore ed esamina:<sup>[[2]](#references)[[5]](#references)</sup>
- Content-Type: per dedurre il tipo di contenuto
- Content-Location o X-Original-URL: URL remoto originale per anteprima/correlazione
- Content-Encoding: può essere gzip/deflate/br (Brotli).

È quindi possibile estrarre i contenuti multimediali separando le intestazioni dal corpo e, facoltativamente, decomprimendo in base a `Content-Encoding`; il parser indicato gestisce Brotli, gzip e deflate. Il rilevamento tramite byte magici è utile quando `Content-Type` è assente, ma resta un'euristica.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="automated-dfir-discord-forensic-suite-cligui"></span>DFIR automatizzata: Discord Forensic Suite (CLI/GUI)

- Repository: [Discord Forensic Suite](https://github.com/jwdfir/discord_cache_parser).<sup>[[1]](#references)</sup>
- Funzione: esegue la scansione ricorsiva della cartella della cache di Discord, individua URL di webhook/API/allegati, analizza i corpi `f_*`, estrae facoltativamente i contenuti multimediali e genera rapporti HTML e CSV, oltre a una cronologia cronologica facoltativa con hash SHA-256.<sup>[[1]](#references)[[2]](#references)</sup>

Esempio di utilizzo CLI:

```powershell
# Acquire a copy of the cache for offline parsing, then run on Windows:
python discord_forensic_suite_cli `
  --cache "$env:APPDATA\discord\Cache\Cache_Data" `
  --outdir "C:\IR\discord-cache" `
  --output discord_cache_report `
  --format both `
  --timeline `
  --extra `
  --carve `
  --verbose
```

La CLI definisce le seguenti opzioni e i relativi nomi di output:<sup>[[2]](#references)</sup>
- --cache: percorso della directory Cache_Data di Discord
- --format html|csv|both
- --timeline: genera una cronologia CSV ordinata (in base all'ora di modifica)
- --extra: esegue la scansione anche delle cartelle Code Cache e GPUCache adiacenti
- --carve: estrae contenuti multimediali dai byte grezzi della cache usando firme riconosciute (immagini/video)
- Output: `<output>.html`, `<output>.csv`, eventualmente `<output>_timeline.csv`, e una cartella `<output>_media` contenente file estratti o recuperati.

## <span class="translation-source-anchor" id="analyst-tips"></span>Suggerimenti per gli analisti

- Correlate l’ora di modifica (mtime) dei file `f_*` e `data_*` con i periodi di attività degli utenti o degli aggressori e con telemetria indipendente; mtime non è un timestamp definitivo dell’evento.<sup>[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Calcolate l’hash dei file multimediali recuperati (SHA-256) e confrontatelo con i dataset di file noti come dannosi o esfiltrati.<sup>[[1]](#references)[[2]](#references)</sup>
- Considerate gli URL dei webhook estratti come credenziali. Non richiamateli solo per verificarne la disponibilità; conservateli in modo sicuro, coordinate la revoca o la rotazione e utilizzate la telemetria di rete correlata per le ricerche retrospettive.<sup>[[7]](#references)</sup>
- L’eliminazione lato server non garantisce la distruzione dei byte memorizzati localmente nella cache. Se è possibile acquisirli, raccogliete l’intera directory `Cache` e le cache adiacenti correlate (`Code Cache`, `GPUCache`) prima dell’espulsione o della ricreazione della cache.<sup>[[2]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Suite forense di Discord (CLI/GUI)](https://github.com/jwdfir/discord_cache_parser)
- [2] [CLI della suite forense di Discord](https://raw.githubusercontent.com/jwdfir/discord_cache_parser/refs/heads/main/discord_forensic_suite_cli)
- [3] [Come Discord ha aggiornato senza problemi milioni di utenti all’architettura a 64 bit](https://discord.com/blog/how-discord-seamlessly-upgraded-millions-of-users-to-64-bit-architecture)
- [4] [app | Electron](https://www.electronjs.org/docs/latest/api/app)
- [5] [Cache del disco](https://www.chromium.org/developers/design-documents/network-stack/disk-cache/)
- [6] [Discord come C2 e le prove cache lasciate dietro](https://www.pentestpartners.com/security-blog/discord-as-a-c2-and-the-cached-evidence-left-behind/)
- [7] [Webhook di Discord – Esegui webhook](https://discord.com/developers/docs/resources/webhook#execute-webhook)

{{#include ../../../banners/hacktricks-training.md}}
