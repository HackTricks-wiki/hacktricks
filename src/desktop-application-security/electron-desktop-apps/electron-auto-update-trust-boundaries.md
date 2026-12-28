# <span class="translation-source-anchor" id="electron-auto-update-trust-boundaries"></span>Confini di fiducia dell’aggiornamento automatico di Electron

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="electron-auto-update-attack-surface"></span>Superficie di attacco dell’aggiornamento automatico di Electron

Considera un sistema di aggiornamento come un confine di esecuzione di codice remoto: recupera contenuti eseguibili, decide se sono più recenti e attendibili, li prepara localmente e li passa a un programma di installazione. Esamina l’intero grafo di fiducia: indice delle release, metadati per versione, artefatto, firme distaccate, chiave di verifica incorporata, cache, percorso temporaneo e programma di installazione, non soltanto se il file finale `.app` è firmato.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="high-value-tests"></span>Test di particolare importanza

- **Rollback/replay:** riproduci un manifest precedentemente valido e il relativo artefatto ancora firmato. Una firma autentica il proprio contenuto, ma non ne garantisce l’attualità; il client deve rifiutare le versioni inferiori a una soglia monotona persistente, a meno che una policy di ripristino autenticata non autorizzi esplicitamente il rollback.<sup>[[2]](#references)</sup>
- **Sostituzione di metadati/artefatto:** modifica in modo indipendente la versione, l’URL, l’hash previsto, l’artefatto e la firma distaccata. Prova anche a combinare una coppia valida di artefatto e firma di una release con i metadati di un’altra. Se i metadati della release non sono firmati, TLS o un eseguibile finale firmato non impediscono a un’origine/CDN compromessa di modificare la logica di selezione.<sup>[[1]](#references)[[2]](#references)</sup>
- **Confusione tra canali firmati:** distribuisci tramite il feed di produzione una build alpha, beta, di sviluppo o di debug firmata legittimamente. Riutilizzare la stessa chiave e la stessa policy in ambienti diversi consente all’artefatto di superare un controllo basato solo sul firmatario; l’identità/il canale di produzione deve far parte della policy autenticata oppure occorre usare una radice di fiducia separata.<sup>[[2]](#references)</sup>
- **TOCTOU del file temporaneo:** determina se la verifica apre un percorso e se l’installazione riapre poi lo stesso percorso. Se un utente malintenzionato locale può rinominare, sostituire o reindirizzare l’oggetto preparato tra queste operazioni, il programma di installazione potrebbe utilizzare byte mai verificati. Una directory di preparazione con modalità `0700` limita l’accesso, ma non rende atomiche le due operazioni.<sup>[[2]](#references)</sup>

Il triage statico e quello in fase di esecuzione possono individuare rapidamente questi confini.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
npx asar extract /path/to/app.asar /tmp/app-src
rg -n 'autoUpdater|electron-updater|setFeedURL|latest\.yml|allowInsecureTLS|downgrade' /tmp/app-src
rg -n 'sha(256|512)|ed25519|verify|signature|version|mkdtemp|chmod|rename' /tmp/app-src
sudo fs_usage -w -f filesystem "$PID" | rg -i 'update|latest|\.ya?ml|\.zip|\.dmg|tmp'
```

Durante un test autorizzato, intercetta il controllo degli aggiornamenti, archivia ogni risposta e modifica un campo alla volta. Quindi esamina la proprietà e la modalità della directory di preparazione e traccia le aperture dei file dal download all’installazione. Su macOS, prosegui con i [test dei confini di fiducia del programma di installazione](../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-installers-abuse.md) se il flusso raggiunge un helper con privilegi, e analizza le [debolezze della firma del codice](../../macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-code-signing-weaknesses-and-sandbox-escapes.md) invece di considerare «firmato» come una verifica completa dell’identità.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="expected-binding-and-policy"></span>Associazione e policy previste

Un’architettura difendibile autentica sia i metadati di selezione sia i byte dell’artefatto. Il progetto di riferimento SafeUpdater dimostra l’uso di una chiave pubblica Ed25519 incorporata, manifest e artefatti firmati, un messaggio firmato derivato da `SHA-256(file)` più la versione e un digest SHA-512 dell’artefatto memorizzato nei metadati firmati; è esplicitamente un progetto di riferimento per la ricerca, non un pacchetto pronto per la produzione.<sup>[[1]](#references)[[2]](#references)</sup>

Verifica che l'obiettivo offra inoltre queste proprietà.<sup>[[1]](#references)[[2]](#references)</sup>

- utilizza una rappresentazione firmata non ambigua che associa il digest dell'artefatto alla versione canonica e all'ambiente di rilascio;
- disabilita per impostazione predefinita il downgrade e impone una versione minima accettata per il rollback autorizzato;
- separa la produzione dagli ambienti non di produzione tramite chiavi/canali distinti o dati autenticati delle policy di rilascio; e
- installa il file aperto e già verificato (o un handle/oggetto immutabile equivalente) invece di risolvere di nuovo lo stesso percorso.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Implementazione di riferimento di Doyensec ElectronSafeUpdater](https://github.com/doyensec/ElectronSafeUpdater)
- [2] [Electron SafeUpdater: progettare un meccanismo sicuro di aggiornamento automatico per Electron](https://blog.doyensec.com/2026/02/16/electron-safe-updater.html)

{{#include ../../banners/hacktricks-training.md}}
