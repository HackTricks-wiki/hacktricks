# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>Esecuzione tramite condivisione drop di un'estensione di VS Code

{{#include ../banners/hacktricks-training.md}}

Le estensioni di VS Code e le estensioni Visual Studio VSSDK usano entrambe il formato `.vsix`, ma hanno manifest e runtime diversi. Una condivisione SMB scrivibile usata come drop diventa un percorso di esecuzione **solo se** un altro utente o un job di distribuzione installa i relativi pacchetti in VS Code. A quel punto, la funzione `activate()` dell'estensione viene eseguita nell'host dell'estensione con i privilegi di quell'utente. Scrivere un `.vsix` in una condivisione, da solo, non lo esegue.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Flusso di creazione e attivazione del pacchetto

Per prima cosa, verifica la versione di VS Code che consumerà l'estensione e che la condivisione venga effettivamente sincronizzata o che l'estensione venga installata. Genera un'estensione TypeScript e inserisci l'azione Node.js prevista in `activate()`. Usa un evento di attivazione che venga eseguito senza che l'utente selezioni un comando, ad esempio `onStartupFinished`, quindi compila e crea il pacchetto dell'estensione. `engines.vscode` è il **vincolo di compatibilità del runtime**; allineare `@types/vscode` alla versione dell'API di destinazione è una misura di compatibilità in fase di compilazione, non un requisito in fase di installazione.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

Per un editor che esegue VS Code 1.118, i campi pertinenti di `package.json` sono:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

Un controllo minimo di `activate()` può eseguire un comando e registrare il relativo output dall’host dell’estensione. Sostituisci l’azione di test solo dopo aver verificato che il pacchetto sia attivato nell’account/sessione previsto/a. L’evento `onStartupFinished` viene eseguito dopo l’avvio, quindi non costituisce una prova dell’esecuzione finché l’editor non viene effettivamente avviato e l’estensione non è installata e abilitata.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

Un aggressore con accesso in scrittura alla condivisione di drop può caricare il pacchetto testato e attendere il job che lo utilizzerà. Nell’esempio di Checkpoint, l’accesso alla condivisione dell’account ripristinato ha fornito tale accesso in scrittura; l’account iniziale con privilegi limitati poteva solo leggere la condivisione. Tieni distinti questi due prerequisiti. Per le estensioni di **Visual Studio**, consulta il capitolo separato [Abuso delle estensioni VSIX di Visual Studio](visual-studio-vsix-extension-abuse.md), anziché seguire questa procedura per VS Code.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Eventi di attivazione](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Pubblicazione delle estensioni](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
