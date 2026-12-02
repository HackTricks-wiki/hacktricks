# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>Ausführung über VS-Code-Erweiterungsfreigaben

{{#include ../banners/hacktricks-training.md}}

VS-Code-Erweiterungen und Visual-Studio-VSSDK-Erweiterungen verwenden beide die `.vsix`-Paketierung, haben jedoch unterschiedliche Manifeste und Laufzeitumgebungen. Eine beschreibbare SMB-Ablagefreigabe wird nur dann zu einem Ausführungspfad, **wenn** ein anderer Benutzer oder ein Bereitstellungsauftrag ihre Pakete in VS Code installiert. Die Funktion `activate()` der Erweiterung wird dann im Erweiterungshost mit den Berechtigungen dieses Benutzers ausgeführt. Das bloße Schreiben einer `.vsix`-Datei auf eine Freigabe führt sie nicht aus.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Paketierungs- und Aktivierungsablauf

Stelle zunächst die verwendete VS-Code-Version fest und prüfe, ob die Freigabe tatsächlich synchronisiert oder installiert wird. Erzeuge eine TypeScript-Erweiterung und füge die gewünschte Node.js-Aktion in `activate()` ein. Verwende ein Aktivierungsereignis, das ohne einen vom Benutzer ausgewählten Befehl ausgelöst wird, etwa `onStartupFinished`, und kompiliere und paketier anschließend die Erweiterung. `engines.vscode` ist das **Kompatibilitätstor zur Laufzeit**; `@types/vscode` an die Zielversion der API anzupassen, ist eine Maßnahme zur Buildzeit-Kompatibilität und keine Installationsanforderung.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

Für einen Editor, auf dem VS Code 1.118 läuft, sind die relevanten Felder in `package.json`:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

Eine minimale `activate()`-Prüfung kann einen Befehl ausführen und seine Ausgabe im Erweiterungshost protokollieren. Ersetze die Testaktion erst, nachdem du überprüft hast, dass das Paket im erwarteten Konto/in der erwarteten Sitzung aktiviert ist. Das Ereignis `onStartupFinished` tritt nach dem Start auf und ist daher kein Beleg für die Ausführung, solange der Editor nicht tatsächlich gestartet und die Erweiterung installiert und aktiviert ist.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

Ein Angreifer mit Schreibzugriff auf die Drop-Freigabe kann das getestete Paket hochladen und auf den Job warten, der es verarbeitet. Im Checkpoint-Beispiel ermöglichte der Freigabezugriff des wiederhergestellten Kontos diesen Schreibzugriff; das Konto mit den geringen Berechtigungen, mit dem der Zugriff begann, konnte die Freigabe nur lesen. Halten Sie diese beiden Voraussetzungen auseinander. Verwenden Sie für **Visual Studio**-Erweiterungen statt dieses VS-Code-Workflows das separate Kapitel [Missbrauch von Visual Studio-VSIX-Erweiterungen](visual-studio-vsix-extension-abuse.md).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Aktivierungsereignisse](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Erweiterungen veröffentlichen](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
