# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>VS Code-uitbreiding-uitvoering vanaf ’n drop share

{{#include ../banners/hacktricks-training.md}}

VS Code-uitbreidings en Visual Studio VSSDK-uitbreidings gebruik albei `.vsix`-verpakking, maar hulle het verskillende manifeste en loopomgewings. ’n Skryfbare SMB-drop share word slegs ’n uitvoeringspad **as** ’n ander gebruiker of ontplooiingstaak sy pakkette in VS Code installeer. Die uitbreiding se `activate()`-funksie loop dan in die uitbreidinggasheer met daardie gebruiker se voorregte. Om bloot ’n `.vsix` na ’n share te skryf, voer dit nie uit nie.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Pakket- en aktiveringswerkvloei

Bevestig eers die VS Code-weergawe wat die pakket gaan gebruik en dat die share werklik gesinchroniseer of geïnstalleer word. Genereer ’n TypeScript-uitbreiding en plaas die beoogde Node.js-aksie in `activate()`. Gebruik ’n aktiveringsgebeurtenis wat loop sonder ’n opdrag wat deur die gebruiker gekies is, soos `onStartupFinished`, en kompileer en verpak dan die uitbreiding. `engines.vscode` is die **versoenbaarheidspoort vir die looptyd**; om `@types/vscode` by die teiken-API-weergawe te laat pas, is ’n versoenbaarheidsmaatreël tydens bou, nie ’n vereiste tydens installasie nie.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

Vir ’n redigeerder wat VS Code 1.118 gebruik, is die relevante `package.json`-velde:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

’n Minimale `activate()`-kontrole kan ’n opdrag uitvoer en die uitvoer daarvan vanaf die uitbreidingsgasheer aanteken. Vervang die toetsaksie eers nadat jy bevestig het dat die pakket in die verwagte rekening/sessie geaktiveer is. Die `onStartupFinished`-gebeurtenis vind ná opstart plaas, dus is dit nie bewys van uitvoering totdat die redigeerder werklik begin en die uitbreiding geïnstalleer en geaktiveer is nie.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

’n Aanvaller met skryftoegang tot die drop-gedeelde vouer kan die getoetste pakket oplaai en wag totdat die taak wat dit verwerk, loop. In die Checkpoint-voorbeeld het die herstelde rekening se toegang tot die gedeelde vouer daardie skryftoegang verskaf; die laevoorregte begingebruiker kon die gedeelde vouer slegs lees. Hou dié twee voorvereistes apart. Gebruik vir **Visual Studio**-uitbreidings die afsonderlike hoofstuk oor [misbruik van Visual Studio VSIX-uitbreidings](visual-studio-vsix-extension-abuse.md), eerder as hierdie VS Code-werkvloei.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Aktiveringsgebeurtenisse](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Publisering van uitbreidings](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
