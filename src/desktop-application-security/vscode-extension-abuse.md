# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>Utekelezaji kupitia Hifadhi ya Pamoja ya VS Code Extension Drop

{{#include ../banners/hacktricks-training.md}}

Viendelezi vya VS Code na viendelezi vya Visual Studio VSSDK vyote hutumia ufungashaji wa `.vsix`, lakini vina manifesti na runtime tofauti. Hifadhi ya pamoja ya SMB inayoruhusu kuandika huwa njia ya utekelezaji **ikiwa tu** mtumiaji mwingine au kazi ya uwekaji itasakinisha vifurushi vyake kwenye VS Code. Kisha, kitendakazi cha `activate()` cha kiendelezi huendeshwa kwenye host ya kiendelezi kikiwa na ruhusa za mtumiaji huyo. Kuandika tu faili ya `.vsix` kwenye hifadhi ya pamoja hakuitekelezi.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Mtiririko wa ufungashaji na uanzishaji

Kwanza, thibitisha toleo la VS Code linalotumika na kwamba hifadhi ya pamoja inasawazishwa au kusakinishwa kweli. Tengeneza kiendelezi cha TypeScript na uweke kitendo cha Node.js kinachokusudiwa ndani ya `activate()`. Tumia tukio la uanzishaji linaloendeshwa bila amri iliyochaguliwa na mtumiaji, kama vile `onStartupFinished`, kisha kompilisha na ufungashe kiendelezi. `engines.vscode` ndiyo **kigezo cha uoanifu wa runtime**; kulinganisha `@types/vscode` na toleo la API lengwa ni hatua ya uoanifu wakati wa kuunda, si sharti la wakati wa kusakinisha.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

Kwa kihariri kinachoendesha VS Code 1.118, sehemu husika za `package.json` ni:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

Ukaguzi mdogo wa `activate()` unaweza kutekeleza amri na kurekodi matokeo yake kutoka kwa extension host. Badilisha kitendo cha majaribio tu baada ya kuthibitisha kuwa kifurushi kimewashwa katika akaunti/sessheni inayotarajiwa. Tukio la `onStartupFinished` hutokea baada ya kuwasha, kwa hiyo si ushahidi wa utekelezaji hadi kihariri kianze na extension iwe imesakinishwa na kuwashwa.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

Mshambuliaji mwenye ruhusa ya kuandika kwenye share ya drop anaweza kupakia kifurushi kilichojaribiwa na kusubiri job itakayotumia kifurushi hicho. Katika mfano wa Checkpoint, ufikiaji wa share wa akaunti iliyorejeshwa ndio uliotoa ruhusa hiyo ya kuandika; akaunti ya mwanzo yenye ruhusa ndogo ingeweza tu kusoma share. Tofautisha mahitaji hayo mawili. Kwa viendelezi vya **Visual Studio**, tumia sura tofauti ya [Matumizi mabaya ya kiendelezi cha Visual Studio VSIX](visual-studio-vsix-extension-abuse.md) badala ya mtiririko huu wa VS Code.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Matukio ya Uamilisho](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Kuchapisha Viendelezi](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
