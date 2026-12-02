# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>Izvršavanje preko SMB drop share-a pomoću VS Code ekstenzije

{{#include ../banners/hacktricks-training.md}}

VS Code ekstenzije i Visual Studio VSSDK ekstenzije koriste `.vsix` pakovanje, ali imaju različite manifeste i runtime okruženja. SMB drop share u koji je moguće upisivati postaje putanja za izvršavanje **samo ako** drugi korisnik ili posao za deployment instalira njegove pakete u VS Code. Tada se funkcija `activate()` ekstenzije izvršava u host procesu ekstenzije, uz privilegije tog korisnika. Samo upisivanje `.vsix` datoteke na share ne izvršava je.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Tok pakovanja i aktivacije

Najpre potvrdite verziju VS Code-a koja koristi paket i da li se share zaista sinhronizuje ili se sa njega instaliraju ekstenzije. Generišite TypeScript ekstenziju i smestite željenu Node.js akciju u `activate()`. Koristite aktivacioni događaj koji se pokreće bez komande koju korisnik mora da izabere, kao što je `onStartupFinished`, a zatim kompajlirajte i zapakujte ekstenziju. `engines.vscode` je **uslov kompatibilnosti tokom izvršavanja**; usklađivanje verzije `@types/vscode` sa ciljnom verzijom API-ja mera je kompatibilnosti tokom izgradnje, a ne zahtev prilikom instalacije.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

Za uređivač koji koristi VS Code 1.118, relevantna polja u `package.json` su:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

Minimalna provera `activate()` može da izvrši komandu i zabeleži njen izlaz iz domaćina ekstenzije. Zamenite testnu radnju tek nakon što proverite da je paket aktiviran u očekivanom nalogu/sesiji. Događaj `onStartupFinished` pokreće se nakon pokretanja, tako da nije dokaz izvršavanja sve dok se uređivač zaista ne pokrene i ekstenzija ne bude instalirana i omogućena.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

Napadač sa pristupom za pisanje u deljeni direktorijum za otpremanje može da postavi testirani paket i sačeka da ga posao preuzme. U primeru Checkpoint, pristup deljenom direktorijumu koji je imao vraćeni nalog omogućio je pisanje; početni nalog sa niskim privilegijama mogao je samo da čita sadržaj direktorijuma. Ova dva preduslova treba razlikovati. Za ekstenzije **Visual Studio** koristite zasebno poglavlje [Visual Studio VSIX extension abuse](visual-studio-vsix-extension-abuse.md), a ne ovaj postupak za VS Code.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Događaji aktivacije](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Objavljivanje ekstenzija](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
