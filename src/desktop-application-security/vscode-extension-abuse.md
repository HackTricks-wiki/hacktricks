# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>VS Code Eklentisinin Yazılabilir Paylaşımdan Çalıştırılması

{{#include ../banners/hacktricks-training.md}}

VS Code uzantıları ve Visual Studio VSSDK uzantıları `.vsix` paketlemesini kullanır, ancak manifestleri ve çalışma zamanları farklıdır. Yazılabilir bir SMB bırakma paylaşımı, **yalnızca** başka bir kullanıcı veya dağıtım işi paketlerini VS Code'a yüklerse bir çalıştırma yoluna dönüşür. Ardından uzantının `activate()` işlevi, uzantı ana bilgisayarında o kullanıcının ayrıcalıklarıyla çalışır. Bir `.vsix` dosyasını yalnızca paylaşıma yazmak, onu çalıştırmaz.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Paketleme ve etkinleştirme iş akışı

Önce, paketi kullanacak VS Code sürümünü ve paylaşımın gerçekten eşitlendiğini veya yüklendiğini doğrulayın. Bir TypeScript uzantısı oluşturun ve amaçlanan Node.js eylemini `activate()` içine yerleştirin. Kullanıcının seçtiği bir komut olmadan çalışan bir etkinleştirme olayı kullanın; örneğin `onStartupFinished`. Ardından uzantıyı derleyip paketleyin. `engines.vscode`, **çalışma zamanı uyumluluğu eşiğidir**; `@types/vscode` sürümünü hedef API sürümüyle eşleştirmek, yükleme zamanı gerekliliği değil, derleme zamanı uyumluluğu önlemidir.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

VS Code 1.118 çalıştıran bir editör için ilgili `package.json` alanları şunlardır:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

Minimal bir `activate()` denetimi, uzantı konağından bir komut çalıştırıp çıktısını günlüğe kaydedebilir. Test eylemini yalnızca paketin beklenen hesapta/oturumda etkinleştirildiğini doğruladıktan sonra değiştirin. `onStartupFinished` olayı başlangıçtan sonra çalışır; bu nedenle düzenleyici gerçekten başlatılana ve uzantı yüklenip etkinleştirilene kadar bu, yürütmenin gerçekleştiğine dair kanıt değildir.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

Yazma erişimi olan bir saldırgan, test edilen paketi drop paylaşımına yükleyip paketi kullanan işi bekleyebilir. Checkpoint örneğinde, geri yüklenen hesabın paylaşıma erişimi yazma yetkisini sağlıyordu; başlangıçta kullanılan düşük ayrıcalıklı hesap ise paylaşımı yalnızca okuyabiliyordu. Bu iki ön koşulu birbirinden ayrı tutun. **Visual Studio** uzantıları için bu VS Code iş akışı yerine ayrı [Visual Studio VSIX uzantılarını kötüye kullanma](visual-studio-vsix-extension-abuse.md) bölümünü kullanın.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Etkinleştirme Olayları](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Uzantıları Yayımlama](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
