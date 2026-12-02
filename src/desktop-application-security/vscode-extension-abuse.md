# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>Exécution via un partage de dépôt d’extension VS Code

{{#include ../banners/hacktricks-training.md}}

Les extensions VS Code et les extensions Visual Studio VSSDK utilisent toutes deux le format de paquetage `.vsix`, mais leurs manifestes et leurs environnements d’exécution sont différents. Un partage SMB accessible en écriture devient un vecteur d’exécution **uniquement si** un autre utilisateur ou un processus de déploiement installe ses paquets dans VS Code. La fonction `activate()` de l’extension s’exécute alors dans l’hôte d’extensions avec les privilèges de cet utilisateur. Le simple fait d’écrire un fichier `.vsix` sur un partage ne l’exécute pas.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Flux de paquetage et d’activation

Commencez par confirmer la version de VS Code utilisée et vérifier que le partage est effectivement synchronisé ou que l’extension y est installée. Générez une extension TypeScript et placez l’action Node.js prévue dans `activate()`. Utilisez un événement d’activation qui se déclenche sans commande sélectionnée par l’utilisateur, tel que `onStartupFinished`, puis compilez et empaquetez l’extension. `engines.vscode` est le **critère de compatibilité à l’exécution** ; faire correspondre `@types/vscode` à la version de l’API cible est une mesure de compatibilité à la compilation, et non une exigence au moment de l’installation.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

Pour un éditeur exécutant VS Code 1.118, les champs pertinents de `package.json` sont :<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

Une vérification minimale de `activate()` peut exécuter une commande et consigner sa sortie depuis l’hôte d’extension. Ne remplacez l’action de test qu’après avoir vérifié que le paquet est activé dans le compte/la session attendu(e). L’événement `onStartupFinished` se déclenche après le démarrage ; il ne prouve donc pas qu’une exécution a eu lieu tant que l’éditeur n’a pas réellement démarré et que l’extension n’est pas installée et activée.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

Un attaquant disposant d’un accès en écriture au partage de dépôt peut téléverser le package testé et attendre que le job consommateur s’exécute. Dans l’exemple de Checkpoint, c’est l’accès au partage du compte restauré qui permettait d’y écrire ; le compte initial à faibles privilèges ne pouvait que lire le partage. Ne confondez pas ces deux prérequis. Pour les extensions **Visual Studio**, consultez le chapitre distinct [Abus des extensions VSIX de Visual Studio](visual-studio-vsix-extension-abuse.md) plutôt que ce workflow VS Code.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [0xdf - HTB : Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Événements d’activation](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Publication d’extensions](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
