# <span class="translation-source-anchor" id="macos-apple-scripts"></span>Scripts Apple macOS

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Scripts Apple

AppleScript est un langage d’automatisation qui peut envoyer des événements Apple aux applications scriptables. Avec les autorisations nécessaires, un logiciel malveillant peut injecter du JavaScript dans un onglet de navigateur scriptable ou utiliser System Events/l’accessibilité pour cliquer sur une boîte de dialogue d’autorisation. Les événements Apple et l’accessibilité sont des services TCC distincts et nécessitent généralement chacun l’approbation de l’utilisateur.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

Le dépôt `abbeycode/AppleScripts` contient des exemples d’automatisation.<sup>[[7]](#references)</sup>\
Pour en savoir plus sur les logiciels malveillants qui utilisent des AppleScripts, cliquez [**ici**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Automatisation / particularités de TCC

Les autorisations liées aux événements Apple sont **directionnelles** : l’invite concerne une paire **processus source -> processus cible** . Une fois que l’utilisateur clique sur **Autoriser**, les requêtes ultérieures de la même source vers la même cible sont autorisées jusqu’à la réinitialisation de l’entrée. Lors des tests, accorder `Terminal -> Finder` ou `Terminal -> System Events` une seule fois suffit pour réutiliser l’autorisation par la suite sans nouvelle fenêtre contextuelle.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Cela est particulièrement important lorsque la **cible** est le **Finder**, car Finder dispose toujours de l’**accès complet au disque** , même s’il n’apparaît pas dans l’interface FDA. Par conséquent, tout hôte disposant déjà de l’autorisation d’automatiser Finder peut servir de proxy AppleScript/JXA pour accéder aux fichiers protégés par TCC.<sup>[[1]](#references)</sup> Les charges utiles génériques de Finder et System Events sont déjà documentées dans [la page principale consacrée à TCC](../README.md) et dans [la page consacrée aux événements Apple](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Techniques offensives modernes

`/usr/bin/osascript` n’est que le point d’entrée le plus visible. AppleScript et JXA peuvent également être exécutés depuis des **binaires Mach-O** via **`NSAppleScript`** / **`OSAScript`**, ce qui est utile à la fois pour échapper à la détection et pour s’exécuter au sein d’un hôte qui dispose déjà d’autorisations TCC intéressantes.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Si vous créez un assistant personnalisé qui envoie directement des événements Apple, lui attribuer une **véritable identité d’application** rend les tests et les opérations beaucoup plus fiables. En pratique, cela signifie intégrer un `Info.plist` contenant `CFBundleIdentifier` et `NSAppleEventsUsageDescription`, signer le binaire et lui accorder le droit `com.apple.security.automation.apple-events`. Sinon, l’invite relative aux événements Apple est souvent attribuée à l’**hôte parent** (par exemple `Terminal`), ou l’exécution de `NSAppleScript` échoue simplement avec des erreurs `-1750` / `errOSASystemError` difficiles à comprendre.<sup>[[2]](#references)</sup>

Les AppleScripts peuvent être enregistrés sous forme compilée et généralement décompilés avec `osadecompile`.

Toutefois, ces scripts peuvent également être **exportés en « lecture seule »** (via l’option « Exporter… ») :

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

Dans ce cas, `osadecompile` refuse de récupérer le code source normal, mais le bytecode et la terminologie des événements Apple peuvent toujours être analysés.

Les recherches de SentinelOne sur les scripts exécutables uniquement décrivent comment en récupérer la structure malgré cette restriction. `applescript-disassembler` et `aevt_decompile` aident à examiner le script compilé et les données des événements Apple.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Contournement accidentel et délibéré des protections de confidentialité des utilisateurs de TCC de macOS](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [Faire fonctionner AppleScript dans les outils CLI de macOS : les aspects non documentés](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Comment les acteurs malveillants utilisent AppleScript pour attaquer macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Aventures dans la rétro-ingénierie des AppleScripts malveillants exécutables uniquement](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/exemples AppleScript](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
