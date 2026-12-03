# <span class="translation-source-anchor" id="macos-apple-scripts"></span>macOS-Apple-Skripte

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Apple-Skripte

AppleScript ist eine Automatisierungssprache, die Apple Events an skriptfähige Anwendungen senden kann. Mit den entsprechenden Berechtigungen kann Malware JavaScript in einen Tab eines skriptfähigen Browsers einschleusen oder über System Events/Bedienungshilfen auf einen Berechtigungsdialog klicken. Apple Events und Bedienungshilfen sind separate TCC-Dienste und erfordern in der Regel jeweils die Zustimmung des Benutzers.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

Das Repository `abbeycode/AppleScripts` enthält Automatisierungsbeispiele.<sup>[[7]](#references)</sup>\
Weitere Informationen zu Malware, die Apple-Skripte verwendet, finden Sie [**hier**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Automatisierung / TCC-Besonderheiten

Die Genehmigungen für Apple Events sind **gerichtet**: Die Abfrage bezieht sich auf ein Paar aus **Quellprozess -> Zielprozess** . Sobald der Benutzer auf **Erlauben** klickt, werden künftige Anfragen derselben Quelle an dasselbe Ziel zugelassen, bis der Eintrag zurückgesetzt wird. Während des Testens genügt es, `Terminal -> Finder` oder `Terminal -> System Events` einmal zu genehmigen, um die Berechtigung später ohne erneutes Popup zu verwenden.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Das ist besonders relevant, wenn das **Ziel** der **Finder** ist, denn Finder verfügt immer über **Vollzugriff auf Festplatten** , selbst wenn er nicht in der FDA-Benutzeroberfläche erscheint. Daher kann jeder Host, der bereits über Automatisierungsrechte für Finder verfügt, als AppleScript-/JXA-Proxy für den Zugriff auf TCC-geschützte Dateien verwendet werden.<sup>[[1]](#references)</sup> Die generischen Finder- und System-Events-Payloads sind bereits auf [der Hauptseite zu TCC](../README.md) und auf [der Seite zu Apple Events](../macos-apple-events.md) dokumentiert.

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Moderne offensive Methoden

`/usr/bin/osascript` ist lediglich der sichtbarste Einstiegspunkt. AppleScript und JXA können auch aus **Mach-O-Binärdateien** heraus über **`NSAppleScript`** / **`OSAScript`** ausgeführt werden. Das ist sowohl zur Umgehung von Sicherheitsmaßnahmen als auch dazu nützlich, in einem Host zu agieren, der bereits über interessante TCC-Berechtigungen verfügt.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Wenn Sie einen eigenen Helfer erstellen, der Apple Events direkt sendet, wird das Testen und der Betrieb deutlich zuverlässiger, wenn Sie ihm eine **echte App-Identität** geben. In der Praxis bedeutet das, eine `Info.plist` mit `CFBundleIdentifier` und `NSAppleEventsUsageDescription` einzubetten, die Binärdatei zu signieren und ihr die Berechtigung `com.apple.security.automation.apple-events` zu erteilen. Andernfalls wird die Abfrage für Apple Events häufig dem **übergeordneten Host** (zum Beispiel `Terminal`) zugeschrieben, oder die Ausführung von `NSAppleScript` schlägt einfach mit verwirrenden Fehlern `-1750` / `errOSASystemError` fehl.<sup>[[2]](#references)</sup>

Apple-Skripte können in kompilierter Form gespeichert und üblicherweise mit `osadecompile` dekompiliert werden.

Diese Skripte können jedoch auch als **„schreibgeschützt“ exportiert werden** (über die Option „Exportieren...“):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

In diesem Fall verweigert `osadecompile` die Wiederherstellung des normalen Quelltexts, aber der Bytecode und die Apple-Event-Terminologie können weiterhin analysiert werden.

Die Run-only-Analyse von SentinelOne beschreibt, wie sich trotz dieser Einschränkung die Struktur wiederherstellen lässt. `applescript-disassembler` und `aevt_decompile` helfen dabei, das kompilierte Skript und die Apple-Event-Daten zu untersuchen.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Umgehung der macOS-TCC-Datenschutzmaßnahmen für Benutzer – versehentlich und absichtlich](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [AppleScript in macOS-CLI-Tools zum Laufen bringen: die undokumentierten Aspekte](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Wie Angreifer AppleScript für Angriffe auf macOS einsetzen](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Abenteuer beim Reverse Engineering bösartiger, nur ausführbarer AppleScripts](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/AppleScripts-Beispiele](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
