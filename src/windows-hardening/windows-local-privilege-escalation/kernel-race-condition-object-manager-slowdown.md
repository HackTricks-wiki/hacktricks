# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Ausnutzung von Race Conditions im Kernel über langsame Pfade des Objektmanagers

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Warum ein größeres Race-Fenster entscheidend ist

Viele LPEs im Windows-Kernel folgen dem klassischen Muster `check_state(); NtOpenX("name"); privileged_action();`. Auf moderner Hardware löst ein kalter Aufruf von `NtOpenEvent`/`NtOpenSection` einen kurzen Namen in etwa 2 µs auf. Dadurch bleibt fast keine Zeit, den geprüften Zustand zu ändern, bevor die geschützte Aktion ausgeführt wird. Indem der Angreifer die Suche im Object Manager Namespace (OMNS) in Schritt 2 gezielt auf mehrere zehn Mikrosekunden verlängert, gewinnt er genug Zeit, um ansonsten unzuverlässige Race Conditions zuverlässig zu gewinnen, ohne Tausende von Versuchen zu benötigen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>Die Interna der Suche im Objektmanager kurz erklärt

* **OMNS-Struktur** – Namen wie `\BaseNamedObjects\Foo` werden Verzeichnis für Verzeichnis aufgelöst. Für jede Komponente muss der Kernel ein *Objektverzeichnis* finden und öffnen sowie Unicode-Zeichenfolgen vergleichen. Symbolische Links (z. B. Laufwerksbuchstaben) können auf dem Weg durchlaufen werden.
* **Grenze von UNICODE_STRING** – OM-Pfade werden in einer `UNICODE_STRING` übergeben, deren `Length` ein 16-Bit-Wert ist. Die absolute Grenze liegt bei 65 535 Bytes (32 767 UTF-16-Codepoints). Mit Präfixen wie `\BaseNamedObjects\` kann ein Angreifer weiterhin etwa 32 000 Zeichen kontrollieren.
* **Voraussetzungen für Angreifer** – Jeder Benutzer kann Objekte in beschreibbaren Verzeichnissen wie `\BaseNamedObjects` erstellen. Verwendet der anfällige Code einen darin befindlichen Namen oder folgt er einem symbolischen Link, der dorthin führt, kann der Angreifer die Leistung der Suche ohne besondere Berechtigungen beeinflussen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Verlangsamungsprimitive Nr. 1 – Eine einzelne Komponente maximaler Länge

Die Kosten für die Auflösung einer Komponente steigen ungefähr linear mit ihrer Länge, da der Kernel einen Unicode-Vergleich mit jedem Eintrag im übergeordneten Verzeichnis durchführen muss. Das Erstellen eines Ereignisses mit einem 32 kB langen Namen erhöht die Latenz von `NtOpenEvent` unter Windows 11 24H2 auf dem Testsystem Snapdragon X Elite unmittelbar von etwa 2 µs auf 35 µs.

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Praktische Hinweise*

- Die Längengrenze lässt sich mit jedem benannten Kernelobjekt ausreizen (Ereignisse, Abschnitte, Semaphore usw.).
- Symbolische Links oder Reparse Points können einen kurzen „Opfernamen“ auf diese riesige Komponente verweisen lassen, sodass die Verlangsamung transparent greift.
- Da sich alles in vom Benutzer beschreibbaren Namensräumen befindet, funktioniert die Payload mit den Rechten eines normalen Benutzers.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Verlangsamungsprimitive Nr. 2 – Tief verschachtelte Verzeichnisse

Eine aggressivere Variante legt eine Kette aus Tausenden von Verzeichnissen an (`\BaseNamedObjects\A\A\...\X`). Jeder Sprung löst die Verzeichnisauflösung aus (ACL-Prüfungen, Hash-Suchen, Referenzzählung), sodass die Latenz pro Ebene höher ist als bei einem einzelnen Zeichenfolgenvergleich. Bei etwa 16 000 Ebenen (begrenzt durch dieselbe Größe von `UNICODE_STRING`) überschreiten die empirischen Messwerte die Marke von 35 µs, die mit einzelnen langen Komponenten erreicht wird.

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* Wechsle das Zeichen bei jeder Ebene ab (`A/B/C/...`), falls das übergeordnete Verzeichnis Duplikate zurückweist.
* Verwende ein Handle-Array, damit du die Kette nach der Ausnutzung sauber löschen kannst und den Namensraum nicht verunreinigst.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Verlangsamungsprimitive Nr. 3 – Schattenverzeichnisse, Hash-Kollisionen und Symlink-Reparses (Minuten statt Mikrosekunden)

Objektverzeichnisse unterstützen **Schattenverzeichnisse** (Fallback-Suchen) und verwenden Hash-Tabellen mit Buckets für Einträge. Nutze beides sowie das Reparse-Limit von 64 Komponenten für symbolische Links aus, um die Verlangsamung zu vervielfachen, ohne die Länge von `UNICODE_STRING` zu überschreiten:

1. Erstellen Sie zwei Verzeichnisse unter `\BaseNamedObjects`, z. B. `A` (Schattenverzeichnis) und `A\A` (Zielverzeichnis). Erstellen Sie das zweite mit dem ersten als Schattenverzeichnis (`NtCreateDirectoryObjectEx`), sodass fehlgeschlagene Suchen in `A` auf `A\A` zurückfallen.
2. Füllen Sie jedes Verzeichnis mit Tausenden von **kollidierenden Namen** , die im selben Hash-Bucket landen (z. B. durch unterschiedliche letzte Ziffern bei identischem Wert von `RtlHashUnicodeString`). Suchvorgänge verfallen nun innerhalb eines einzelnen Verzeichnisses zu linearen Scans mit O(n).
3. Erstellen Sie eine Kette aus etwa 63 **symbolischen Verknüpfungen des Objekt-Managers** , die wiederholt in das lange Suffix `A\A\…` umgeleitet werden und das Umleitungsbudget ausschöpfen. Bei jeder Umleitung beginnt das Parsen wieder von oben, wodurch sich die Kollisionskosten vervielfachen.
4. Die Suche nach der letzten Komponente (`...\\0`) dauert unter Windows 11 bei 16 000 Kollisionen pro Verzeichnis nun **Minuten** und ermöglicht damit praktisch garantiert einen Race-Sieg bei einmaligen Kernel-LPEs.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Warum das wichtig ist*: Eine Verzögerung von mehreren Minuten macht einmalige Race-basierte LPEs zu deterministischen Exploits.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>Erneute Tests 2025 und einsatzbereite Tools

- James Forshaw veröffentlichte die Technik mit aktualisierten Messwerten unter Windows 11 24H2 (ARM64) erneut. Die Basis-Öffnungen dauern weiterhin etwa 2 µs; eine 32-kB-Komponente erhöht den Wert auf etwa 35 µs, und die Kombination aus Schattenverzeichnis, Kollisionen und 63 Umleitungen erreicht weiterhin etwa 3 Minuten. Damit ist bestätigt, dass die Grundbausteine auch in aktuellen Builds funktionieren. Quellcode und Performance-Testgerüst finden Sie im aktualisierten Project-Zero-Beitrag.<sup>[[1]](#references)</sup>
- Sie können die Einrichtung mit dem öffentlichen Paket `symboliclink-testing-tools` skripten: Mit `CreateObjectDirectory.exe` erstellen Sie das Schatten-/Zielverzeichnispaar und mit `NativeSymlink.exe` in einer Schleife die 63-stufige Kette. So sind keine selbst geschriebenen `NtCreate*`-Wrapper nötig und die ACLs bleiben konsistent.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Das Zeitfenster für den Race messen

Binden Sie ein kurzes Testgerüst in Ihren Exploit ein, um zu messen, wie groß das Zeitfenster auf der Hardware des Opfers wird. Das folgende Snippet öffnet das Zielobjekt `iterations` Mal und gibt mithilfe von `QueryPerformanceCounter` die durchschnittliche Dauer pro Öffnung zurück.<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

Die Ergebnisse fließen direkt in Ihre Race-Orchestrierungsstrategie ein (z. B. in die benötigte Anzahl von Worker-Threads, Warteintervalle und den Zeitpunkt, zu dem Sie den gemeinsam genutzten Zustand ändern müssen).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>Ablauf der Ausnutzung

1. **Die anfällige Öffnung finden** – Verfolgen Sie den Kernel-Pfad (mithilfe von Symbolen, ETW, Hypervisor-Tracing oder Reverse Engineering), bis Sie einen Aufruf von `NtOpen*`/`ObOpenObjectByName` finden, der einen vom Angreifer kontrollierten Namen oder eine symbolische Verknüpfung in einem benutzerschreibbaren Verzeichnis verarbeitet.
2. **Diesen Namen durch einen langsamen Pfad ersetzen**
   - Erstellen Sie die lange Komponente oder Verzeichniskette unter `\BaseNamedObjects` (oder einem anderen beschreibbaren OM-Stammverzeichnis).
   - Erstellen Sie eine symbolische Verknüpfung, sodass der vom Kernel erwartete Name nun zum langsamen Pfad aufgelöst wird. Sie können die Verzeichnissuche des anfälligen Treibers auf Ihre Struktur verweisen lassen, ohne das ursprüngliche Ziel anzutasten.
3. **Das Race auslösen**
   - Thread A (Opfer) führt den anfälligen Code aus und bleibt bei der langsamen Suche hängen.
   - Thread B (Angreifer) ändert den geschützten Zustand (z. B. durch Austauschen eines Datei-Handles, Umschreiben einer symbolischen Verknüpfung oder Ändern der Objektsicherheit), während Thread A beschäftigt ist.
   - Wenn Thread A fortfährt und die privilegierte Aktion ausführt, sieht er einen veralteten Zustand und führt den vom Angreifer kontrollierten Vorgang aus.
4. **Aufräumen** – Löschen Sie die Verzeichniskette und die symbolischen Verknüpfungen, damit keine verdächtigen Artefakte zurückbleiben und legitime IPC-Nutzer nicht beeinträchtigt werden.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Angewandte Kette: veränderbare Cloud-Files-Platzhalter und Pfadumschaltung im Objekt-Manager

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), veröffentlicht als Umgehung für RoguePlanet (CVE-2026-50656), demonstriert ein umfassenderes Ausnutzungsmuster: Ein privilegierter Scanner wird dazu gebracht, eine Darstellung einer logischen Datei zu klassifizieren, und anschließend werden sowohl deren Bytes als auch die Auflösung des Namensraums geändert, bevor die Bereinigung sie verwendet. Der PoC kombiniert ein TOCTOU-Problem bei der Hydratisierung durch Cloud Files, einen Fallback über ein Schattenverzeichnis des Object Managers, das Abfangen eines von CLFS generierten Namens und einen Link zu einer lokalen administrativen Freigabe, um die Defender-Bereinigung zum Schreiben einer geschützten DLL zu bringen.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Inhalte durch Cloud-Files-Hydratisierung austauschen

Registrieren Sie ein vom Angreifer beschreibbares Verzeichnis als Cloud-Files-Synchronisierungsstamm, verbinden Sie einen `CF_CALLBACK_TYPE_FETCH_DATA`-Callback und erstellen Sie einen Platzhalter, dessen angegebene Größe einem deterministischen Erkennungsauslöser wie dem EICAR-ZIP entspricht. Der erste Abruf liefert den Auslöser und ändert den Callback-Zustand; spätere Abrufe liefern die Nutzlast. Nachdem der Scanner die erste Darstellung klassifiziert hat, rufen Sie den Übertragungsschlüssel ab und starten Sie die Hydratisierung mit Metadaten in der Größe der Nutzlast neu; erzwingen Sie anschließend die Hydratisierung bis zum Dateiende.<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

Die Sicherheitsgrenze versagt, wenn sich Scan, Urteil und Bereinigung nur auf einen Pfadnamen oder die Identität des Platzhalters beziehen: Beides garantiert nicht, dass eine spätere Hydratisierung dieselben Bytes liefert, die geprüft wurden.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Einen invarianten Pfad über einen Schattenverzeichnis-Fallback umschalten

Erstellen Sie mit `NtCreateDirectoryObjectEx` ein Object-Manager-Zielverzeichnis und ein zweites Verzeichnis, wobei Sie das Handle des Zielverzeichnisses als Schatten-/Fallback-Verzeichnis übergeben. Fügen Sie auf beiden Auflösungsebenen einen gleichnamigen Eintrag `WD_SCAN` ein: Der sichtbare Eintrag verweist auf das normale Arbeitsverzeichnis, während der Fallback-Eintrag auf `\CLFS\??\<working-directory>` verweist. Geben Sie Defender nur den invarianten Pfad unten an; wird der sichtbare Link während des laufenden Vorgangs gelöscht, fällt dieselbe Zeichenfolge auf den CLFS-gestützten Eintrag zurück.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

Das unterscheidet sich davon, Schattenverzeichnisse lediglich zur Verlangsamung der Suche zu verwenden: Der Angreifer ändert die **Bedeutung** eines zuvor akzeptierten Pfads, ohne dessen Zeichenfolge zu ändern.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Den generierten Namen abfangen und einen dateinamenspezifischen Link einrichten

Überwachen Sie das Arbeitsverzeichnis mit `ReadDirectoryChangesW`. Entfernen Sie beim ersten `FILE_ACTION_ADDED` den sichtbaren `WD_SCAN`-Link, um die Fallback-Auflösung zu aktivieren. Fangen Sie den zweiten generierten Dateinamen ab, öffnen Sie die CLFS-bezogene Datei und sperren Sie den Bereich `0..MAXLONGLONG` mit `LockFileEx`. Ersetzen Sie, während der privilegierte Vorgang blockiert ist, `WD_SCAN` im sichtbaren Verzeichnis durch ein echtes Object-Manager-Verzeichnis und erstellen Sie darin einen untergeordneten symbolischen Link mit dem beobachteten Dateinamen (der PoC entfernt dessen letzte vier Zeichen). Verweisen Sie über lokales SMB auf das geschützte Ziel:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

Der unprivilegierte Prozess kann nicht selbst in dieses Ziel schreiben, aber Defender kann im SYSTEM-Kontext die Loopback-Verbindung zur administrativen Freigabe durchlaufen. Die Kombination aus der Beobachtung des generierten Namens und einem dateinamenspezifischen Object-Manager-Link macht es unnötig, das Bereinigungsartefakt im Voraus vorherzusagen.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Das Bereinigungsrennen stabilisieren und einen privilegierten Loader auslösen

Vor dem Scan speichert der PoC eine gültige PE-Datei (`ntdll.dll`) im NTFS-Alternativdatenstrom `:stream` des Platzhalters. Nachdem die Umleitung die geschützte Basisdatei erstellt hat, öffnet er `phoneinfo.dll:stream` mit Ausführungszugriff und hält eine Zuordnung mit `PAGE_EXECUTE_READ | SEC_IMAGE` aktiv, während die Bereinigung fortgesetzt wird; die offenen Datei-/Abschnittsobjekte erschweren das Löschen oder Ersetzen während des abschließenden Rennens. Die neu gestartete Hydratisierung liefert nun die Nutzlast-DLL statt EICAR, sodass die geschützte Basisdatei vom Angreifer kontrollierten Code enthält.<sup>[[4]](#references)</sup>

Ein geschützter Schreibvorgang wird anschließend in eine SYSTEM-Ausführung umgewandelt, indem eine präparierte `Report.wer` unter `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` abgelegt und `\Microsoft\Windows\Windows Error Reporting\QueueReporting` über die COM-API des Aufgabenplaners aufgerufen wird. In dieser Kette lädt die privilegierte WER-Verarbeitung die platzierte `C:\Windows\System32\phoneinfo.dll`; eine Named-Pipe-Verbindung dient als Signal für die Payload-Ausführung.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Erkennungshinweise

Nützliche Korrelationen sind spezifischer als ein einzelner temporärer Dateiname und decken alle Namespace-Übergänge in der Kette ab:<sup>[[4]](#references)</sup>

- Ein neu registrierter Cloud-Files-Anbieter, gefolgt von einer EICAR-Erkennung und `CF_OPERATION_TYPE_RESTART_HYDRATION` für denselben Platzhalter.
- Object-Manager-Pfade mit `WD_TARGET_*`, `WD_SHADOW_*` oder `WD_SCAN`, insbesondere ein Scanpfad unterhalb von `\\.\globalroot\BaseNamedObjects\Restricted\`.
- Erstellung einer CLFS-Datei, gefolgt von einer exklusiven Sperre der gesamten Datei und einem Loopback-Zugriff auf `\\127.0.0.1\C$\Windows\System32\*.dll` durch einen privilegierten Sicherheitsprozess.
- Erstellung einer System32-DLL zusammen mit einem NTFS-ADS, gefolgt von einer `SEC_IMAGE`-Zuordnung des Datenstroms.
- Ein vom Angreifer erstellter WER-Warteschlangeneintrag, gefolgt von einer ungewöhnlichen manuellen Ausführung von `\Microsoft\Windows\Windows Error Reporting\QueueReporting` und dem Laden der platzierten DLL.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Angewandte Angriffskette: durch Oplock gesteuerter Wechsel eines Bereitstellungspunkts bei privilegierter Bereinigung

Ein wiederverwendbares LPE-Muster zeigt sich, wenn ein privilegierter Scanner eine vom Angreifer kontrollierte Datei prüft und sie später bereinigt, indem er den **Pfadnamen** erneut öffnet, statt mit validierten Handles fortzufahren. FalconFlank ist ein öffentliches Beispiel, das auf den Workflow zur Entfernung von Office-Makros in CrowdStrike Falcon abzielt; laut Repository wurde es unter Windows 11 25H2 und Windows Server 2025 bei aktivierter relevanter Richtlinie getestet, jedoch wird keine CVE veröffentlicht, kein Bereich betroffener Builds, keine Herstellerempfehlung und kein Patch-Status. Daher sollte die produktspezifische Behauptung als unbestätigt und abhängig vom Build behandelt werden.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Race-Aufbau

1. Erstellen Sie einen beschreibbaren Verzeichnisbaum, dessen letzter relativer Name am vorgesehenen Ziel nützlich ist. Im Beispiel wird `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll` verwendet, zunächst wird jedoch ein OLE-Makrodokument – keine PE-DLL – in `bcrypt.dll` geschrieben. Die inhaltsbasierte Erkennung löst die Bereinigung aus, während der vom Angreifer kontrollierte Basisname für das spätere Side-Loading erhalten bleibt.<sup>[[5]](#references)</sup>
2. Öffnen Sie die Verzeichnisse mit weitreichenden Freigaben und `FILE_OPEN_REPARSE_POINT` und fordern Sie dann für den Auslöser ein asynchrones RH-Oplock mit `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` und `REQUEST_OPLOCK_INPUT_FLAG_REQUEST` an. Warten Sie auf das überlappende Ereignis und verwenden Sie dessen Abschluss als Hinweis zum Wechseln des Pfads. Eine Benachrichtigung über den Bruch eines RH-Oplocks ist lediglich ein Hinweis und kein Beweis dafür, dass jeder konkurrierende Vorgang blockiert wird. Die Ausnutzbarkeit hängt daher weiterhin von der genauen Öffnungs- und Bereinigungssequenz des Opfers ab.<sup>[[5]](#references)[[7]](#references)</sup>
3. Löschen Sie nach dem Bruch das Blattverzeichnis mit `FileDispositionInformationEx` (Informationsklasse 64) unter Verwendung von Lösch- und POSIX-Semantik-Flags, schließen Sie dessen Handle und setzen Sie mit `FSCTL_SET_REPARSE_POINT_EX` einen `IO_REPARSE_TAG_MOUNT_POINT` auf das nun leere übergeordnete Verzeichnis. Der Bereitstellungspunkt leitet das unveränderte Suffix in einen geschützten Verzeichnisbaum wie `\\SystemRoot\\System32\\WindowsPowerShell` um. Das Setzen eines Reparse Points schlägt fehl, wenn das Verzeichnis nicht leer ist – daher der vorherige Löschschritt.<sup>[[5]](#references)[[8]](#references)</sup>
4. Setzen Sie den privilegierten Workflow fort. Wenn er die Zeichenfolge erneut auflöst, ohne nachzuweisen, dass die Verzeichniskette und das endgültige Objekt mit den zuvor geprüften übereinstimmen, führt derselbe logische Pfadname nun zum vom Angreifer ausgewählten geschützten Verzeichnis. Im Beispiel wird der Erfolg geprüft, indem der ursprüngliche Prozess `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` erneut mit Lese-/Schreibzugriff öffnet. Damit lässt sich das Primitive des Confused-Deputy-Schreibzugriffs von der späteren Stufe der Codeausführung unterscheiden.<sup>[[5]](#references)</sup>
5. Ersetze die entstandene Datei durch die echte DLL und aktiviere einen privilegierten Loader. Der PoC verwendet `CreateTransaction` + `CreateFileTransacted`, kürzt die Datei, ordnet den Ersatz in DLL-Größe ein, kopiert das PE-Image hinein und führt den Commit aus; TxF bindet das Dateihandle und nachfolgende handlebasierte Vorgänge an die Transaktion, aber es handelt sich um einen nach dem Race erfolgenden Ersetzungsmechanismus und nicht um die Ursache des Fehlers an der Privilegiengrenze.<sup>[[5]](#references)[[9]](#references)</sup>
6. Führe schließlich eine vorhandene privilegierte geplante Aufgabe aus, deren ausführbare Datei den platzierten benachbarten Dateinamen abfragt. FalconFlank ruft `\\Microsoft\\Windows\\Application Experience\\MareBackup` auf, wartet darauf, dass die DLL eine Verbindung zu `\\??\\pipe\\FALCONFLANK` herstellt, und löscht dann die platzierte Datei. Leite nicht allein aus dem Aufgabennamen ein bestimmtes resultierendes Token ab – überprüfe den gestarteten Prozess, den Modulpfad, die Integritätsstufe und das Token im getesteten Build.<sup>[[5]](#references)</sup>

Die zentrale Auditfrage lautet daher nicht „validiert der Dienst den ursprünglichen Eingabepfad?“, sondern „bleibt jede privilegierte Änderung an dieselben geöffneten Datei- und Verzeichnisobjekte gebunden, die validiert wurden?“ Handles während Prüfung und Verwendung offenzuhalten, untergeordnete Objekte relativ zu einem vertrauenswürdigen Verzeichnishandle zu öffnen, unerwartete Reparse-Tags zurückzuweisen und die Dateiidentität vor der Änderung erneut zu validieren, schließt diese Klasse von Pfadnamensubstitutionsfehlern.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Erkennung und PoC-Triage

Eine aussagekräftige Erkennung korreliert den Namespace-Übergang mit dem privilegierten Verbraucher: einen OLE-Header unter einem DLL-Basisnamen in einem GUID-benannten temporären Verzeichnisbaum, einen Oplock-Bruch, das Entfernen des Blattverzeichnisses im POSIX-Stil, das Erstellen eines Bereitstellungspunkts mit Ziel in einem geschützten Windows-Verzeichnis und das Erstellen oder Ändern derselben Datei unter diesem Ziel. Füge für das öffentliche Beispiel `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, die manuelle Ausführung von `MareBackup` und die benannte Pipe `FALCONFLANK` als engere Suchmerkmale hinzu; keines davon reicht allein aus.<sup>[[5]](#references)</sup>

Berücksichtige bei der Reproduktion des PoC drei Zuverlässigkeitsmängel im veröffentlichten Quellcode: Er ruft `FlushFileBuffers` mit dem eingebetteten Byte-Array-Zeiger statt mit dem Dateihandle auf, prüft nach `GetFolder` einen veralteten `HRESULT`, `GetTask` und `Run` und verwendet unbegrenzte Wiederholungs- und Warteschleifen für das Löschen des Verzeichnisses, das Erstellen des Reparse-Punkts, das Oplock-Ereignis und die Pipe-Verbindung.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Betriebliche Aspekte

- **Primitive kombinieren** – Du kannst in einer Verzeichniskette auf *jeder Ebene* einen langen Namen verwenden, um die Latenz weiter zu erhöhen, bis die Größe von `UNICODE_STRING` ausgeschöpft ist.
- **Einmalige Fehler** – Das erweiterte Zeitfenster (von einigen zehn Mikrosekunden bis zu Minuten) macht „Einzelauslöser“-Fehler realistisch, wenn sie mit CPU-Affinitätsbindung oder hypervisorunterstützter Präemption kombiniert werden.
- **Seiteneffekte** – Die Verlangsamung betrifft nur den bösartigen Pfad, sodass die Gesamtleistung des Systems unbeeinträchtigt bleibt; Verteidiger bemerken sie selten, sofern sie das Wachstum des Namespace nicht überwachen.
- **Bereinigung** – Behalte Handles für alle Verzeichnisse und Objekte, die du erstellst, damit du anschließend `NtMakeTemporaryObject`/`NtClose` aufrufen kannst. Andernfalls können unbegrenzte Verzeichnisketten Neustarts überdauern.
- **Dateisystem-Races** – Wenn der anfällige Pfad letztlich über NTFS aufgelöst wird, kannst du während der OM-Verlangsamung eine Oplock-Sperre auf die zugrunde liegende Datei legen (z. B. mit `SetOpLock.exe` aus demselben Toolkit), wodurch der Verbraucher für zusätzliche Millisekunden angehalten wird, ohne den OM-Graphen zu verändern.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Hinweise zur Absicherung

- Kernelcode, der auf benannte Objekte angewiesen ist, sollte sicherheitsrelevante Zustände *nach* dem Öffnen erneut überprüfen oder vor der Prüfung eine Referenz halten (um die TOCTOU-Lücke zu schließen).
- Lege Obergrenzen für Tiefe und Länge von OM-Pfaden fest, bevor du benutzergesteuerte Namen dereferenzierst. Durch die Zurückweisung überlanger Namen werden Angreifer zurück in das Mikrosekundenfenster gezwungen.
- Instrumentiere das Wachstum des Object-Manager-Namespace (ETW `Microsoft-Windows-Kernel-Object`), um verdächtige Ketten mit Tausenden von Komponenten unter `\BaseNamedObjects` zu erkennen.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Project Zero – Windows-Ausnutzungstechniken: Race Conditions mit Pfadabfragen gewinnen](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (Commit be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (Commit 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn – FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn – FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn – Verwendung von Transactional NTFS](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
