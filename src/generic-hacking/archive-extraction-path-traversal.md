# <span class="translation-source-anchor" id="archive-extraction-path-traversal-zip-slip"></span>Pfad-Traversal beim Entpacken von Archiven („Zip-Slip“)

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Überblick

Viele Archivformate (ZIP, RAR, TAR, 7-ZIP usw.) erlauben es jedem Eintrag, einen eigenen **internen Pfad** zu enthalten. Wenn ein Entpackprogramm diesem Pfad blind vertraut, wird ein präparierter Dateiname mit `..` oder einem **absoluten Pfad** (z. B. `C:\Windows\System32\`) außerhalb des vom Benutzer ausgewählten Verzeichnisses geschrieben.  
Diese Schwachstellenklasse ist weithin als *Zip-Slip* oder **Pfad-Traversal beim Entpacken von Archiven** bekannt.<sup>[[6]](#references)</sup>

Die Folgen reichen vom Überschreiben beliebiger Dateien bis hin zur direkten Erzielung von **Remote Code Execution (RCE)** , indem eine Nutzlast an einem **automatisch ausgeführten** Speicherort abgelegt wird, etwa im Windows-Ordner *Autostart* .

## <span class="translation-source-anchor" id="root-cause"></span>Ursache

1. Der Angreifer erstellt ein Archiv, in dem ein oder mehrere Dateiköpfe Folgendes enthalten:
   * Relative Traversal-Sequenzen (`..\..\..\Users\\victim\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\payload.exe`)
   * Absolute Pfade (`C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\payload.exe`)
   * Oder präparierte **symbolische Links** , die außerhalb des Zielverzeichnisses aufgelöst werden (häufig bei ZIP/TAR unter *nix*). 
2. Das Opfer entpackt das Archiv mit einem verwundbaren Tool, das dem eingebetteten Pfad vertraut (oder symbolischen Links folgt), statt ihn zu bereinigen oder das Entpacken auf das ausgewählte Verzeichnis zu beschränken.
3. Die Datei wird am vom Angreifer kontrollierten Speicherort abgelegt und ausgeführt/geladen, wenn das System oder der Benutzer diesen Pfad das nächste Mal auslöst.

### <span class="translation-source-anchor" id="net-pathcombine--ziparchive-traversal"></span>.NET-`Path.Combine`- und `ZipArchive`-Traversal

Ein gängiges .NET-Anti-Pattern besteht darin, das vorgesehene Ziel mit dem **vom Benutzer kontrollierten** `ZipArchiveEntry.FullName` zu kombinieren und die Datei ohne Pfadnormalisierung zu entpacken:<sup>[[4]](#references)[[8]](#references)</sup>

```csharp
using (var zip = ZipFile.OpenRead(zipPath))
{
    foreach (var entry in zip.Entries)
    {
        var dest = Path.Combine(@"C:\samples\queue\", entry.FullName); // drops base if FullName is absolute
        entry.ExtractToFile(dest);
    }
}
```

- Beginnt `entry.FullName` mit `..\\`, führt dies zu einer Traversierung; handelt es sich um einen **absoluten Pfad** , wird die linke Pfadkomponente vollständig verworfen, wodurch beim Entpacken eine **beliebige Datei geschrieben** werden kann.
- Proof-of-Concept-Archiv zum Schreiben in ein benachbartes `app`-Verzeichnis, das von einem geplanten Scanner überwacht wird:

```python
import zipfile
with zipfile.ZipFile("slip.zip", "w") as z:
    z.writestr("../app/0xdf.txt", "ABCD")
```

Wird diese ZIP-Datei im überwachten Posteingang abgelegt, entsteht `C:\samples\app\0xdf.txt`. Dies belegt die Traversierung außerhalb von `C:\samples\queue\` und ermöglicht nachfolgende Angriffe (z. B. DLL-Hijacking).

### <span class="translation-source-anchor" id="user-controlled-extraction-root"></span>Vom Benutzer kontrolliertes Entpack-Wurzelverzeichnis

Prüfen Sie auch das **an das Entpackprogramm übergebene Verzeichnis**, nicht nur die Namen der Archiveinträge. Eine Anwendung kann dieses Verzeichnis aus einem Titel, Projektnamen oder einem anderen Anforderungsfeld ableiten. Ein Wert wie `../../../../app/module` kann das Entpack-Wurzelverzeichnis aus dem Upload-Bereich heraus verschieben, bevor das Entpackprogramm irgendwelche Einträge verarbeitet. In diesem Fall kann selbst ein Archiv, das nur den unbedenklichen Basisnamen `api.py` enthält, Anwendungscode überschreiben.<sup>[[14]](#references)[[15]](#references)</sup>

```python
# Vulnerable pattern: the ZIP entries themselves need no ../ components.
extract_root = os.path.join(site_root, "public", "files", user_title)
archive.extractall(extract_root)
```

Dies ist eine separate Begrenzungsgrenze neben dem klassischen Zip-Slip. Validieren Sie sowohl das aufgelöste Entpack-Wurzelverzeichnis als auch jeden aufgelösten Mitgliedspfad. Bei der Prüfung des Wurzelverzeichnisses können Pfadkomponenten statt eines Zeichenfolgenpräfixes verwendet werden:<sup>[[14]](#references)</sup>

```python
base = Path(site_root, "public", "files").resolve()
dest = (base / user_title).resolve()
if not dest.is_relative_to(base):
    raise ValueError("extraction root escapes its base")
```

Laden Sie für einen sicheren Test ein gültiges Archiv mit einer Canary-Datei hoch und verwenden Sie Traversal-Sequenzen in jedem Feld, das das Extraktionsverzeichnis auswählen kann. Überwachen Sie sowohl das vorgesehene Verzeichnis als auch einen entbehrlichen Pfad außerhalb davon. Wenn das Ziel einen importierten Modulpfad erreichen kann, kann dessen Überschreiben zu Codeausführung führen, sobald Worker neu geladen werden; ein HTTP-500-Fehler oder ein Verbindungsabbruch während dieses Neuladens beweist nicht, dass der Schreibvorgang fehlgeschlagen ist.<sup>[[14]](#references)[[15]](#references)</sup> Siehe auch die umfassendere [Methodik für Datei-Uploads](../pentesting-web/file-upload/).

## <span class="translation-source-anchor" id="advanced-archive-breakout-primitives"></span>Erweiterte Primitiven zum Ausbrechen aus Archiven

Betrachten Sie die Extraktion als eine Folge von Dateisystemänderungen und nicht als unabhängige Prüfungen von Dateinamen. Ein beim Einlesen sicherer Eintrag kann unsicher werden, nachdem ein früheres Element einen Link erstellt oder ersetzt hat; dasselbe Problem tritt auf, wenn ein Extraktor ein Verzeichnis als sicher zwischenspeichert und später dessen Typ ändert.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="link-pivots-and-entry-collisions"></span>Link-Pivots und Kollisionen von Einträgen

* **Schreibzugriff über Symlink**: Erstellen Sie `pivot -> /tmp` und extrahieren Sie dann ein reguläres Element als `pivot/PWNED.txt`. Folgt der Extraktor beim Schreiben des zweiten Elements dem ersten, wird der Schreibvorgang aus dem Zielverzeichnis herausgeleitet, ohne dass der zweite Name `..` enthält.
* **Kollision mit Verzeichnis-Cache/TOCTOU**: Geben Sie das Verzeichnis `d/sub/` aus, ersetzen Sie `d/sub` durch einen Symlink auf `/tmp` und geben Sie anschließend `d/sub/PWNED.txt` aus. Damit werden Extraktoren angegriffen, die das Verzeichnis nur einmal validieren oder zwischenspeichern und es vor dem abschließenden Schreibvorgang nicht erneut prüfen.
* **Lesen/Überschreiben über Hardlink**: TAR und RAR können Hardlinks darstellen. Ein Hardlink auf eine vorhandene Datei des Hosts kann deren Inhalt offenlegen, wenn eine spätere Komponente den extrahierten Namen bereitstellt; ein kollidierender regulärer Eintrag kann stattdessen den verknüpften Inode überschreiben. Dies ist durch die Regeln für dasselbe Dateisystem und die Betriebssystemberechtigungen für Hardlinks eingeschränkt.
* **Vorhandener oder archivübergreifender Pivot**: Wiederholen Sie den Versuch mit einem nicht leeren Zielverzeichnis. Ein Archiv kann einen Link platzieren, über den eine spätere Extraktion schreibt, selbst wenn jedes Archiv eine zustandslose Prüfung der Dateinamen im Header besteht.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="filesystem-equivalence-collisions"></span>Kollisionen aufgrund von Dateisystemäquivalenzen

Vergleichen Sie Namen anhand der Semantik des Dateisystems, in dem sie gespeichert werden. Zu den nützlichen Differenzfällen gehören `LINK` gegenüber `link` auf Dateisystemen ohne Beachtung der Groß-/Kleinschreibung, NFC- gegenüber NFD-Unicode-Schreibweisen, kompatibilitätsäquivalente Namen wie `ﬁle` gegenüber `file`, doppelte Elemente, die einen Pfad von einem Verzeichnis in einen Symlink umwandeln, sowie umgekehrte Schrägstriche, die nur unter Windows als Trennzeichen interpretiert werden. Testen Sie außerdem Namen mit ADS auf NTFS. In diesen Fällen kann der Validator zwei Pfade erkennen, während das Dateisystem nur einen auflöst.<sup>[[5]](#references)[[11]](#references)</sup>

Ein kompakter Testsatz sollte daher geordnete Kombinationen aus **Verzeichnis → Symlink → untergeordnetem Element**, **Symlink → kollidierende reguläre Datei**, **Hardlink → kollidierende reguläre Datei**, gemischten `/` und `\`, absoluten/verankerten Namen und komprimierten Hüllen wie `.tar.gz` testen. Führen Sie ihn nur in einer entbehrlichen VM/einem Container aus und überwachen Sie sowohl das Zielverzeichnis als auch den vorgesehenen Canary-Pfad außerhalb davon.<sup>[[11]](#references)</sup>

Strukturelle Mehrdeutigkeiten bei ZIP-Dateien können dazu führen, dass ein Vorabscan und der eigentliche Extraktor unterschiedliche Eintragsnamen oder Verzeichnisbäume erkennen. Siehe [Verwechslung von Local Header und Central Directory beim Parsen](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md#local-header-vs-central-directory-parser-confusion) anstatt sich auf die Ausgabe nur einer ZIP-Bibliothek zu verlassen.

## <span class="translation-source-anchor" id="real-world-example--winrar--712-cve-2025-8088"></span>Praxisbeispiel – WinRAR ≤ 7.12 (CVE-2025-8088)

WinRAR für Windows und seine Windows-Komponenten für RAR/UnRAR validierten Dateinamen während der Extraktion nicht. Die Schwachstelle nutzte alternative NTFS-Datenströme (ADS), um den ausgewählten Extraktionspfad zu umgehen und Dateien an unbeabsichtigte Speicherorte zu schreiben.<sup>[[5]](#references)</sup>
Ein schädliches RAR-Archiv mit einem Eintrag wie etwa:

```text
..\..\..\Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.lnk
```

würde letztlich **außerhalb** des ausgewählten Ausgabeverzeichnisses und innerhalb des *Autostart* -Ordners des Benutzers landen. ESET beobachtete, dass dort schädliche LNK-Dateien entpackt und bei der Benutzeranmeldung ausgeführt wurden, wodurch Persistenz und ein Weg zur RCE geschaffen wurden.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="crafting-a-poc-archive-linuxmac"></span>Erstellen eines PoC-Archivs (Linux/Mac)

Da CVE-2025-8088 einen Traversal-Pfad in einem ADS-Namen verwendet, sollte das RAR-Archiv mit einem eigens dafür entwickelten Generator erstellt und das Entpacken anschließend nur in einer isolierten Testumgebung mit einer anfälligen WinRAR-Version getestet werden.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="observed-exploitation-in-the-wild"></span>In freier Wildbahn beobachtete Ausnutzung

ESET berichtete über Spear-Phishing-Kampagnen von RomCom (Storm-0978/UNC2596), bei denen RAR-Archive angehängt wurden, die CVE-2025-8088 ausnutzten, um angepasste Backdoors einzuschleusen und Ransomware-Angriffe zu ermöglichen.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="newer-cases-20242026"></span>Neuere Fälle (2024–2026)

### 7-Zip: ZIP-Symlink-Traversal → RCE (CVE-2025-11001 / ZDI-25-949)
* **Fehler**: ZIP-Einträge, bei denen es sich um **symbolische Links** handelte, wurden beim Entpacken dereferenziert. Dadurch konnten Angreifer das Zielverzeichnis verlassen und beliebige Pfade überschreiben. Als Benutzerinteraktion genügte das *Öffnen/Entpacken* des Archivs.<sup>[[1]](#references)</sup>
* **Betroffen**: 7-Zip-Versionen vor **25.00**. Der Fehler bei der Verarbeitung symbolischer Links wurde mit Version **25.00** (Juli 2025) und späteren Versionen behoben.<sup>[[1]](#references)[[10]](#references)</sup>
* **Auswirkung**: Überschreiben von `Start Menu/Programs/Startup` oder von Pfaden, die von Diensten verwendet werden → Code wird bei der nächsten Anmeldung oder beim Neustart des Dienstes ausgeführt.
* **Einfache Testdatei für die Symlink-Verarbeitung (Linux)**:
  ```bash
  mkdir -p /tmp/archive-slip-test /tmp/archive-slip-outside
  ln -s /tmp/archive-slip-outside /tmp/archive-slip-test/evil
  cd /tmp/archive-slip-test
  zip -y exploit.zip evil   # -y preserves symlinks
  7z x exploit.zip -o/tmp/archive-slip-target
  ```
  Dieses Archiv enthält einen Symlink-Eintrag, der auf einen Pfad außerhalb des Entpackverzeichnisses verweist. Verwenden Sie ein entbehrliches Zielverzeichnis und prüfen Sie, dass das Entpackprogramm dem Link nicht folgt. Für einen Test, bei dem tatsächlich geschrieben wird, ist außerdem ein regulärer Dateieintrag unterhalb des Symlinks erforderlich.

### <span class="translation-source-anchor" id="go-mholtarchiver-unarchive-symlink-collision-cve-2025-3445"></span>Go mholt/archiver: Symlink-Namenskollision bei `Unarchive()` (CVE-2025-3445)
* **Fehler**: `archiver.Unarchive()` kann einen ZIP-Symlink entpacken und anschließend dereferenzieren, wenn ein späterer regulärer Eintrag denselben Namen hat. Dadurch wird aus einem scheinbar innerhalb des Zielverzeichnisses liegenden Schreibvorgang ein Schreibvorgang außerhalb davon.<sup>[[2]](#references)</sup>
* **Betroffen**: `github.com/mholt/archiver` ≤ 3.5.1 (das Projekt ist inzwischen veraltet).<sup>[[2]](#references)</sup>
* **Abhilfe**: Wechseln Sie zu `mholt/archives` ≥ 0.1.0 oder weisen Sie Links zurück und lösen Sie jedes Ziel unmittelbar vor dem Öffnen erneut auf.<sup>[[2]](#references)</sup>
* **Minimaler Generator für die Kollision** (anschließend `archiver.Unarchive("exploit.zip", "/tmp/safe")` aufrufen):<sup>[[2]](#references)</sup>
  ```python
  import zipfile

  with zipfile.ZipFile("exploit.zip", "w") as z:
      link = zipfile.ZipInfo("./x")
      link.create_system = 3
      link.external_attr = 0o120777 << 16
      z.writestr(link, "../../../tmp/PWNED")
      z.writestr("./x", b"owned\n")
  ```

### <span class="translation-source-anchor" id="cpython-filtered-tar-extraction-bypass-cve-2026-11940"></span>Umgehung des gefilterten TAR-Entpackens in CPython (CVE-2026-11940)

Auch bei `tarfile.extractall(filter="data")` und `filter="tar"` gab es Umgehungsmöglichkeiten über die Reihenfolge von Links. In diesem Fall verwies ein Hardlink auf einen Symlink, der unter einem tiefer liegenden Pfad im Archiv abgelegt war. Beim Ausweichverfahren zum Entpacken wurde der relative Symlink am tiefer liegenden Ort geprüft, aber am höher gelegenen Ort des Hardlinks neu erstellt, wo dasselbe relative Ziel außerhalb des zulässigen Bereichs lag. Dies ist ein nützlicher allgemeiner Test: Sorgen Sie dafür, dass sich Validierung und tatsächliche Erstellung hinsichtlich des Basisverzeichnisses oder des endgültigen Eintragstyps unterscheiden.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="node-tar-hardlink-target-escape-through-a-symlink-chain-ghsa-83g3-92jg-28cx"></span>Node `tar`: Entkommen des Hardlink-Ziels über eine Symlink-Kette (GHSA-83g3-92jg-28cx)

Das Node.js-Paket `tar` akzeptierte mit `tar.extract()` einen Hardlink, dessen Ziel auf lexikalischer Ebene innerhalb des Entpackverzeichnisses zu liegen schien, über zwei zuvor angelegte Symlinks jedoch außerhalb davon aufgelöst wurde. Der Angriff funktioniert mit den standardmäßigen Entpackoptionen: Die Prüfungen des Zielverzeichnis-Elternelements erfassten den innerhalb des Entpackverzeichnisses liegenden Namen des Hardlinks, während das Ziel des Hardlinks an das Dateisystem übergeben wurde, ohne die gesamte Kette aufzulösen und ihre Lage innerhalb des Entpackverzeichnisses zu prüfen. Betroffen sind Versionen von `tar` ≤ 7.5.7; Version 7.5.8 behebt das Problem.<sup>[[13]](#references)</sup>

Das wichtige Test-Fixture ist die **geordnete Beziehung** zwischen den Einträgen, nicht diese wörtlichen Namen:<sup>[[13]](#references)</sup>

```text
a/b/c/up     -> ../..                          (symlink)
a/b/escape   -> c/up/../..                     (symlink)
exfil        => a/b/escape/<path-from-parent>  (hardlink)
```

Wenn die Extraktion erfolgreich ist, bleibt `exfil` sichtbar innerhalb des Ausgabebaums, teilt sich jedoch eine Inode mit der ausgewählten externen Datei. Durch Lesen wird diese Datei offengelegt, durch Schreiben wird das Original geändert. Diese Umgehung veranschaulicht, warum es nicht ausreicht, nur den endgültigen Pfadnamen zu prüfen, absolute Präfixe zu entfernen oder `..` im Hardlink-Header zu blockieren: Linkziele müssen validiert werden, nachdem alle zuvor extrahierten Dateisystemzustände berücksichtigt wurden.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="detection-tips"></span>Tipps zur Erkennung

* **Statische Prüfung** – Beide Eintragsnamen und Linkziele auflisten. Auf `../`, `..\\`, absolute/verankerte Pfade, symbolische Links, Hardlinks, Spezialdateien, doppelte Namen, Typänderungen und Kollisionen durch gleichwertige Groß-/Kleinschreibung oder Unicode achten. Bei der Prüfung die Reihenfolge der Einträge beibehalten, da der Exploit von früheren Einträgen abhängen kann.<sup>[[11]](#references)</sup>

  ```bash
  bsdtar -tvf suspect.tar       # ordered TAR members, types and link targets
  7z l -slt suspect.7z          # technical metadata, one field per line
  zipinfo -v suspect.zip        # ZIP central-directory metadata and offsets
  ```

* **Kanonisierung** – Sicherstellen, dass das aufgelöste übergeordnete Verzeichnis samt endgültigem Basisnamen innerhalb des aufgelösten Zielverzeichnisses bleibt (Pfadkomponenten vergleichen, nicht ein rohes Zeichenfolgenpräfix). Nach jedem vorhergehenden Eintrag erneut prüfen; eine einmalige Prüfung mit `realpath(join(dest, name))` ist anfällig für den Austausch von Links und kann bei einem noch nicht erstellten Blatt fehlschlagen.<sup>[[3]](#references)[[11]](#references)</sup>
* **Extraktion in einer Sandbox** – In ein neues, entbehrliches Verzeichnis entpacken und dafür ein Extraktionsprogramm mit Pfad-/Symlink-Prüfungen verwenden (zum Beispiel die standardmäßigen Sicherheitsprüfungen von bsdtar oder 7-Zip ≥ 25.00); anschließend überprüfen, dass der resultierende Verzeichnisbaum keine nach außen führenden Links enthält. Die Isolation muss verhindern, dass ein bereits ausgelöster Ausbruch Hostpfade erreicht.<sup>[[1]](#references)[[9]](#references)</sup>
* **Nachgelagerte Lesezugriffe sind wichtig** – Ein verbliebener Symlink oder Hardlink kann zum Lesen beliebiger Dateien missbraucht werden, wenn später eine Vorschau, ein CDN, ein Dateibrowser oder eine Paket-Pipeline den extrahierten Namen öffnet oder bereitstellt – selbst wenn die Extraktion selbst keine externe Datei erstellt hat.<sup>[[11]](#references)</sup>
* **Überwachung von Endpunkten** – Warnen, wenn kurz nachdem ein Archiv mit WinRAR/7-Zip usw. geöffnet wurde, neue ausführbare Dateien in Speicherorten wie `Startup`/`Run`/`cron` geschrieben werden.

## <span class="translation-source-anchor" id="mitigation--hardening"></span>Risikominderung und Absicherung

1. **Extraktionsprogramm aktualisieren** – WinRAR 7.13+, 7-Zip 25.00+ und Node `tar` 7.5.8+ enthalten Korrekturen für die genannten Probleme mit Pfaden, Symlinks und Linkzielen.<sup>[[1]](#references)[[5]](#references)[[13]](#references)</sup>
2. Archive nach Möglichkeit mit „**Pfade nicht extrahieren**“ / „**Pfade ignorieren**“ entpacken. Bei nicht vertrauenswürdigen Eingaben symbolische Links, Hardlinks, Geräte und FIFOs zurückweisen, sofern die Anwendung sie nicht ausdrücklich benötigt.<sup>[[9]](#references)[[11]](#references)</sup>
3. In ein **neues, leeres Verzeichnis** extrahieren. Nicht vertrauenswürdige Einträge nicht mit einem Verzeichnisbaum zusammenführen, der Pfade enthält, die ein Angreifer ersetzen kann, und kein Verzeichnis wiederverwenden, das ein früheres Archiv angelegt hat.<sup>[[11]](#references)</sup>
4. Unter Unix Berechtigungen reduzieren und das Ziel in einem **chroot-/Mount-Namespace** isolieren; unter Windows **AppContainer** oder eine Sandbox verwenden. Ein Scan nach der Extraktion allein reicht nicht aus, da ein Schreibzugriff nach außen erfolgt, bevor der Scan beginnt.<sup>[[11]](#references)</sup>
5. In benutzerdefiniertem Code die Trennzeichen-, Groß-/Kleinschreibungs- und Unicode-Regeln des Zielbetriebssystems anwenden und sowohl den Eintrag als auch das Linkziel validieren. Das Ziel auflösen und öffnen, ohne Links zu verfolgen; eine Prüfung auf Pfadbegrenzung nicht von einem späteren Erstellungs-/Ersetzungsvorgang trennen. Der Validator muss dieselbe Basis und dieselbe Link-Emulationssemantik wie der Schreibpfad verwenden.<sup>[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="additional-affected--historical-cases"></span>Weitere betroffene Fälle / historische Fälle

* 2018 – Umfangreiche *Zip-Slip* -Warnung von Snyk, die zahlreiche Java-/Go-/JS-Bibliotheken betraf.<sup>[[6]](#references)</sup>
* 2025 – TAR-Extraktionstraversal in Slugs bei HashiCorp `go-slug` (CVE-2025-0377; behoben in v0.16.3).<sup>[[7]](#references)</sup>
* Jede benutzerdefinierte Extraktionslogik, die Headerzeichenfolgen validiert, aber nicht die Linkziele und den endgültigen Dateisystempfad, der für jeden Schreibvorgang verwendet wird.<sup>[[11]](#references)[[12]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Trend Micro ZDI-25-949 – 7-Zip-Symlink-ZIP-Traversal (CVE-2025-11001)](https://www.zerodayinitiative.com/advisories/ZDI-25-949/)
- [2] [JFrog Research – Zip Slip in mholt/archiver (CVE-2025-3445)](https://research.jfrog.com/vulnerabilities/archiver-zip-slip/)
- [3] [Meziantou – Zip Slip in .NET verhindern](https://www.meziantou.net/prevent-zip-slip-in-dotnet.htm)
- [4] [0xdf – HTB Bruno: ZipSlip-zu-DLL-Hijacking-Kette](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [5] [ESET Research – WinRAR-Tools jetzt aktualisieren: RomCom und andere nutzen Zero-Day-Schwachstelle aus (CVE-2025-8088)](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [6] [Snyk – Öffentliche Bekanntgabe einer kritischen Schwachstelle zum beliebigen Überschreiben von Dateien: Zip Slip](https://snyk.io/blog/zip-slip-vulnerability/)
- [7] [HashiCorp – HCSEC-2025-01: go-slug ist anfällig für Zip-Slip-Angriffe (CVE-2025-0377)](https://discuss.hashicorp.com/t/hcsec-2025-01-hashicorp-go-slug-vulnerable-to-zip-slip-attack/72719)
- [8] [Microsoft Learn – Path.Combine-Methode](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine?view=net-7.0)
- [9] [libarchive – Sichere Extraktionsoptionen für bsdtar](https://github.com/libarchive/libarchive/blob/master/tar/bsdtar.c)
- [10] [NHS England Digital – Proof-of-Concept-Exploit für CVE-2025-11001 in 7-Zip gemeldet](https://digital.nhs.uk/cyber-alerts/2025/cc-4719)
- [11] [Joshua Rogers – Spaß beim Hacken mit Zip-Slips, Tar-Slips, Symlinks, Hardlinks, Kollisionen und mehr](https://joshua.hu/tarslip-zipslip-symlink-hardlink-generator)
- [12] [Python Security Announce – Umgehung des Tarfile-Extraktionsfilters (CVE-2026-11940)](https://mail.python.org/archives/list/security-announce@python.org/thread/LD6QIISNQFQYOIEPJNEUIPV7S3V76FZH/)
- [13] [GitHub Security Advisory – Umgehung des Zielpfads von Hardlinks in node-tar über eine Symlink-Kette](https://github.com/isaacs/node-tar/security/advisories/GHSA-83g3-92jg-28cx)
- [14] [Rhino Security Labs CVE PoC – Vom Benutzer kontrolliertes SCORM-Extraktionsstammverzeichnis](https://raw.githubusercontent.com/RhinoSecurityLabs/CVEs/master/CVE-2026-39405/README.md)
- [15] [Rhino Security Labs – Mehrere Schwachstellen in Frappe LMS ermöglichen die Ausführung von Remotecode](https://rhinosecuritylabs.com/research/multiple-vulnerabilities-in-frappe-lms-leading-to-remote-code-execution/)
{{#include ../banners/hacktricks-training.md}}
