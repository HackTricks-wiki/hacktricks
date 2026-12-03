# <span class="translation-source-anchor" id="zips-tricks"></span>ZIP-Tricks

{{#include ../../../banners/hacktricks-training.md}}

**Kommandozeilenprogramme** zur Verwaltung von **ZIP-Dateien** sind unverzichtbar, um ZIP-Dateien zu analysieren, zu reparieren und Passwörter zu knacken. Hier sind einige wichtige Dienstprogramme:<sup>[[1]](#references)</sup>

- **`unzip`**: Zeigt, warum eine ZIP-Datei möglicherweise nicht entpackt werden kann.
- **`zipdetails -v`**: Bietet eine detaillierte Analyse der Felder des ZIP-Dateiformats.<sup>[[3]](#references)</sup>
- **`zipinfo`**: Listet den Inhalt einer ZIP-Datei auf, ohne ihn zu extrahieren.
- **`zip -F input.zip --out output.zip`** und **`zip -FF input.zip --out output.zip`**: Versuchen, beschädigte ZIP-Dateien zu reparieren.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: Ein Tool für Wörterbuch- und Brute-Force-Angriffe auf ZIP-Passwörter; ob dies praktikabel ist, hängt vom Suchraum für das Passwort ab.<sup>[[15]](#references)</sup>

Die [Spezifikation des Zip-Dateiformats](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) enthält umfassende Informationen zur Struktur und zu den Standards von ZIP-Dateien.<sup>[[4]](#references)</sup>

Bei herkömmlichen passwortgeschützten ZIP-Dateien bleiben Dateinamen und Dateigrößen im Allgemeinen sichtbar, anders als bei den von RAR und 7z unterstützten Modi zur Verschlüsselung von Headern. Ein ZipCrypto-Angriff mit bekanntem Klartext ermittelt **interne Verschlüsselungsschlüssel**, nicht unbedingt das ursprüngliche Passwort; die Schlüssel reichen aus, um Einträge zu entschlüsseln, die mit demselben Passwort verschlüsselt wurden.<sup>[[13]](#references)</sup> Der Angriff benötigt bekannte Bytes des Datenstroms **vor der Verschlüsselung**: Bei einem unkomprimierten Eintrag sind dies die ursprünglichen Dateibytes, bei einem DEFLATE-Eintrag dagegen die komprimierten Bytes, deren exakte Komprimierungsausgabe möglicherweise rekonstruiert werden muss.<sup>[[13]](#references)[[14]](#references)</sup> Einen praktischen Ablauf finden Sie unter [ZIP-Angriff mit bekanntem Klartext](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack). Hintergrund zur Kryptoanalyse finden Sie in [dieser Arbeit](https://math.ucr.edu/~mike/zipattacks.pdf) und diesem [Leitfaden](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Dieser ZipCrypto- Angriff funktioniert nicht bei AES-verschlüsselten ZIP-Einträgen.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Anti-Reversing-Tricks in APKs mithilfe manipulierter ZIP-Header

Moderne Android-Malware-Dropper verwenden fehlerhafte ZIP-Metadaten, um statische Tools (jadx/apktool/unzip) zu umgehen und gleichzeitig die Installation der APK auf dem Gerät zu ermöglichen. Die häufigsten Tricks sind:<sup>[[2]](#references)</sup>

- Vortäuschen einer Verschlüsselung durch Setzen von Bit 0 des ZIP-General-Purpose-Bit-Flags (GPBF)
- Missbrauch großer oder benutzerdefinierter Extra-Felder, um Parser zu verwirren
- Kollisionen zwischen Datei- und Verzeichnisnamen, um echte Artefakte zu verbergen (z. B. ein Verzeichnis namens `classes.dex/` neben der echten Datei `classes.dex`)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Verschlüsselung vortäuschen (GPBF-Bit 0 gesetzt), ohne tatsächlich zu verschlüsseln

Symptoms:
- `jadx-gui` schlägt mit Fehlern wie den folgenden fehl:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` fordert für zentrale APK-Dateien ein Passwort an, obwohl eine gültige APK keine verschlüsselten Dateien `classes*.dex`, `resources.arsc` oder `AndroidManifest.xml` enthalten kann:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Erkennung mit zipdetails:

```bash
zipdetails -v sample.apk | less
```

Prüfen Sie das General-Purpose-Bit-Flag in den lokalen und zentralen Headern. Ein typischer Hinweis ist, dass Bit 0 (Verschlüsselung) auch bei zentralen Einträgen gesetzt ist:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Faustregel: Wenn sich ein APK auf dem Gerät installieren und ausführen lässt, Kerneinträge für Tools jedoch als „verschlüsselt“ erscheinen, wurde das GPBF manipuliert.

Beheben lässt sich das, indem GPBF-Bit 0 sowohl in den lokalen Dateiköpfen (LFH) als auch in den Einträgen des zentralen Verzeichnisses (CD) gelöscht wird. Minimaler Byte-Patcher:

<details>
<summary>Minimaler Patcher zum Löschen von GPBF-Bit 0</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

Nur Bit 0 sollte geändert werden: Beispielsweise wird `0A09` zu `0A08`, nicht zu `0000`. Dieser minimale Patcher sucht in den Rohbytes nach Header-Signaturen. Signaturähnliche Bytes in Dateidaten können daher zu falschen Treffern führen. Arbeiten Sie mit einer Kopie und überprüfen Sie die resultierende Eintragsliste und die Header, bevor Sie die Ausgabe verwenden.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Große/benutzerdefinierte Extra-Felder, die Parser aus dem Tritt bringen

Angreifer stopfen übergroße Extra-Felder und ungewöhnliche IDs in Header, um Dekomprimierer auszutricksen. In freier Wildbahn können dort eingebettete benutzerdefinierte Markierungen auftauchen (z. B. Zeichenfolgen wie `JADXBLOCK`).

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Beobachtete Beispiele: unbekannte IDs wie `0xCAFE` („Java Executable“) oder `0x414A` („JA:“) mit großen Nutzdaten.<sup>[[2]](#references)</sup>

DFIR-Heuristiken:
- Alarm auslösen, wenn Extra-Felder bei wichtigen Einträgen (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`) ungewöhnlich groß sind.
- Unbekannte Extra-IDs bei diesen Einträgen als verdächtig einstufen.

Praktische Gegenmaßnahme: Durch Neuerstellen des Archivs (z. B. erneutes ZIPpen extrahierter Dateien) werden schädliche Extra-Felder entfernt. Wenn Tools wegen einer vorgetäuschten Verschlüsselung die Extraktion verweigern, löschen Sie zunächst wie oben beschrieben GPBF-Bit 0 und packen Sie die Dateien anschließend neu:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Kollisionen zwischen Datei- und Verzeichnisnamen (Verbergen echter Artefakte)

Ein ZIP-Archiv kann sowohl eine Datei `X` als auch ein Verzeichnis `X/` enthalten. Manche Entpacker und Dekomprimierer geraten dadurch durcheinander und können die echte Datei mit einem Verzeichniseintrag überlagern oder verbergen. Dies wurde bei Einträgen beobachtet, die mit wichtigen APK-Namen wie `classes.dex` kollidieren.

Triage und sichere Extraktion:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Programmgesteuerte Erkennung nach der Behebung:

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

Erkennungsideen für Blue Teams:
- APKs markieren, deren lokale Header Verschlüsselung kennzeichnen (GPBF-Bit 0 = 1), die sich aber trotzdem installieren und ausführen lassen.
- Große/unbekannte Extra-Felder bei wichtigen Einträgen markieren (auf Markierungen wie `JADXBLOCK` achten).
- Pfadkollisionen (`X` und `X/`) speziell bei `AndroidManifest.xml`, `resources.arsc` und `classes*.dex` markieren.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Weitere schädliche ZIP-Tricks (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Verkettete zentrale Verzeichnisse (Umgehung mit mehreren EOCDs)

Bei einer Phishing-Kampagne im Jahr 2024 verschickten Angreifer einen einzigen Datenblock, der tatsächlich aus **zwei aneinandergehängten ZIP-Dateien** bestand. Jede Datei hatte einen eigenen Datensatz für das Ende des zentralen Verzeichnisses (EOCD) und ein eigenes zentrales Verzeichnis. Verschiedene Entpackprogramme analysierten unterschiedliche Verzeichnisse (7-Zip las das erste, WinRAR dagegen das letzte). So konnten Angreifer Payloads verstecken, die nur von einigen Tools angezeigt wurden; Scanner, die nur ein Verzeichnis prüfen, können das andere Archiv übersehen.<sup>[[5]](#references)[[6]](#references)</sup>

**Befehle für die Triage**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Wenn mehr als ein EOCD vorkommt oder Warnungen zu „Daten nach der Payload“ angezeigt werden, teilen Sie das Blob auf und untersuchen Sie die einzelnen Teile:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Bomben mit zitierten Überlappungen / überlappenden Einträgen (nicht rekursiv)

ZIP-Bomben mit zitierten Überlappungen erzeugen einen kleinen **Kernel** (einen stark komprimierten DEFLATE-Block) und verwenden ihn in überlappenden Einträgen wieder. Varianten mit vollständiger Überlappung verweisen mehrere Einträge im zentralen Verzeichnis auf einen lokalen Header, während Varianten mit zitierten Überlappungen lokale Header innerhalb von DEFLATE-Datenströmen zitieren; die veröffentlichte Konstruktion erreicht ein Verhältnis von mehr als 28M:1, ohne verschachtelte Archive zu verwenden.<sup>[[7]](#references)</sup>

**Schnellerkennung (doppelte LFH-Offsets)**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**Maßnahmen**
- Führen Sie einen Probelauf durch: `zipdetails -v file.zip | grep -n "Local Header Offset"` und vergleichen Sie die referenzierten Offsets der lokalen Header sowie die Bereiche der komprimierten Daten; doppelte Offsets weisen auf Varianten mit vollständiger Überlappung hin.<sup>[[7]](#references)[[8]](#references)</sup>
- Begrenzen Sie vor dem Entpacken mithilfe eines Parsers die zulässige Gesamtgröße der unkomprimierten Daten und die Anzahl der Einträge; `zipinfo -t file.zip` meldet zwar Gesamtwerte, setzt aber keine Sicherheitsgrenze durch.<sup>[[8]](#references)</sup>
- Wenn Sie unbedingt entpacken müssen, tun Sie das in einer cgroup/VM mit CPU- und Speicherplatzbegrenzungen (und vermeiden Sie Abstürze durch unbegrenztes Dekomprimieren).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Verwechslung zwischen Parsern lokaler Header und zentraler Verzeichnisse

Jüngste Forschung zu Differenzial-Parsern hat gezeigt, dass sich Mehrdeutigkeiten im ZIP-Format auch in modernen Toolchains noch ausnutzen lassen. Die Grundidee ist einfach: Manche Software vertraut dem **Local File Header (LFH)** , andere dem **Central Directory (CD)**. Dadurch kann ein Archiv verschiedenen Tools unterschiedliche Dateinamen, Pfade, Kommentare, Offsets oder Eintragsmengen präsentieren.<sup>[[9]](#references)</sup>

Praktische offensive Einsatzmöglichkeiten:
- Lassen Sie einen Upload-Filter, eine AV-Vorprüfung oder einen Paketvalidator im CD eine harmlose Datei erkennen, während das Entpackprogramm einen anderen Namen oder Pfad aus dem LFH übernimmt.
- Nutzen Sie doppelte Namen, Einträge, die nur in einer der Strukturen vorkommen, oder mehrdeutige Unicode-Pfadmetadaten (zum Beispiel das Info-ZIP-Unicode-Path-Extra-Field `0x7075`), sodass verschiedene Parser unterschiedliche Verzeichnisstrukturen rekonstruieren.
- Kombinieren Sie dies mit Path Traversal, um eine „harmlose“ Archivansicht beim Entpacken in eine Schreibmöglichkeit zu verwandeln. Informationen zur Seite des Entpackens finden Sie unter [Path Traversal beim Entpacken von Archiven](../../../generic-hacking/archive-extraction-path-traversal.md).

DFIR-Triage:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

Ergänzen Sie die Analyse durch:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Weisen Sie bei sicherheitskritischer Aufnahme Archive mit abweichenden LFH-/CD-Namen, doppelten Dateinamen, mehreren EOCD-Datensätzen oder nach dem letzten EOCD verbleibenden Bytes zurück oder isolieren Sie sie.<sup>[[9]](#references)[[10]](#references)</sup>
- Behandeln Sie ZIP-Dateien mit ungewöhnlichen Unicode-Pfad-Extra-Feldern oder widersprüchlichen Kommentaren als verdächtig, wenn verschiedene Tools beim entpackten Verzeichnisbaum zu unterschiedlichen Ergebnissen kommen.<sup>[[4]](#references)[[9]](#references)</sup>
- Wenn die Analyse wichtiger ist als der Erhalt der ursprünglichen Bytes, packen Sie das Archiv nach dem Entpacken in einer Sandbox mit einem strengen Parser neu und vergleichen Sie die resultierende Dateiliste mit den ursprünglichen Metadaten.

Das ist auch außerhalb von Paketökosystemen relevant: Dieselbe Art von Mehrdeutigkeit kann Payloads vor Mail-Gateways, statischen Scannern und benutzerdefinierten Verarbeitungspipelines verbergen, die ZIP-Inhalte nur kurz „prüfen“, bevor ein anderes Entpackprogramm das Archiv verarbeitet.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [CTF-Forensik-Leitfaden (Mikes Blog, CTF-Kategorie)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – Teil 1 – Ein mehrstufiger Dropper (APK-ZIP-Anti-Reversing)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (IO::Compress-Skript)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [Spezifikation des ZIP-Dateiformats (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Flexible Struktur von ZIP-Archiven wird ausgenutzt, um Malware unentdeckt zu verstecken (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Hacker verstecken Malware in neuem ZIP-Dateiangriff – verkettete zentrale ZIP-Verzeichnisse](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Eine bessere ZIP-Bombe (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [ZIP-Bomben verstehen: Konstruktion überlappender/„quoted-overlap“-Kernel](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [Mein ZIP ist nicht dein ZIP: Semantische Lücken zwischen ZIP-Parsern erkennen und ausnutzen (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Angriffe durch Verwirrung von ZIP-Parsern bei Python-Paketinstallationsprogrammen verhindern](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [ZIP-Angriffe mit reduziertem Klartextwissen (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: Realistische Web-Mission, Level 15 (ZIP-Angriff mit bekanntem Klartext)](https://www.hackthissite.org/articles/read/793)
- [13] [Verwendung von bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [Tutorial zu bkcrack mit bekanntem Klartext](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [fcrackzip-Repository](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
