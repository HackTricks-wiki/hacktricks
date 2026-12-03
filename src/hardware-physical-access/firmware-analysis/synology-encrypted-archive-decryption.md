# <span class="translation-source-anchor" id="synology-patspk-encrypted-archive-decryption"></span>Entschlüsselung verschlüsselter Synology-PAT-/SPK-Archive

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Überblick

Mehrere Synology-Geräte (DSM-/BSM-NAS, BeeStation, …) verteilen ihre Firmware- und Anwendungspakete in **verschlüsselten PAT-/SPK-Archiven**. Dank fest codierter Schlüssel in den offiziellen Extraktionsbibliotheken lassen sich diese Archive *offline* allein mit den öffentlich verfügbaren Download-Dateien entschlüsseln.

Diese Seite dokumentiert Schritt für Schritt, wie das verschlüsselte Format funktioniert und wie sich das darin enthaltene Klartext-**TAR** -Archiv vollständig wiederherstellen lässt.  Das Verfahren basiert auf Untersuchungen von Synacktiv während Pwn2Own Ireland 2024 und wurde im Open-Source-Tool [`synodecrypt`](https://github.com/synacktiv/synodecrypt) implementiert.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

> ⚠️  Das Format ist für `*.pat`- (Systemupdate) und `*.spk`-Archive (Anwendung) exakt gleich – sie unterscheiden sich lediglich durch das verwendete Schlüsselpaaar aus fest codierten Schlüsseln.

---

## <span class="translation-source-anchor" id="1-grab-the-archive"></span>1. Archiv herunterladen

Das Firmware-/Anwendungsupdate kann normalerweise über das öffentliche Portal von Synology heruntergeladen werden:

```bash
$ wget https://archive.synology.com/download/Os/BSM/BSM_BST150-4T_65374.pat
```

## <span class="translation-source-anchor" id="2-dump-the-pat-structure-optional"></span>2. PAT-Struktur untersuchen (optional)

`*.pat`-Images sind selbst ein **cpio-Bundle** , das mehrere Dateien enthält (Bootloader, Kernel, Rootfs, Pakete …). Das kostenlose Dienstprogramm [`patology`](https://github.com/sud0woodo/patology) eignet sich zur Untersuchung dieses Containers:<sup>[[3]](#references)</sup>

```bash
$ python3 patology.py --dump -i BSM_BST150-4T_65374.pat
[…]
$ ls
DiskCompatibilityDB.tar  hda1.tgz  rd.bin  packages/  …
```

Bei `*.spk` können Sie direkt mit Schritt 3 fortfahren.

## <span class="translation-source-anchor" id="3-extract-the-synology-extraction-libraries"></span>3. Synology-Extraktionsbibliotheken extrahieren

Die eigentliche Entschlüsselungslogik befindet sich in:

* `/usr/syno/sbin/synoarchive`               → CLI-Hauptwrapper
* `/usr/lib/libsynopkg.so.1`                 → ruft den Wrapper über die DSM-Benutzeroberfläche auf
* `libsynocodesign.so`                       → **enthält die kryptografische Implementierung**

Beide Binärdateien sind im System-Rootfs (`hda1.tgz`) **und** im komprimierten init-rd (`rd.bin`) enthalten. Wenn Sie nur die PAT-Datei haben, können Sie sie folgendermaßen extrahieren:

```bash
# rd.bin is LZMA-compressed CPIO
$ lzcat rd.bin | cpio -id 2>/dev/null
$ file usr/lib/libsynocodesign.so
usr/lib/libsynocodesign.so: ELF 64-bit LSB shared object, ARM aarch64, …
```

## <span class="translation-source-anchor" id="4-recover-the-hard-coded-keys-get_keys"></span>4. Fest codierte Schlüssel wiederherstellen (`get_keys`)

In `libsynocodesign.so` gibt die Funktion `get_keys(int keytype)` einfach zwei globale 128-Bit-Variablen für die angeforderte Archivfamilie zurück:<sup>[[1]](#references)</sup>

```c
case 0:            // PAT (system)
case 10:
case 11:
  signature_key = qword_23A40;
  master_key    = qword_23A68;
  break;

case 3:            // SPK (applications)
  signature_key = qword_23AE0;
  master_key    = qword_23B08;
  break;
```

* **signature_key** → Öffentlicher Ed25519-Schlüssel zur Überprüfung des Archiv-Headers.
* **master_key**    → Root-Schlüssel zur Ableitung des Verschlüsselungsschlüssels für das jeweilige Archiv.

Diese beiden Konstanten müssen Sie nur einmal pro DSM-Hauptversion auslesen.

## <span class="translation-source-anchor" id="5-header-structure--signature-verification"></span>5. Headerstruktur und Signaturprüfung

`synoarchive_open()` → `support_format_synoarchive()` → `archive_read_support_format_synoarchive()` führt Folgendes aus:<sup>[[1]](#references)</sup>

1. Magic-Wert lesen (3 Bytes) `0xBFBAAD` **oder** `0xADBEEF`.
2. Little-Endian-32-Bit-`header_len` lesen.
3. `header_len` Bytes + die folgenden **0x40-Byte-Ed25519-Signatur** lesen.
4. Alle eingebetteten öffentlichen Schlüssel durchlaufen, bis `crypto_sign_verify_detached()` erfolgreich ist.
5. Den Header mit **MessagePack** decodieren; das ergibt:

```python
[
  data: bytes,
  entries: [ [size: int, sha256: bytes], … ],
  archive_description: bytes,
  serial_number: [bytes],
  not_valid_before: int
]
```

`entries` ermöglicht libarchive später, jede Datei während der Entschlüsselung auf Integrität zu prüfen.

## <span class="translation-source-anchor" id="6-derive-the-per-archive-sub-key"></span>6. Den Unter-Schlüssel für das Archiv ableiten

Aus dem `data`-Blob im MessagePack-Header:

* `subkey_id`  = Little-Endian-`uint64` bei Offset 0x10
* `ctx`        = 7 Bytes bei Offset 0x18

Der 32-Byte-**Stream-Schlüssel** wird mit libsodium erzeugt:

```c
crypto_kdf_derive_from_key(kdf_subkey, 32, subkey_id, ctx, master_key);
```

## <span class="translation-source-anchor" id="7-synologys-custom-libarchive-backend"></span>7. Synologys benutzerdefiniertes **libarchive** -Backend

Synology bündelt ein gepatchtes libarchive, das immer dann ein gefälschtes „tar“-Format registriert, wenn die Magic-Zahl `0xADBEEF` lautet:<sup>[[1]](#references)</sup>

```c
register_format(
   "tar", spk_bid, spk_options,
   spk_read_header, spk_read_data, spk_read_data_skip,
   NULL, spk_cleanup, NULL, NULL);
```

### spk_read_header()

```
- Read 0x200 bytes
- nonce  = buf[0:0x18]
- cipher = buf[0x18:0x18+0x193]
- crypto_secretstream_xchacha20poly1305_init_pull(state, nonce, kdf_subkey)
- crypto_secretstream_xchacha20poly1305_pull(state, tar_hdr, …, cipher, 0x193)
```

Der entschlüsselte `tar_hdr` ist ein **klassischer POSIX-TAR-Header**.

### spk_read_data()

```
while (remaining > 0):
    chunk_len = min(0x400000, remaining) + 0x11   # +tag
    buf   = archive_read_ahead(chunk_len)
    crypto_secretstream_xchacha20poly1305_pull(state, out, …, buf, chunk_len)
    remaining -= chunk_len - 0x11
```

Jeder **0x18-Byte-Nonce** wird dem verschlüsselten Chunk vorangestellt.

Sobald alle Einträge verarbeitet sind, erzeugt libarchive eine vollkommen gültige **`.tar`** -Datei, die sich mit jedem Standardwerkzeug entpacken lässt.

## <span class="translation-source-anchor" id="8-decrypt-everything-with-synodecrypt"></span>8. Alles mit synodecrypt entschlüsseln

```bash
$ python3 synodecrypt.py SynologyPhotos-rtd1619b-1.7.0-0794.spk
[+] found matching keys (SPK)
[+] header signature verified
[+] 104 entries
[+] archive successfully decrypted → SynologyPhotos-rtd1619b-1.7.0-0794.tar

$ tar xf SynologyPhotos-rtd1619b-1.7.0-0794.tar
```

`synodecrypt` erkennt PAT/SPK automatisch, lädt die passenden Schlüssel und wendet die gesamte oben beschriebene Verarbeitungskette an.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="9-common-pitfalls"></span>9. Häufige Fehlerquellen

* **Nicht** `signature_key` und `master_key` vertauschen – sie erfüllen unterschiedliche Zwecke.
* Der **Nonce** steht für jeden Block (Header und Daten) *vor* dem Chiffretext.
* Die maximale Größe eines verschlüsselten Chunks beträgt **0x400000 + 0x11** (libsodium-Tag).
* Archive, die für eine DSM-Generation erstellt wurden, verwenden in der nächsten Version möglicherweise andere fest codierte Schlüssel.

## <span class="translation-source-anchor" id="10-additional-tooling"></span>10. Zusätzliche Tools

* [`patology`](https://github.com/sud0woodo/patology) – PAT-Archive parsen und ausgeben.<sup>[[3]](#references)</sup>
* [`synodecrypt`](https://github.com/synacktiv/synodecrypt) – PAT-/SPK- und andere Archive entschlüsseln.<sup>[[2]](#references)</sup>
* [`libsodium`](https://github.com/jedisct1/libsodium) – Referenzimplementierung von XChaCha20-Poly1305 secretstream.
* [`msgpack`](https://msgpack.org/) – Serialisierung des Headers.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Extraktion verschlüsselter Synology-Archive – Synacktiv (Pwn2Own IE 2024)](https://www.synacktiv.com/publications/extraction-des-archives-chiffrees-synology-pwn2own-irlande-2024.html)
- [2] [synodecrypt auf GitHub](https://github.com/synacktiv/synodecrypt)
- [3] [patology auf GitHub](https://github.com/sud0woodo/patology)

{{#include ../../banners/hacktricks-training.md}}