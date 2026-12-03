# Stego

{{#include ../banners/hacktricks-training.md}}

In diesem Abschnitt geht es darum, **versteckte Daten** in Bildern, Audio, Videos, Dokumenten, Archiven und Texten zu finden und zu extrahieren. Steganografie verbirgt die Existenz einer Kommunikation, indem Daten in andere Daten eingebettet werden.<sup>[[1]](#references)</sup>

Wenn du nach kryptografischen Angriffen suchst, wechsle zum Abschnitt **Krypto** .

## <span class="translation-source-anchor" id="entry-point"></span>Einstiegspunkt

Betrachte Steganografie als forensische Aufgabe: Identifiziere den tatsächlichen Container, untersuche gezielt vielversprechende Stellen (Metadaten, angehängte Daten, eingebettete Dateien) und wende erst danach Extraktionstechniken auf Inhaltsebene an.

### <span class="translation-source-anchor" id="workflow--triage"></span>Workflow und Triage

Ein strukturierter Workflow, bei dem die Identifizierung des Containers, die Untersuchung von Metadaten und Zeichenfolgen, das Carving und formatspezifische Vorgehensweisen Vorrang haben.

{{#ref}}
workflow/README.md
{{#endref}}

### <span class="translation-source-anchor" id="images"></span>Bilder

Hier findet sich der Großteil der Stego-Aufgaben in CTFs: LSB-/Bitplane-Verfahren (PNG/BMP), ungewöhnliche Chunks und Dateiformate, JPEG-Tools und Tricks mit mehreren GIF-Frames.

{{#ref}}
images/README.md
{{#endref}}

### Audio

Spektrogramm-Nachrichten, LSB-Einbettung in Samples und Töne der Telefontastatur (DTMF) sind wiederkehrende Muster.

{{#ref}}
audio/README.md
{{#endref}}

### Text

Wenn Text normal dargestellt wird, sich aber unerwartet verhält, solltest du Unicode-Homoglyphen, Zero-Width-Zeichen oder eine kodierung auf Basis von Leerzeichen in Betracht ziehen.

{{#ref}}
text/README.md
{{#endref}}

### <span class="translation-source-anchor" id="documents"></span>Dokumente

PDFs und Office-Dateien sind in erster Linie Container; Angriffe drehen sich meist um eingebettete Dateien und Datenströme, Objekt- und Beziehungsgraphen sowie das Entpacken von ZIP-Dateien.

{{#ref}}
documents/README.md
{{#endref}}

### <span class="translation-source-anchor" id="malware-and-delivery-style-steganography"></span>Steganografie in Schadsoftware und bei der Auslieferung

Bei der Auslieferung von Payloads können gültig wirkende Dateien wie GIF- oder PNG-Bilder verwendet werden, die durch Marker abgegrenzte Text-Payloads enthalten, anstatt Daten in Pixeln zu verbergen.

{{#ref}}
malware-and-network/README.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [NIST-CSRC-Glossar – Steganografie](https://csrc.nist.gov/glossary/term/steganography)

{{#include ../banners/hacktricks-training.md}}
