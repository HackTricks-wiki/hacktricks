# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Homographen-/Homoglyphen-Angriffe beim Phishing

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Überblick

Bei einem Homographenangriff (auch Homoglyphenangriff genannt) wird ausgenutzt, dass viele **Unicode-Codepoints aus nichtlateinischen Schriftsystemen visuell identisch oder ASCII-Zeichen extrem ähnlich sind**. Indem ein Angreifer ein oder mehrere lateinische Zeichen durch ähnlich aussehende Pendants ersetzt, kann er Folgendes erstellen:

* Anzeigenamen, Betreffzeilen oder Nachrichtentexte, die für das menschliche Auge legitim wirken, aber schlüsselwortbasierte Erkennungsverfahren umgehen.
* Domains, Subdomains oder URL-Pfade, die Opfer glauben lassen, sie besuchten eine vertrauenswürdige Website.<sup>[[1]](#references)</sup>

Da jede Glyphe intern durch ihren **Unicode-Codepoint** identifiziert wird, reicht ein einziges ausgetauschtes Zeichen aus, um naive Zeichenfolgenvergleiche zu umgehen (z. B. `"Παypal.com"` vs. `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Typischer Phishing-Ablauf

1. **Nachrichteninhalt erstellen** – Bestimmte lateinische Buchstaben in der imitierten Marke bzw. im Schlüsselwort durch visuell nicht unterscheidbare Zeichen aus einem anderen Schriftsystem ersetzen (Griechisch, Kyrillisch, Armenisch, Cherokee usw.).
2. **Unterstützende Infrastruktur registrieren** – Optional eine Homoglyphen-Domain registrieren und ein TLS-Zertifikat erwerben (die meisten Zertifizierungsstellen führen keine Prüfungen auf visuelle Ähnlichkeit durch).
3. **E-Mail/SMS senden** – Die Nachricht enthält Homoglyphen an einem oder mehreren der folgenden Stellen:
   * Anzeigename des Absenders (z. B. `Ηеlрdеѕk`)
   * Betreffzeile (`Urgеnt Аctіon Rеquіrеd`)
   * Hyperlinktext oder vollständig qualifizierter Domainname
4. **Weiterleitungskette** – Das Opfer wird über scheinbar harmlose Websites oder URL-Verkürzer geleitet, bevor es beim schädlichen Host landet, der Zugangsdaten abgreift bzw. Malware ausliefert.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Hostnamen mit separatorähnlichen Zeichen

Ein optisch trennendes Zeichen kann eine vom Angreifer kontrollierte **Subdomain** wie einen vertrauenswürdigen Hostnamen gefolgt von einem Pfad aussehen lassen. In manchen Schriftarten ähnelt das Hiragana-Zeichen `ん` (U+3093) `/n` oder `/~`. Im Gegensatz zu `/` bleibt es Teil eines DNS-Labels. Dadurch kann die linke Seite eines Hostnamens wie ein Pfad unter einer vertrauenswürdigen Domain wirken, obwohl sich die tatsächlich registrierbare Domain rechts befindet.<sup>[[7]](#references)</sup>

Fügen Sie bei einem autorisierten Phishing-Test den vertrauenswürdigen Hostnamen und einen scheinbaren Pfad **vor** einer Domain ein, die Sie kontrollieren. Das Beispiel `https://login.example.comんverify.attacker.invalid/` kann wie ein Pfad unter `login.example.com` wirken, aber `attacker.invalid` ist der Platzhalter für die registrierbare Domain. Konfigurieren Sie DNS und TLS für den vollständigen Hostnamen und testen Sie anschließend den Link im vorgesehenen E-Mail-Client und Browser: Aufgrund der IDN-Anzeigeregeln wird möglicherweise das codierte Label `xn--` anstelle von Unicode angezeigt.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

Das scheinbare Segment `verify` befindet sich **nicht** in `parts.path`, sondern innerhalb des Hostnamens. Weitere Informationen zur Einrichtung umfassender Kampagnen finden Sie unter [Phishing-Methodik](./); zur Überwachung ähnlich aussehender Domains siehe [Phishing erkennen](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Häufig missbrauchte Unicode-Bereiche

Die folgenden Beispiele zeigen Unicode-Blöcke mit Zeichen, die häufig verwendet werden, um skriptübergreifend ähnlich aussehende Zeichen zu erzeugen.<sup>[[2]](#references)[[3]](#references)</sup>

| Skript | Bereich | Beispielglyphe | Sieht aus wie |
|--------|-------|---------------|------------|
| Griechisch  | U+0370-03FF | `Η` (U+0397) | Lateinisches `H` |
| Griechisch  | U+0370-03FF | `ρ` (U+03C1) | Lateinisches `p` |
| Kyrillisch | U+0400-04FF | `а` (U+0430) | Lateinisches `a` |
| Kyrillisch | U+0400-04FF | `е` (U+0435) | Lateinisches `e` |
| Armenisch | U+0530-058F | `օ` (U+0585) | Lateinisches `o` |
| Cherokee | U+13A0-13FF | `Ꭲ` (U+13A2) | Lateinisches `T` |

> Tipp: Verwenden Sie die Unicode-Zeichentabellen, um Blöcke und Codepunkte nachzuschlagen.

## <span class="translation-source-anchor" id="detection-techniques"></span>Erkennungsmethoden

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Prüfung auf gemischte Schriftsysteme

Phishing-E-Mails, die sich an eine englischsprachige Organisation richten, sollten nur selten Zeichen aus mehreren Schriftsystemen mischen. Eine einfache, aber effektive Faustregel lautet:

1. Durchlaufen Sie jedes Zeichen der untersuchten Zeichenfolge.
2. Ordnen Sie den Codepunkt seinem Skriptnamen oder Unicode-Block zu.
3. Lösen Sie einen Alarm aus, wenn mehr als ein Schriftsystem vorkommt **oder** wenn nichtlateinische Schriftsysteme dort auftreten, wo sie nicht erwartet werden (Anzeigename, Domain, Betreff, URL usw.).<sup>[[3]](#references)</sup>

Python-Proof-of-Concept:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Punycode-Normalisierung (Domains)

Internationalisierte Domainnamen (IDNs) haben eine Unicode-Form und eine ASCII-kompatible **Punycode** -Form mit dem Präfix `xn--`. Wandeln Sie Hostnamen vor dem Abgleich mit einer Zulassungsliste oder vor Vergleichen in die IDNA-/Punycode-Form um, und behalten Sie für die Anzeige die Unicode-Form bei.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Homoglyphen-Wörterbücher/-Algorithmen

Tools wie **dnstwist** (`--fuzzers homoglyph`) oder **urlcrazy** können visuell ähnliche Domainvarianten auflisten und sind für proaktive Abschaltungen und Überwachung nützlich.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Prävention und Gegenmaßnahmen

* Setzen Sie strenge DMARC-/DKIM-/SPF-Richtlinien durch – verhindern Sie Spoofing von nicht autorisierten Domains.
* Implementieren Sie die oben beschriebene Erkennungslogik in **Secure Email Gateways** und **SIEM/XSOAR** -Playbooks.
* Markieren oder isolieren Sie Nachrichten, bei denen die Domain des Anzeigenamens ≠ der Senderdomain ist.
* Sensibilisieren Sie Benutzer: Verdächtigen Text in einen Unicode-Inspektor kopieren, Links mit dem Mauszeiger prüfen und URL-Kürzern niemals vertrauen.

## <span class="translation-source-anchor" id="real-world-examples"></span>Praxisbeispiele

* Anzeigename: `Сonfidеntiаl Ꭲiꮯkеt` (kyrillisch `С`, `е`, `а`; Cherokee `Ꭲ`; lateinischer Kleinbuchstabe in Kapitälchen `ꮯ`).
* Domain-Kette: `bestseoservices.com` ➜ kommunales Verzeichnis `/templates` ➜ `kig.skyvaulyt.ru` ➜ gefälschte Microsoft-Anmeldeseite unter `mlcorsftpsswddprotcct.approaches.it.com`, geschützt durch ein benutzerdefiniertes OTP-CAPTCHA.
* Spotify-Imitation: Absender `Sρօtifս` mit einem hinter `redirects.ca` versteckten Link.

Diese Beispiele stammen aus der Forschung von Unit 42 (Juli 2025) und veranschaulichen, wie der Missbrauch von Homographen mit URL-Weiterleitungen und CAPTCHA-Umgehung kombiniert wird, um automatisierte Analysen zu umgehen.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Die Homographen-Illusion: Nicht alles ist, wie es scheint](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Unicode-Zeichencode-Tabellen](https://www.unicode.org/charts/)
- [3] [Unicode Technical Standard Nr. 39: Unicode-Sicherheitsmechanismen](https://unicode.org/reports/tr39/)
- [4] [dnstwist – Engine zur Domain-Variantenbildung](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – Generator für Domain-Tippfehler und Varianten](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: Internationalisierte Domainnamen für Anwendungen (IDNA): Definitionen und Dokumentrahmen](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [Im Kaninchenbau der Hiragana: Eine neue Welle ähnlich aussehender Domains aufdecken](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Internationalisierte Domainnamen (IDN) in Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
