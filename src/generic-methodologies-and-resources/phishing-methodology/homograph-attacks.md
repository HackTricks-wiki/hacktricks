# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Attacchi di phishing con omografi / omoglifi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Un attacco con omografi (detti anche omoglifi) sfrutta il fatto che molti **punti di codice Unicode appartenenti a scritture non latine sono visivamente identici o estremamente simili ai caratteri ASCII**. Sostituendo uno o più caratteri latini con i loro corrispettivi dall’aspetto simile, un attaccante può creare:

* Nomi visualizzati, oggetti o corpi dei messaggi che sembrano legittimi all’occhio umano, ma aggirano i sistemi di rilevamento basati su parole chiave.
* Domini, sottodomini o percorsi URL che inducono le vittime a credere di visitare un sito attendibile.<sup>[[1]](#references)</sup>

Poiché ogni glifo è identificato internamente dal suo **punto di codice Unicode**, basta sostituire un solo carattere per eludere i confronti di stringhe ingenui (ad es., `"Παypal.com"` vs. `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="workflow-di-phishing-tipico"></span><span class="translation-source-anchor" id="typical-phishing-workflow"></span>Flusso di lavoro tipico del phishing

1. **Creare il contenuto del messaggio** – Sostituire lettere latine specifiche nel marchio / nella parola chiave da impersonare con caratteri visivamente indistinguibili appartenenti a un’altra scrittura (greca, cirillica, armena, cherokee ecc.).
2. **Registrare l’infrastruttura di supporto** – Facoltativamente, registrare un dominio con omoglifi e ottenere un certificato TLS (la maggior parte delle CA non verifica la somiglianza visiva).
3. **Inviare email / SMS** – Il messaggio contiene omoglifi in una o più delle seguenti posizioni:
   * Nome visualizzato del mittente (ad es., `Ηеlрdеѕk`)
   * Riga dell’oggetto (`Urgеnt Аctіon Rеquіrеd`)
   * Testo del collegamento ipertestuale o nome di dominio completo
4. **Catena di reindirizzamento** – La vittima viene fatta passare attraverso siti web apparentemente innocui o abbreviazioni URL prima di arrivare all’host malevolo che raccoglie le credenziali / distribuisce malware.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="intervalli-unicode-sfruttati-comunemente"></span><span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Intervalli Unicode comunemente abusati

Gli esempi seguenti sono blocchi Unicode che contengono caratteri comunemente usati per creare somiglianze tra scritture diverse.<sup>[[2]](#references)[[3]](#references)</sup>

| Scrittura | Intervallo | Glifo di esempio | Sembra |
|--------|-------|---------------|------------|
| Greco  | U+0370-03FF | `Η` (U+0397) | Latino `H` |
| Greco  | U+0370-03FF | `ρ` (U+03C1) | Latino `p` |
| Cirillico | U+0400-04FF | `а` (U+0430) | Latino `a` |
| Cirillico | U+0400-04FF | `е` (U+0435) | Latino `e` |
| Armeno | U+0530-058F | `օ` (U+0585) | Latino `o` |
| Cherokee | U+13A0-13FF | `Ꭲ` (U+13A2) | Latino `T` |

> Suggerimento: usa le tabelle dei codici Unicode per consultare i blocchi e i punti di codice.

## <span class="translation-source-anchor" id="detection-techniques"></span>Tecniche di rilevamento

### <span class="translation-source-anchor" id="1-ispezione-degli-script-misti"></span><span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Ispezione delle scritture miste

Le email di phishing rivolte a un’organizzazione anglofona dovrebbero raramente mescolare caratteri appartenenti a più scritture. Un’euristica semplice ma efficace consiste nel:

1. Esaminare ogni carattere della stringa ispezionata.
2. Associare il punto di codice al nome della scrittura o al blocco Unicode corrispondente.
3. Generare un avviso se è presente più di una scrittura **oppure** se compaiono scritture non latine in posizioni in cui non sono previste (nome visualizzato, dominio, oggetto, URL ecc.).<sup>[[3]](#references)</sup>

Prova di concetto in Python:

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

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Normalizzazione Punycode (domini)

I nomi di dominio internazionalizzati (IDN) hanno una forma Unicode e una forma **Punycode** compatibile con ASCII, preceduta dal prefisso `xn--`. Converti i nomi host nel formato IDNA/Punycode prima di inserirli in una allowlist o confrontarli, mantenendo la forma Unicode per la visualizzazione.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Dizionari / algoritmi di omoglifi

Strumenti come **dnstwist** (`--fuzzers homoglyph`) o **urlcrazy** possono enumerare permutazioni di domini visivamente simili e sono utili per attività proattive di rimozione / monitoraggio.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Prevenzione e mitigazione

* Applicare policy DMARC/DKIM/SPF rigorose – impedire lo spoofing da domini non autorizzati.
* Implementare la logica di rilevamento descritta sopra in **Secure Email Gateways** e nei playbook **SIEM/XSOAR**.
* Segnalare o mettere in quarantena i messaggi in cui il dominio del nome visualizzato ≠ il dominio del mittente.
* Istruire gli utenti: copiare e incollare il testo sospetto in un ispettore Unicode, passare il puntatore sui link e non fidarsi mai degli URL abbreviati.

## <span class="translation-source-anchor" id="real-world-examples"></span>Esempi reali

* Nome visualizzato: `Сonfidеntiаl Ꭲiꮯkеt` (`С`, `е`, `а` cirilliche; `Ꭲ` cherokee; `ꮯ` latina, lettera maiuscola piccola).
* Catena di domini: `bestseoservices.com` ➜ directory municipale `/templates` ➜ `kig.skyvaulyt.ru` ➜ falso accesso Microsoft su `mlcorsftpsswddprotcct.approaches.it.com`, protetto da un CAPTCHA OTP personalizzato.
* Impersonificazione di Spotify: mittente `Sρօtifս` con link nascosto dietro `redirects.ca`.

Questi campioni provengono da una ricerca di Unit 42 (luglio 2025) e illustrano come l’abuso degli omoglifi venga combinato con reindirizzamenti URL e l’elusione dei CAPTCHA per aggirare l’analisi automatizzata.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [L’illusione degli omoglifi: non tutto è come sembra](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Tabelle dei codici dei caratteri Unicode](https://www.unicode.org/charts/)
- [3] [Standard tecnico Unicode n. 39: meccanismi di sicurezza Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – motore di permutazione dei domini](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – generatore di errori di battitura e variazioni dei domini](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: nomi di dominio internazionalizzati per applicazioni (IDNA): definizioni e struttura del documento](https://www.rfc-editor.org/rfc/rfc5890)

{{#include ../../banners/hacktricks-training.md}}
