# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Attacchi omografi / omoglifi nel phishing

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Un attacco omografo (detto anche omoglifo) sfrutta il fatto che molti **punti di codice Unicode di alfabeti non latini sono visivamente identici o estremamente simili ai caratteri ASCII**. Sostituendo uno o più caratteri latini con i loro corrispondenti simili, un aggressore può creare:

* Nomi visualizzati, oggetti o corpi dei messaggi che sembrano legittimi all'occhio umano, ma eludono i sistemi di rilevamento basati su parole chiave.
* Domini, sottodomini o percorsi URL che inducono le vittime a credere di visitare un sito attendibile.<sup>[[1]](#references)</sup>

Poiché ogni glifo è identificato internamente dal suo **punto di codice Unicode**, basta sostituire un singolo carattere per eludere i semplici confronti tra stringhe (ad es. `"Παypal.com"` e `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Flusso di lavoro tipico di un attacco di phishing

1. **Creare il contenuto del messaggio** – Sostituire lettere latine specifiche nel marchio o nella parola chiave da impersonare con caratteri visivamente indistinguibili di un altro alfabeto (greco, cirillico, armeno, cherokee ecc.).
2. **Registrare l'infrastruttura di supporto** – Facoltativamente, registrare un dominio omoglifo e ottenere un certificato TLS (la maggior parte delle autorità di certificazione non effettua controlli di somiglianza visiva).
3. **Inviare e-mail / SMS** – Il messaggio contiene omoglifi in una o più delle seguenti posizioni:
   * Nome visualizzato del mittente (ad es. `Ηеlрdеѕk`)
   * Oggetto (`Urgеnt Аctіon Rеquіrеd`)
   * Testo del collegamento ipertestuale o nome di dominio completo
4. **Catena di reindirizzamento** – La vittima viene reindirizzata attraverso siti web apparentemente innocui o URL abbreviati, prima di raggiungere l'host malevolo che raccoglie le credenziali o distribuisce malware.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Nomi host simili a separatori

Un separatore visivo può far sembrare un **sottodominio** controllato dall'aggressore un host attendibile seguito da un percorso. In alcuni caratteri tipografici, l'hiragana `ん` (U+3093) assomiglia a `/n` o `/~`. A differenza di `/`, rimane parte di un'etichetta DNS. Questo può far apparire la parte sinistra di un nome host come un percorso sotto un dominio attendibile, mentre il dominio registrabile effettivo si trova a destra.<sup>[[7]](#references)</sup>

Per un test di phishing autorizzato, inserisci il nome host attendibile e un percorso apparente **prima** di un dominio sotto il tuo controllo. L'esempio `https://login.example.comんverify.attacker.invalid/` può sembrare un percorso sotto `login.example.com`, ma `attacker.invalid` è il segnaposto del dominio registrabile. Configura DNS e TLS per il nome host completo, quindi prova il collegamento nel client di posta e nel browser previsti: le regole di visualizzazione degli IDN potrebbero mostrare l'etichetta codificata `xn--` invece dei caratteri Unicode.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

Il segmento apparente `verify` **non** si trova in `parts.path`; è all'interno del nome host. Per informazioni più ampie sulla configurazione della campagna, consulta [Metodologia di phishing](./); per il monitoraggio dei domini simili, consulta [Rilevamento del phishing](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Intervalli Unicode comunemente sfruttati

Gli esempi seguenti sono blocchi Unicode che contengono caratteri comunemente usati per creare somiglianze tra alfabeti.<sup>[[2]](#references)[[3]](#references)</sup>

| Script | Intervallo | Пример глифа | Похож на |
|--------|-------|---------------|------------|
| Greco  | U+0370-03FF | `Η` (U+0397) | Latino `H` |
| Greco  | U+0370-03FF | `ρ` (U+03C1) | Latino `p` |
| cirillico | U+0400-04FF | `а` (U+0430) | latino `a` |
| Cirillico | U+0400-04FF | `е` (U+0435) | `e` latina |
| Armeno | U+0530-058F | `օ` (U+0585) | latino `o` |
| Cherokee | U+13A0-13FF | `Ꭲ` (U+13A2) | Latino `T` |

> Suggerimento: usa le tabelle dei codici Unicode per cercare i blocchi e i punti di codice.

## <span class="translation-source-anchor" id="detection-techniques"></span>Tecniche di rilevamento

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Analisi degli script misti

Le email di phishing rivolte a un'organizzazione anglofona dovrebbero raramente mescolare caratteri di più script. Un'euristica semplice ma efficace è:

1. Esaminare ogni carattere della stringa analizzata.
2. Associare il punto di codice al nome dello script o al blocco Unicode.
3. Generare un avviso se è presente più di uno script **oppure** se compaiono script non latini dove non sono previsti (nome visualizzato, dominio, oggetto, URL ecc.).<sup>[[3]](#references)</sup>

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

I nomi di dominio internazionalizzati (IDN) hanno una forma Unicode e una forma **Punycode** compatibile con ASCII, preceduta da `xn--`. Converti i nomi host nel formato IDNA/Punycode prima di inserirli nelle liste consentite o confrontarli, mantenendo la forma Unicode per la visualizzazione.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Dizionari / algoritmi di omoglifi

Strumenti come **dnstwist** (`--fuzzers homoglyph`) o **urlcrazy** possono enumerare varianti di dominio visivamente simili e sono utili per attività proattive di rimozione e monitoraggio.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Prevenzione e mitigazione

* Applica criteri DMARC/DKIM/SPF rigorosi: impediscono lo spoofing da domini non autorizzati.
* Implementa la logica di rilevamento descritta sopra nei **gateway di sicurezza email** e nei playbook **SIEM/XSOAR** .
* Segnala o metti in quarantena i messaggi in cui il dominio del nome visualizzato ≠ il dominio del mittente.
* Forma gli utenti: copia e incolla il testo sospetto in un analizzatore Unicode, passa il cursore sui link e non fidarti mai degli accorciatori di URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Esempi reali

* Nome visualizzato: `Сonfidеntiаl Ꭲiꮯkеt` (`С` cirillica, `е` cirillica, `а` cirillica; `Ꭲ` cherokee; `ꮯ` maiuscola minuta latina).
* Catena di domini: `bestseoservices.com` ➜ directory `/templates` municipale ➜ `kig.skyvaulyt.ru` ➜ falso accesso Microsoft su `mlcorsftpsswddprotcct.approaches.it.com`, protetto da CAPTCHA OTP personalizzato.
* Falsificazione di Spotify: mittente `Sρօtifս` con link nascosto dietro `redirects.ca`.

Questi esempi provengono da una ricerca di Unit 42 (luglio 2025) e illustrano come l'abuso di omografi venga combinato con il reindirizzamento degli URL e l'elusione dei CAPTCHA per aggirare l'analisi automatizzata.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [L'illusione degli omografi: non tutto è come sembra](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Tabelle dei codici dei caratteri Unicode](https://www.unicode.org/charts/)
- [3] [Standard tecnico Unicode n. 39: meccanismi di sicurezza Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – motore di permutazione dei domini](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – generatore di refusi e varianti di domini](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: nomi di dominio internazionalizzati per applicazioni (IDNA): definizioni e struttura del documento](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [Nella tana del coniglio degli hiragana: alla scoperta di una nuova ondata di domini simili](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Nomi di dominio internazionalizzati (IDN) in Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
