# <span class="translation-source-anchor" id="symmetric-crypto"></span>Simmetriese kriptografie

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-to-look-for-in-ctfs"></span>Waarna om in CTF’s te kyk

- **Misbruik van modus**: ECB-patrone, CBC-manipuleerbaarheid, hergebruik van CTR/GCM-nonce.
- **Vul-orakels**: verskillende foute/tydsberekeninge vir verkeerde opvulling.
- **MAC-verwarring**: gebruik van CBC-MAC met boodskappe van veranderlike lengte, of foute met MAC-dan-enkripteer.
- **XOR oral**: stroomsyfers en pasgemaakte konstruksies kom dikwels neer op XOR met ’n sleutelstroom.

## <span class="translation-source-anchor" id="aes-modes-and-misuse"></span>AES-modusse en misbruik

NIST spesifiseer die ECB-, CBC- en CTR-vertroulikheidsmodusse in SP 800-38A en GCM-geënkripteerde verifikasie in SP 800-38D.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="ecb-electronic-codebook"></span>ECB: Elektroniese kodeboek

ECB lek patrone: gelyke gewoneteksblokke → gelyke syferteksblokke. Dit maak die volgende moontlik:

- Knip-en-plak / herrangskikking van blokke
- Verwydering van blokke (as die formaat geldig bly)

As jy die gewone teks kan beheer en die syferteks (of koekies) kan waarneem, probeer om herhaalde blokke te skep (bv. baie `A`s) en kyk vir herhalings.

### <span class="translation-source-anchor" id="cbc-cipher-block-chaining"></span>CBC: Syferblokskakeling

- CBC is **manipuleerbaar**: deur bisse in `C[i-1]` om te keer, word voorspelbare bisse in `P[i]` omgekeer, terwyl `P[i-1]` ook deurmekaar gemaak word. Deur die IV te wysig, kan die eerste gewoneteksblok geteiken word sonder om ’n voorafgaande gewoneteksblok deurmekaar te maak.
- As die stelsel geldige opvulling van ongeldige opvulling onderskei, het jy moontlik ’n **vul-orakel**.

### CTR

CTR maak van AES ’n stroomsyfer: `C = P XOR keystream`.

As ’n nonce/IV met dieselfde sleutel hergebruik word:

- `C1 XOR C2 = P1 XOR P2` (klassieke hergebruik van sleutelstroom)
- Met bekende gewone teks kan jy die sleutelstroom herwin en ander boodskappe dekripteer.

**Patrone vir uitbuiting van nonce/IV-hergebruik**

- Herwin die sleutelstroom waar gewone teks bekend/raai­baar is:

  ```text
  keystream[i..] = ciphertext[i..] XOR known_plaintext[i..]
  ```

  Pas die herwonne sleutelstroombisse toe om enige ander syferteks te dekripteer wat met dieselfde sleutel+IV op dieselfde posisies geproduseer is.
- Hoogs gestruktureerde data (bv. ASN.1/X.509-sertifikate, lêeropskrifte, JSON/CBOR) bied groot bekende-platteksgebiede. Jy kan dikwels die sertifikaat se kodeert teks met die voorspelbare sertifikaatliggaam XOR om die sleutelstroom af te lei, en dan ander geheime wat met die hergebruikte IV geënkripteer is, dekripteer. Sien ook [TLS en sertifikate](../tls-and-certificates/README.md) vir tipiese sertifikaatuitlegte.<sup>[[1]](#references)</sup>
- Wanneer verskeie geheime van **dieselfde geserialiseerde formaat/grootte** met dieselfde sleutel+IV geënkripteer word, lek veldbelyning inligting uit, selfs sonder volledige bekende platteks. Voorbeeld: PKCS#8-RSA-sleutels met dieselfde modulusgrootte plaas priemfaktore op ooreenstemmende verskuiwings (~99,6% belyning vir 2048-bis). Deur twee kodeertekste onder die hergebruikte sleutelstroom te XOR, word `p ⊕ p'` / `q ⊕ q'` geïsoleer, wat binne sekondes met brute krag herwin kan word.<sup>[[1]](#references)</sup>
- Verstek-IV's in biblioteke (bv. konstante `000...01`) is 'n kritieke strik: elke enkripsie herhaal dieselfde sleutelstroom, wat CTR in 'n hergebruikte eenmalige pad verander.<sup>[[1]](#references)</sup>

**CTR se veranderbaarheid**

- CTR bied net vertroulikheid: deur bisse in die kodeerteks om te keer, word dieselfde bisse in die platteks deterministies omgekeer. Sonder 'n verifikasietag kan aanvallers data ongemerk manipuleer (bv. sleutels, vlae of boodskappe verander).
- Gebruik AEAD (GCM, GCM-SIV, ChaCha20-Poly1305, ens.) en dwing tagverifikasie af om bisomkerings op te spoor.

### GCM

GCM faal ook ernstig wanneer 'n nonce hergebruik word. As dieselfde sleutel+nonce meer as een keer gebruik word, kry jy gewoonlik:

- Hergebruik van sleutelstroom vir enkripsie (soos CTR), wat herstel van platteks moontlik maak wanneer enige platteks bekend is.
- Verlies van integriteitswaarborge. Afhangend van wat blootgelê word (verskeie boodskap-/tag-pare onder dieselfde nonce), kan aanvallers dalk tags vervals.

Operasionele riglyne:

- Behandel "nonce-hergebruik" in AEAD as 'n kritieke kwesbaarheid.
- Misbruikbestandige AEAD's soos AES-GCM-SIV verminder die gevolge van nonce-hergebruik. Oproepers moet steeds unieke nonces voorsien soos deur die konstruksie se koppelvlak vereis word; toevallige hergebruik het beperkte gevolge vergeleke met gewone GCM.<sup>[[3]](#references)[[4]](#references)</sup>
- As jy verskeie kodeertekste onder dieselfde nonce het, begin deur verhoudings van die soort `C1 XOR C2 = P1 XOR P2` na te gaan.

### <span class="translation-source-anchor" id="tools"></span>Gereedskap

- [CyberChef](https://gchq.github.io/CyberChef/) vir vinnige eksperimente.<sup>[[8]](#references)</sup>
- Python se [PyCryptodome](https://www.pycryptodome.org/)-pakket vir skripwerk.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="ecb-exploitation-patterns"></span>ECB-uitbuitingspatrone

ECB (Elektroniese kodeboek) enkripteer elke blok onafhanklik:

- gelyke platteksblokke → gelyke kodeerteksblokke
- dit lek struktuur uit en maak knip-en-plak-aanvalle moontlik

![ECB-modus-dekripsieblokdiagram](https://upload.wikimedia.org/wikipedia/commons/e/e6/ECB_decryption.svg)

### <span class="translation-source-anchor" id="detection-idea-tokencookie-pattern"></span>Idee vir opsporing: token-/koekiepatroon

As jy verskeie kere aanmeld en **altyd dieselfde koekie kry**, kan die kodekskrif deterministies wees (ECB of vaste IV).

As jy twee gebruikers met grootliks identiese gewone teksuitlegte skep (bv. lang herhaalde karakters) en herhaalde kodekskrifblokke op dieselfde posisies sien, is ECB ’n sterk verdagte.

### <span class="translation-source-anchor" id="exploitation-patterns"></span>Uitbuitingspatrone

#### <span class="translation-source-anchor" id="removing-entire-blocks"></span>Verwydering van volledige blokke

As die tokenformaat iets soos `<username>|<password>` is en die blokgrens ooreenstem, kan jy soms ’n gebruiker skep sodat die `admin`-blok in lyn is, en dan voorafgaande blokke verwyder om ’n geldige token vir `admin` te verkry.

#### <span class="translation-source-anchor" id="moving-blocks"></span>Verskuiwing van blokke

As die agterkant opvulling/ekstra spasies verdra (`admin` teenoor `admin    `), kan jy:

- ’n Blok in lyn bring wat `admin   ` bevat
- Daardie kodekskrifblok na ’n ander token oorskuif/hergebruik

## <span class="translation-source-anchor" id="padding-oracle"></span>Opvulling-orakel

### <span class="translation-source-anchor" id="what-it-is"></span>Wat dit is

In CBC-modus kan jy dikwels die volgende doen as die bediener (direk of indirek) verklap of die gedekripteerde gewone teks **geldige PKCS#7-opvulling** het:<sup>[[7]](#references)</sup>

- Dekripteer kodekskrif sonder die sleutel
- Stel ’n kodekskrif saam wat na gekose gewone teks dekripteer wanneer jy vervaardigde voorafgaande blokke of IV’s kan indien en die toepassing die boodskap met geldige opvulling aanvaar

Die orakel kan wees:

- ’n Spesifieke foutboodskap
- ’n Ander HTTP-status-/reaksiegrootte
- ’n Tydsverskil

### <span class="translation-source-anchor" id="practical-exploitation"></span>Praktiese uitbuiting

PadBuster is die klassieke hulpmiddel:

{{#ref}}
https://github.com/AonCyberLabs/PadBuster
{{#endref}}

Example:

```bash
perl ./padBuster.pl http://10.10.10.10/index.php "RVJDQrwUdTRWJUVUeBKkEA==" 16 \
  -encoding 0 -cookies "login=RVJDQrwUdTRWJUVUeBKkEA=="
```

Notes:

- Die blokgrootte is dikwels `16` vir AES.
- `-encoding 0` beteken Base64.
- Gebruik `-error` as die oracle ’n spesifieke string is.

### <span class="translation-source-anchor" id="why-it-works"></span>Waarom dit werk

CBC-dekripsie bereken `P[i] = D(C[i]) XOR C[i-1]`. Deur grepe in `C[i-1]` te wysig en te kyk of die opvulling geldig is, kan jy `P[i]` greep vir greep herwin.

## <span class="translation-source-anchor" id="bit-flipping-in-cbc"></span>Bietjie-omkeer in CBC

Selfs sonder ’n opvulling-oracle is CBC manipuleerbaar. As jy syferteksblokke kan wysig en die toepassing die gedekripteerde gewone teks as gestruktureerde data gebruik (bv. `role=user`), kan jy spesifieke bisse omkeer om geselekteerde grepe gewone teks op ’n gekose posisie in die volgende blok te verander.

Tipiese CTF-patroon:

- Teken = `IV || C1 || C2 || ...`
- Jy beheer grepe in `C[i]`
- Jy teiken grepe gewone teks in `P[i+1]` omdat `P[i+1] = D(C[i+1]) XOR C[i]`

Dit is nie op sigself ’n skending van vertroulikheid nie, maar dit is ’n algemene primitief vir voorreg-eskalasie wanneer integriteit ontbreek.

## CBC-MAC

CBC-MAC is slegs onder spesifieke omstandighede veilig (veral **boodskappe met vaste lengte** en korrekte domeinskeiding). AES-CMAC is ’n gestandaardiseerde konstruksie wat insette met veranderlike lengte veilig hanteer.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="classic-variable-length-forgery-pattern"></span>Klassieke vervalsingspatroon met veranderlike lengte

CBC-MAC word gewoonlik soos volg bereken:

- IV = 0
- `tag = last_block( CBC_encrypt(key, message, IV=0) )`

As jy etikette vir gekose boodskappe kan bekom, kan jy dikwels ’n etiket vir ’n aaneenskakeling (of verwante konstruksie) skep sonder om die sleutel te ken, deur uit te buit hoe CBC blokke aaneenskakel.

Dit kom gereeld voor in CTF-koekies/-tekens wat gebruikersname of rolle met CBC-MAC MAC.

### <span class="translation-source-anchor" id="safer-alternatives"></span>Veiliger alternatiewe

- Gebruik HMAC (SHA-256/512)
- Gebruik CMAC (AES-CMAC) korrek
- Sluit boodskaplengte/domeinskeiding in

## <span class="translation-source-anchor" id="stream-ciphers-xor-and-rc4"></span>Stroomsyfers: XOR en RC4

### <span class="translation-source-anchor" id="the-mental-model"></span>Die denkmodel

Die meeste situasies met stroomsyfers kom neer op:

`ciphertext = plaintext XOR keystream`

So:

- As jy die gewone teks ken, kan jy die sleutelstroom herwin.
- As die sleutelstroom hergebruik word (dieselfde sleutel+nonce), `C1 XOR C2 = P1 XOR P2`.

### <span class="translation-source-anchor" id="xor-based-encryption"></span>XOR-gebaseerde enkripsie

As jy enige segment gewone teks by posisie `i` ken, kan jy sleutelstroomgrepe herwin en ander versleutelde tekste by daardie posisies dekripteer.

Autosolvers:

- [https://wiremask.eu/tools/xor-cracker/](https://wiremask.eu/tools/xor-cracker/)

### RC4

RC4 is ’n verouderde stroomsyfer; enkripsie en dekripsie is dieselfde XOR-bewerking. Die bekende vooroordele daarvan maak dit ongeskik vir nuwe stelsels, en TLS verbied sy syferreekse uitdruklik.<sup>[[6]](#references)</sup>

As jy RC4-enkripsie van bekende gewone teks onder dieselfde sleutel kan kry, kan jy die sleutelstroom herwin en ander boodskappe van dieselfde lengte/verskuiwing dekripteer.

Verwysingsartikel (HTB Kryptos):

{{#ref}}
https://0xrick.github.io/hack-the-box/kryptos/
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Trail of Bits – Sorgeloosheid teenoor vakmanskap in kriptografie](https://blog.trailofbits.com/2026/02/18/carelessness-versus-craftsmanship-in-cryptography/)
- [2] [NIST SP 800-38A - Aanbeveling vir bloksyfermodusse](https://csrc.nist.gov/pubs/sp/800/38/a/final)
- [3] [NIST SP 800-38D - Aanbeveling vir Galois-/tellermodus (GCM) en GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [4] [RFC 8452 - AES-GCM-SIV: Geïdentifiseerde enkripsie wat nonce-misbruik weerstaan](https://www.rfc-editor.org/rfc/rfc8452)
- [5] [RFC 4493 - Die AES-CMAC-algoritme](https://www.rfc-editor.org/rfc/rfc4493)
- [6] [RFC 7465 - Verbod op RC4-syferreekse](https://www.rfc-editor.org/rfc/rfc7465)
- [7] [OWASP Websekuriteitstoetsgids - Toetsing vir ’n opvullingsorakel](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/02-Testing_for_Padding_Oracle)
- [8] [GCHQ CyberChef](https://gchq.github.io/CyberChef/)
- [9] [PyCryptodome-dokumentasie](https://www.pycryptodome.org/)

{{#include ../../banners/hacktricks-training.md}}
