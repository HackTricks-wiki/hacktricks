# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Attaques par homographes / homoglyphes dans le phishing

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Présentation

Une attaque par homographe (ou homoglyphe) exploite le fait que de nombreux **points de code Unicode issus d’écritures non latines sont visuellement identiques ou extrêmement similaires aux caractères ASCII**. En remplaçant un ou plusieurs caractères latins par leurs équivalents ressemblants, un attaquant peut créer :

* Des noms d’affichage, des objets ou des corps de message qui semblent légitimes à l’œil humain, mais contournent les systèmes de détection fondés sur des mots-clés.
* Des domaines, sous-domaines ou chemins d’URL qui trompent les victimes en leur faisant croire qu’elles consultent un site de confiance.<sup>[[1]](#references)</sup>

Comme chaque glyphe est identifié en interne par son **point de code Unicode**, un seul caractère substitué suffit à déjouer les comparaisons de chaînes naïves (p. ex. `"Παypal.com"` contre `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Déroulement typique d’une attaque de phishing

1. **Créer le contenu du message** – Remplacer certaines lettres latines de la marque usurpée ou du mot-clé par des caractères visuellement indiscernables issus d’une autre écriture (grecque, cyrillique, arménienne, cherokee, etc.).
2. **Enregistrer l’infrastructure associée** – Enregistrer éventuellement un domaine homoglyphe et obtenir un certificat TLS (la plupart des autorités de certification ne vérifient pas la similarité visuelle).
3. **Envoyer un e-mail / SMS** – Le message contient des homoglyphes dans un ou plusieurs des emplacements suivants :
   * Nom d’affichage de l’expéditeur (p. ex. `Ηеlрdеѕk`)
   * Objet (`Urgеnt Аctіon Rеquіrеd`)
   * Texte du lien hypertexte ou nom de domaine complet
4. **Chaîne de redirections** – La victime est redirigée via des sites Web apparemment inoffensifs ou des raccourcisseurs d’URL avant d’atterrir sur l’hôte malveillant qui récupère ses identifiants / distribue des logiciels malveillants.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Noms d’hôte ressemblant à des séparateurs

Un séparateur visuel peut faire ressembler un **sous-domaine** contrôlé par un attaquant à un hôte de confiance suivi d’un chemin. Avec certaines polices, le hiragana `ん` (U+3093) ressemble à `/n` ou à `/~`. Contrairement à `/`, il reste une partie d’une étiquette DNS. Le côté gauche d’un nom d’hôte peut ainsi sembler être un chemin sous un domaine de confiance, alors que le domaine enregistrable réel se trouve à droite.<sup>[[7]](#references)</sup>

Pour un test d’hameçonnage autorisé, placez le nom d’hôte de confiance et un chemin apparent **avant** un domaine que vous contrôlez. L’exemple `https://login.example.comんverify.attacker.invalid/` peut ressembler à un chemin sous `login.example.com`, mais `attacker.invalid` est le substitut du domaine enregistrable. Configurez le DNS et TLS pour le nom d’hôte complet, puis testez le lien dans le client de messagerie et le navigateur visés : les règles d’affichage des IDN peuvent montrer l’étiquette encodée `xn--` au lieu de l’Unicode.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

Le segment apparent `verify` ne figure **pas** dans `parts.path` ; il se trouve dans le nom d’hôte. Pour en savoir plus sur la mise en place d’une campagne, consultez [Méthodologie d’hameçonnage](./), et pour la surveillance des domaines similaires, consultez [Détection de l’hameçonnage](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Plages Unicode couramment exploitées

Les exemples suivants sont des blocs Unicode contenant des caractères couramment utilisés pour créer des ressemblances entre écritures.<sup>[[2]](#references)[[3]](#references)</sup>

| Script | Plage | Glyphe exemple | Ressemble à |
|--------|-------|---------------|------------|
| Grec  | U+0370-03FF | `Η` (U+0397) | Latin `H` |
| Grec  | U+0370-03FF | `ρ` (U+03C1) | latin `p` |
| Cyrillique | U+0400-04FF | `а` (U+0430) | latin `a` |
| Cyrillique | U+0400-04FF | `е` (U+0435) | latin `e` |
| Arménien | U+0530-058F | `օ` (U+0585) | latin `o` |
| cherokee | U+13A0-13FF | `Ꭲ` (U+13A2) | latin `T` |

> Conseil : utilisez les tableaux de codes Unicode pour rechercher les blocs et les points de code.

## <span class="translation-source-anchor" id="detection-techniques"></span>Techniques de détection

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Inspection des écritures mixtes

Les e-mails d’hameçonnage visant une organisation anglophone mélangent rarement des caractères provenant de plusieurs écritures. Une heuristique simple mais efficace consiste à :

1. Parcourez chaque caractère de la chaîne examinée.
2. Associez le point de code au nom de son écriture ou à son bloc Unicode.
3. Déclenchez une alerte si plusieurs écritures sont présentes **ou** si des écritures non latines apparaissent là où elles ne sont pas attendues (nom d’affichage, domaine, objet, URL, etc.).<sup>[[3]](#references)</sup>

Preuve de concept en Python :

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

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Normalisation Punycode (domaines)

Les noms de domaine internationalisés (IDN) ont une forme Unicode et une forme compatible ASCII **Punycode** préfixée par `xn--`. Convertissez les noms d’hôte au format IDNA/Punycode avant de les ajouter à une liste d’autorisation ou de les comparer, tout en conservant la forme Unicode pour l’affichage.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Dictionnaires d’homoglyphes / algorithmes

Des outils tels que **dnstwist** (`--fuzzers homoglyph`) ou **urlcrazy** peuvent générer des variantes de domaines visuellement similaires et sont utiles pour les opérations proactives de retrait et de surveillance.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Prévention et atténuation

* Appliquez des politiques DMARC/DKIM/SPF strictes : empêchez l’usurpation depuis des domaines non autorisés.
* Implémentez la logique de détection ci-dessus dans les **passerelles de messagerie sécurisée** et les playbooks **SIEM/XSOAR** .
* Signalez ou mettez en quarantaine les messages dont le domaine du nom d’affichage ≠ celui de l’expéditeur.
* Sensibilisez les utilisateurs : copiez-collez les textes suspects dans un inspecteur Unicode, survolez les liens et ne faites jamais confiance aux raccourcisseurs d’URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Exemples concrets

* Nom d’affichage : `Сonfidеntiаl Ꭲiꮯkеt` (`С`, `е` et `а` cyrilliques ; `Ꭲ` cherokee ; `ꮯ`, petite capitale latine).
* Chaîne de domaines : `bestseoservices.com` ➜ répertoire municipal `/templates` ➜ `kig.skyvaulyt.ru` ➜ fausse page de connexion Microsoft sur `mlcorsftpsswddprotcct.approaches.it.com`, protégée par un CAPTCHA OTP personnalisé.
* Usurpation de Spotify : expéditeur `Sρօtifս` avec un lien dissimulé derrière `redirects.ca`.

Ces exemples proviennent d’une étude de Unit 42 (juillet 2025) et illustrent comment l’exploitation d’homographes est associée à la redirection d’URL et au contournement des CAPTCHA pour déjouer l’analyse automatisée.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [L’illusion des homographes : les apparences sont parfois trompeuses](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Tableaux des codes de caractères Unicode](https://www.unicode.org/charts/)
- [3] [Norme technique Unicode n° 39 : mécanismes de sécurité Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – moteur de permutation de domaines](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – générateur de fautes de frappe et de variantes de domaines](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890 : noms de domaine internationalisés pour les applications (IDNA) : définitions et cadre documentaire](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [Dans le terrier des hiraganas : à la découverte d’une nouvelle vague de domaines ressemblants](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Noms de domaine internationalisés (IDN) dans Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
