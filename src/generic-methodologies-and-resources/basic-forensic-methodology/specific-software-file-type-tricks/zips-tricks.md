# <span class="translation-source-anchor" id="zips-tricks"></span>Astuces ZIP

{{#include ../../../banners/hacktricks-training.md}}

**Outils en ligne de commande** pour gérer les **fichiers ZIP** , indispensables pour diagnostiquer, réparer et déchiffrer les fichiers ZIP. Voici quelques utilitaires clés :<sup>[[1]](#references)</sup>

- **`unzip`** : indique pourquoi un fichier ZIP ne peut pas être décompressé.
- **`zipdetails -v`** : fournit une analyse détaillée des champs du format de fichier ZIP.<sup>[[3]](#references)</sup>
- **`zipinfo`** : répertorie le contenu d’un fichier ZIP sans l’extraire.
- **`zip -F input.zip --out output.zip`** et **`zip -FF input.zip --out output.zip`** : tentent de réparer les fichiers ZIP corrompus.
- **[fcrackzip](https://github.com/hyc/fcrackzip)** : outil permettant des attaques par dictionnaire et par force brute contre les mots de passe ZIP ; leur faisabilité dépend de l’espace de recherche des mots de passe.<sup>[[15]](#references)</sup>

La [spécification du format de fichier ZIP](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) fournit des informations détaillées sur la structure et les normes des fichiers ZIP.<sup>[[4]](#references)</sup>

Les fichiers ZIP protégés par un mot de passe de façon traditionnelle laissent généralement visibles les noms de fichiers et leur taille, contrairement aux modes de chiffrement des en-têtes pris en charge par RAR et 7z. Une attaque ZipCrypto à texte clair connu permet de récupérer les **clés de chiffrement internes**, mais pas nécessairement le mot de passe d’origine ; ces clés suffisent à déchiffrer les entrées chiffrées avec le même mot de passe.<sup>[[13]](#references)</sup> L’attaque nécessite de connaître des octets du flux **avant le chiffrement** : pour un membre stocké, il s’agit des octets du fichier d’origine, mais pour un membre DEFLATE, ce sont les octets compressés, ce qui peut nécessiter de reproduire exactement le résultat de la compression.<sup>[[13]](#references)[[14]](#references)</sup> Consultez l’article [Attaque ZIP à texte clair connu](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack) pour une méthode pratique. Pour en savoir plus sur la cryptanalyse, consultez [l’article](https://math.ucr.edu/~mike/zipattacks.pdf) et le [guide pas à pas](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Cette attaque ZipCrypto ne s’applique pas aux entrées ZIP chiffrées avec AES.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Techniques anti-rétro-ingénierie dans les APK à l’aide d’en-têtes ZIP manipulés

Les programmes malveillants modernes qui déposent des fichiers sur Android utilisent des métadonnées ZIP malformées pour faire échouer les outils d’analyse statique (jadx/apktool/unzip), tout en laissant l’APK installable sur l’appareil. Les techniques les plus courantes sont les suivantes :<sup>[[2]](#references)</sup>

- Fausse encryption en définissant le bit 0 du General Purpose Bit Flag (GPBF) ZIP
- Utilisation abusive de champs Extra volumineux ou personnalisés pour perturber les analyseurs
- Collision entre des noms de fichiers et de répertoires pour masquer les véritables artefacts (par exemple, un répertoire nommé `classes.dex/` à côté du véritable fichier `classes.dex`)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Fausse encryption (bit 0 du GPBF défini) sans véritable chiffrement

Symptoms:
- `jadx-gui` échoue avec des erreurs telles que :
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` demande un mot de passe pour les fichiers APK essentiels, alors qu’un APK valide ne peut pas contenir de fichiers `classes*.dex`, `resources.arsc` ou `AndroidManifest.xml` chiffrés :
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Détection avec zipdetails :

```bash
zipdetails -v sample.apk | less
```

Examinez le General Purpose Bit Flag des en-têtes locaux et centraux. Une valeur révélatrice est le bit 0 défini (chiffrement), même pour les entrées essentielles :

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Heuristique : si un APK s’installe et s’exécute sur l’appareil, mais que les entrées principales apparaissent « chiffrées » aux yeux des outils, le GPBF a été altéré.

Corrigez le problème en effaçant le bit 0 du GPBF dans les en-têtes de fichiers locaux (LFH) et les entrées du répertoire central (CD). Correctif minimal pour modifier les octets :

<details>
<summary>Correctif minimal pour effacer le bit GPBF</summary>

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

Seul le bit 0 doit changer : par exemple, `0A09` devient `0A08`, et non `0000`. Ce correctif minimal recherche les signatures d’en-tête dans les octets bruts ; des octets ressemblant à des signatures dans les données des fichiers peuvent donc provoquer de fausses correspondances. Travaillez sur une copie et vérifiez la liste des entrées et les en-têtes obtenus avant d’utiliser le résultat.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Champs Extra volumineux ou personnalisés pour perturber les analyseurs

Les attaquants insèrent des champs Extra surdimensionnés et des ID inhabituels dans les en-têtes afin de piéger les décompilateurs. Dans la nature, vous pouvez rencontrer des marqueurs personnalisés (par exemple, des chaînes comme `JADXBLOCK`) qui y sont intégrés.

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Exemples observés : des ID inconnus comme `0xCAFE` (« Exécutable Java ») ou `0x414A` (« JA: ») contenant de grandes charges utiles.<sup>[[2]](#references)</sup>

Heuristiques DFIR :
- Déclenchez une alerte lorsque les champs Extra sont inhabituellement volumineux dans les entrées principales (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`).
- Considérez comme suspects les ID Extra inconnus dans ces entrées.

Mesure d’atténuation pratique : reconstruire l’archive (par exemple, en recompressant les fichiers extraits) supprime les champs Extra malveillants. Si les outils refusent l’extraction à cause d’un faux chiffrement, effacez d’abord le bit 0 du GPBF comme indiqué ci-dessus, puis recréez l’archive :

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Collisions de noms de fichiers et de répertoires (dissimulation de véritables artefacts)

Un ZIP peut contenir à la fois un fichier `X` et un répertoire `X/`. Certains outils d’extraction et décompilateurs s’y perdent et peuvent superposer le fichier réel à une entrée de répertoire, ou le masquer. Ce phénomène a été observé avec des entrées en collision avec des noms APK essentiels comme `classes.dex`.

Triage et extraction sécurisée :

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Détection programmatique après correction :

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

Pistes de détection pour les équipes de défense :
- Signalez les APK dont les en-têtes locaux indiquent un chiffrement (bit 0 du GPBF = 1), mais qui s’installent et s’exécutent.
- Signalez les champs Extra volumineux ou inconnus dans les entrées principales (recherchez des marqueurs comme `JADXBLOCK`).
- Signalez les collisions de chemins (`X` et `X/`), en particulier pour `AndroidManifest.xml`, `resources.arsc` et `classes*.dex`.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Autres astuces malveillantes avec les ZIP (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Répertoires centraux concaténés (contournement par EOCD multiples)

Lors d’une campagne d’hameçonnage en 2024, les attaquants ont envoyé un seul bloc qui était en réalité **deux fichiers ZIP concaténés**. Chacun avait son propre enregistrement de fin de répertoire central (EOCD) et son propre répertoire central. Différents extracteurs ont analysé différents répertoires (7-Zip a lu le premier, tandis que WinRAR a lu le dernier), permettant aux attaquants de dissimuler des charges utiles que seuls certains outils affichaient ; les scanners qui n’inspectent qu’un seul répertoire peuvent passer à côté de l’autre archive.<sup>[[5]](#references)[[6]](#references)</sup>

**Commandes de triage**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Si plusieurs EOCD apparaissent ou si des avertissements signalent des « données après la charge utile », séparez le bloc et inspectez chaque partie :

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Bombes à chevauchement cité / à entrées chevauchantes (non récursives)

Les bombes ZIP à chevauchement cité construisent un petit **noyau** (un bloc DEFLATE fortement compressé) et le réutilisent dans des entrées chevauchantes. Les variantes à chevauchement complet font pointer plusieurs entrées du répertoire central vers un même en-tête local, tandis que les variantes à chevauchement cité intègrent des en-têtes locaux dans les flux DEFLATE ; la construction publiée atteint un rapport supérieur à 28M:1 sans archives imbriquées.<sup>[[7]](#references)</sup>

**Détection rapide (décalages LFH dupliqués)**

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

**Gestion**
- Effectuez un parcours à blanc : `zipdetails -v file.zip | grep -n "Local Header Offset"`, puis comparez les décalages des en-têtes locaux référencés et les plages de données compressées ; les décalages dupliqués signalent les variantes à chevauchement complet.<sup>[[7]](#references)[[8]](#references)</sup>
- Avant l’extraction, limitez la taille totale décompressée acceptée et le nombre d’entrées à l’aide d’un analyseur ; `zipinfo -t file.zip` indique les totaux, mais n’applique aucune limite de sécurité.<sup>[[8]](#references)</sup>
- Si vous devez extraire les fichiers, faites-le dans un cgroup ou une machine virtuelle avec des limites de CPU et d’espace disque (pour éviter les plantages dus à une décompression sans limites).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Confusion entre l’analyse de l’en-tête local et celle du répertoire central

Des recherches récentes sur les analyseurs différentiels ont montré que les ambiguïtés ZIP restent exploitables dans les chaînes d’outils modernes. L’idée principale est simple : certains logiciels font confiance à l’**en-tête de fichier local (LFH)** , tandis que d’autres font confiance au **répertoire central (CD)** ; ainsi, une même archive peut présenter des noms de fichiers, des chemins, des commentaires, des décalages ou des ensembles d’entrées différents selon l’outil.<sup>[[9]](#references)</sup>

Utilisations offensives pratiques :
- Faire en sorte qu’un filtre de téléversement, une préanalyse antivirus ou un validateur de paquets voie un fichier bénin dans le CD, tandis que l’extracteur respecte un nom ou un chemin LFH différent.
- Exploiter des noms dupliqués, des entrées présentes dans une seule structure ou des métadonnées de chemin Unicode ambiguës (par exemple, le champ supplémentaire Unicode Path d’Info-ZIP `0x7075`) afin que différents analyseurs reconstruisent des arborescences différentes.
- Combiner cela avec une traversée de chemin pour transformer la vue d’une archive « inoffensive » en primitive d’écriture lors de l’extraction. Pour la partie extraction, consultez [Traversée de chemin lors de l’extraction d’archives](../../../generic-hacking/archive-extraction-path-traversal.md).

Triage DFIR :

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

À compléter par :

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Pour l’ingestion de données sensibles du point de vue de la sécurité, rejetez ou isolez les archives dont les noms LFH/CD ne concordent pas, qui contiennent des noms de fichiers dupliqués, plusieurs enregistrements EOCD ou des octets après le dernier EOCD.<sup>[[9]](#references)[[10]](#references)</sup>
- Considérez comme suspectes les archives ZIP utilisant des champs supplémentaires de chemin Unicode inhabituels ou des commentaires incohérents si différents outils ne sont pas d’accord sur l’arborescence extraite.<sup>[[4]](#references)[[9]](#references)</sup>
- Si l’analyse compte davantage que la préservation des octets d’origine, recompressez l’archive à l’aide d’un analyseur strict après l’extraction dans un environnement isolé, puis comparez la liste des fichiers obtenue aux métadonnées d’origine.

Cela concerne aussi d’autres domaines que les écosystèmes de paquets : la même classe d’ambiguïté peut dissimuler des charges utiles aux passerelles de messagerie, aux scanners statiques et aux pipelines d’ingestion personnalisés qui « jettent un œil » au contenu ZIP avant qu’un autre extracteur ne traite l’archive.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Guide de terrain sur l’analyse forensique CTF (blog de Mike, catégorie CTF)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – Partie 1 – Un dropper à plusieurs étapes (APK ZIP anti-rétro-ingénierie)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (script IO::Compress)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [Spécification du format de fichier ZIP (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [La structure flexible des archives ZIP exploitée pour dissimuler des logiciels malveillants sans être détectée (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Des pirates cachent des logiciels malveillants dans une nouvelle attaque par fichier ZIP — répertoires centraux ZIP concaténés](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Une meilleure bombe ZIP (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Comprendre les bombes ZIP : construction de noyau avec chevauchement/chevauchement cité](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [Mon ZIP n’est pas votre ZIP : identifier et exploiter les écarts sémantiques entre les analyseurs ZIP (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Prévenir les attaques par confusion d’analyseur ZIP visant les installateurs de paquets Python](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [Attaques ZIP avec réduction du texte clair connu (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site : mission Web réaliste, niveau 15 (attaque ZIP à texte clair connu)](https://www.hackthissite.org/articles/read/793)
- [13] [Utilisation de bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [Tutoriel bkcrack sur le texte clair connu](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [Dépôt fcrackzip](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
