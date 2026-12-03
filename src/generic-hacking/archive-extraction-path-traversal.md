# <span class="translation-source-anchor" id="archive-extraction-path-traversal-zip-slip"></span>Argiefonttrekkingspad-traversering ("Zip-Slip")

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Oorsig

Baie argiefformate (ZIP, RAR, TAR, 7-ZIP, ens.) laat elke inskrywing toe om sy eie **interne pad** te hê. Wanneer ’n onttrekkingshulpmiddel daardie pad blindelings eerbiedig, sal ’n vervaardigde lêernaam wat `..` of ’n **absolute pad** bevat (bv. `C:\Windows\System32\`) buite die gids wat die gebruiker gekies het, geskryf word.  
Hierdie kwesbaarheidsklas staan algemeen bekend as *Zip-Slip* of **argiefonttrekkingspad-traversering**.<sup>[[6]](#references)</sup>

Die gevolge wissel van die oorskryf van arbitrêre lêers tot die direkte verkryging van **afstandkode-uitvoering (RCE)** deur ’n loonvrag in ’n **outomatiese uitvoer** -ligging, soos die Windows-*Opstart* -gids, te plaas.

## <span class="translation-source-anchor" id="root-cause"></span>Grondoorsaak

1. Die aanvaller skep ’n argief waarin een of meer lêerkopskrifte die volgende bevat:
   * Relatiewe traverseringsreekse (`..\..\..\Users\\victim\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\payload.exe`)
   * Absolute paaie (`C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\payload.exe`)
   * Of vervaardigde **simboliese skakels** wat buite die teikengids uitkom (algemeen in ZIP/TAR op *nix*). 
2. Die slagoffer onttrek die argief met ’n kwesbare hulpmiddel wat die ingebedde pad vertrou (of simboliese skakels volg) in plaas daarvan om dit te ontsmet of onttrekking tot binne die gekose gids te beperk.
3. Die lêer word in die aanvallerbeheerde ligging geskryf en word uitgevoer/gelaai wanneer die stelsel of gebruiker daardie pad volgende keer aktiveer.

### <span class="translation-source-anchor" id="net-pathcombine--ziparchive-traversal"></span>.NET `Path.Combine` + `ZipArchive`-traversering

’n Algemene .NET-antipatroon is om die beoogde bestemming met **gebruikerbeheerde** `ZipArchiveEntry.FullName` te kombineer en te onttrek sonder padnormalisering:<sup>[[4]](#references)[[8]](#references)</sup>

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

- As `entry.FullName` met `..\\` begin, vind traversering plaas; as dit ’n **absolute pad** is, word die linkerkantse komponent heeltemal weggegooi, wat ’n **arbitrêre lêerskrywing** tydens onttrekking moontlik maak.
- Bewys-van-konsep-argief om na ’n naburige `app`-gids te skryf wat deur ’n geskeduleerde skandeerder gemonitor word:

```python
import zipfile
with zipfile.ZipFile("slip.zip", "w") as z:
    z.writestr("../app/0xdf.txt", "ABCD")
```

As daardie ZIP in die gemonitorde inkassie geplaas word, lei dit tot `C:\samples\app\0xdf.txt`, wat traversering buite `C:\samples\queue\` bewys en verdere aanvalsmiddele moontlik maak (bv. DLL-kaping).

### <span class="translation-source-anchor" id="user-controlled-extraction-root"></span>Gebruikerbeheerde onttrekkingswortel

Toets ook die **gids wat aan die onttrekkingsprogram deurgegee word**, nie net die argief se lede se name nie. ’n Toepassing kan daardie gids aflei van ’n titel, projeknaam of ander versoekveld. ’n Waarde soos `../../../../app/module` kan die onttrekkingswortel buite die oplaai-area plaas voordat die onttrekkingsprogram enige lede verwerk. In so ’n geval kan selfs ’n argief wat slegs die veilige basisnaam `api.py` bevat, toepassingskode oorskryf.<sup>[[14]](#references)[[15]](#references)</sup>

```python
# Vulnerable pattern: the ZIP entries themselves need no ../ components.
extract_root = os.path.join(site_root, "public", "files", user_title)
archive.extractall(extract_root)
```

Dit is ’n afsonderlike inperkingsgrens van die klassieke Zip-Slip. Valideer sowel die opgeloste onttrekkingswortel as elke opgeloste ledepad. ’n Wortelkontrole kan padkomponente in plaas van ’n stringvoorvoegsel gebruik:<sup>[[14]](#references)</sup>

```python
base = Path(site_root, "public", "files").resolve()
dest = (base / user_title).resolve()
if not dest.is_relative_to(base):
    raise ValueError("extraction root escapes its base")
```

Vir ’n veilige toets, laai ’n geldige argief op wat een kanarie-lêer bevat, en plaas deurkruisingsreekse in elke veld wat die onttrekkingsgids kan kies. Monitor sowel die bedoelde gids as ’n weggooibare pad buite die gids. As die bestemming ’n ingevoerde module kan bereik, kan dit tot kode-uitvoering lei wanneer werkers herlaai; ’n HTTP 500-fout of verbindingsterugstelling tydens daardie herlaai bewys nie dat die skryfaksie misluk het nie.<sup>[[14]](#references)[[15]](#references)</sup> Sien ook die breër [metodologie vir lêeroplaaie](../pentesting-web/file-upload/).

## <span class="translation-source-anchor" id="advanced-archive-breakout-primitives"></span>Gevorderde primitiewe vir argiefontsnapping

Beskou onttrekking as ’n reeks lêerstelselveranderings, nie as onafhanklike lêernaamkontroles nie. ’n Inskrywing wat veilig is wanneer dit ontleed word, kan onveilig word nadat ’n vorige lid ’n skakel geskep of vervang het; dieselfde probleem kom voor wanneer ’n onttrekker ’n gids as veilig kas en die tipe daarvan later verander.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="link-pivots-and-entry-collisions"></span>Skakelpivoterings en inskrywingsbotsings

* **Skryfaksie deur simboliese skakel**: skep `pivot -> /tmp`, en onttrek dan ’n gewone lid as `pivot/PWNED.txt`. As die onttrekker die eerste lid volg wanneer dit die tweede materialiseer, ontsnap die skryfaksie sonder `..` in die tweede naam.
* **Gidskas-/TOCTOU-botsing**: voeg die gids `d/sub/` by, vervang `d/sub` met ’n simboliese skakel na `/tmp`, en voeg dan `d/sub/PWNED.txt` by. Dit teiken onttrekkers wat die gids een keer valideer of kas en dit nie weer kontroleer voor die finale skryfaksie nie.
* **Hardeskakellesing/-oorwriting**: TAR en RAR kan hardeskakels voorstel. ’n Hardeskakel na ’n bestaande gasheerlêer kan die inhoud daarvan blootstel as ’n latere komponent die onttrekte naam beskikbaar stel; ’n botsende gewone inskrywing kan eerder die gekoppelde inode oorskryf. Dit word beperk deur reëls vir dieselfde lêerstelsel en die bedryfstelsel se toestemmings vir hardeskakels.
* **Bestaande of kruisargief-pivot**: probeer weer met ’n nie-leë bestemming. Een argief kan ’n skakel plaas en ’n latere onttrekking kan daardeur skryf, selfs al slaag elke argief ’n staatlose kontrole van opskrifname.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="filesystem-equivalence-collisions"></span>Botsings weens lêerstelselekwiwalensie

Vergelyk name volgens die semantiek van die lêerstelsel wat dit sal ontvang. Nuttige differensiële gevalle sluit in `LINK` teenoor `link` op lêerstelsels wat nie hooflettergevoelig is nie, NFC- teenoor NFD-Unicode-spellings, name wat volgens versoenbaarheid ekwivalent is, soos `ﬁle` teenoor `file`, en duplikaatlede wat ’n pad van gids na simboliese skakel verander, asook agterste skuinsstrepe wat slegs op Windows as skeiers vertolk word. Toets ook name met ADS op NTFS. Hierdie gevalle kan veroorsaak dat die valideerder twee paaie sien terwyl die lêerstelsel een oplos.<sup>[[5]](#references)[[11]](#references)</sup>

’n Kompakte korpus behoort dus geordende kombinasies te toets van **gids → simboliese skakel → kind**, **simboliese skakel → botsende gewone lêer**, **hardeskakel → botsende gewone lêer**, gemengde `/` en `\`, absolute/gewortelde name en saamgeperste omhulsels soos `.tar.gz`. Voer dit slegs in ’n weggooibare VM/houer uit en monitor sowel die bestemming as die bedoelde kanariepad buite die bestemming.<sup>[[11]](#references)</sup>

ZIP-spesifieke strukturele dubbelsinnigheid kan veroorsaak dat ’n voorafskandering en die werklike onttrekker verskillende inskrywingsname of bome waarneem. Sien [Verwarring tussen plaaslike kop- en sentrale gidsontleders](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md#local-header-vs-central-directory-parser-confusion) eerder as om die uitvoer van slegs een ZIP-biblioteek te vertrou.

## <span class="translation-source-anchor" id="real-world-example--winrar--712-cve-2025-8088"></span>Werklike voorbeeld – WinRAR ≤ 7.12 (CVE-2025-8088)

WinRAR vir Windows en sy Windows RAR-/UnRAR-komponente het versuim om lêername tydens onttrekking te valideer. Die kwesbaarheid het NTFS-alternatiewe datastrome (ADS) gebruik om die gekose onttrekkingspad te omseil en lêers na onbedoelde liggings te skryf.<sup>[[5]](#references)</sup>
’n Kwaadwillige RAR-argief wat ’n inskrywing soos die volgende bevat:

```text
..\..\..\Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.lnk
```

sou buite die **geselekteerde uitvoergids** en binne die gebruiker se *Opstart* -lêergids beland. ESET het waargeneem dat kwaadwillige LNK-lêers daar uitgepak en tydens gebruikersaanmelding uitgevoer is, wat volharding en ’n roete na RCE gebied het.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="crafting-a-poc-archive-linuxmac"></span>Skep van ’n PoC-argief (Linux/Mac)

Omdat CVE-2025-8088 ’n deurkruispad in ’n ADS-naam gebruik, moet jy ’n doelgemaakte generator gebruik om die RAR te skep. Toets die uitpak daarvan daarna slegs in ’n geïsoleerde laboratorium met ’n kwesbare WinRAR-bouweergawe.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="observed-exploitation-in-the-wild"></span>Waargenome uitbuiting in die natuur

ESET het berig oor RomCom- (Storm-0978/UNC2596-) uitvissingveldtogte wat RAR-argiewe aangeheg het wat CVE-2025-8088 misbruik het om pasgemaakte agterdeure te ontplooi en lospryswarebedrywighede te fasiliteer.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="newer-cases-20242026"></span>Nuwer gevalle (2024–2026)

### <span class="translation-source-anchor" id="7-zip-zip-symlink-traversal--rce-cve-2025-11001--zdi-25-949"></span>7-Zip ZIP-simboliese skakel-deurkruising → RCE (CVE-2025-11001 / ZDI-25-949)
* **Fout**: ZIP-inskrywings wat **simboliese skakels** is, is tydens uitpak gevolg, wat aanvallers toegelaat het om uit die bestemmingslêergids te ontsnap en arbitrêre paaie te oorskryf. Die gebruiker hoef slegs die argief *oop te maak/uit te pak* .<sup>[[1]](#references)</sup>
* **Geaffekteer**: 7-Zip-bouweergawes voor **25.00**. Die fout in die verwerking van simboliese skakels is in **25.00** (Julie 2025) en latere weergawes reggestel.<sup>[[1]](#references)[[10]](#references)</sup>
* **Impakroete**: Oorskryf `Start Menu/Programs/Startup` of liggings waarvandaan dienste uitgevoer word → kode loop tydens die volgende aanmelding of wanneer die diens herbegin word.
* **Vinnige toetsopstelling vir simboliese skakelhantering (Linux)**:
  ```bash
  mkdir -p /tmp/archive-slip-test /tmp/archive-slip-outside
  ln -s /tmp/archive-slip-outside /tmp/archive-slip-test/evil
  cd /tmp/archive-slip-test
  zip -y exploit.zip evil   # -y preserves symlinks
  7z x exploit.zip -o/tmp/archive-slip-target
  ```
  Hierdie argief bevat ’n simboliese skakelinskrywing wat na buite die uitpaklêergids wys; gebruik ’n weggooibare teiken en maak seker dat die uitpakprogram dit nie volg nie. ’n Toets wat deur ’n skakel heen skryf, vereis ook ’n gewone lêerinskrywing onder die simboliese skakel.

### <span class="translation-source-anchor" id="go-mholtarchiver-unarchive-symlink-collision-cve-2025-3445"></span>Go mholt/archiver `Unarchive()`-botsing van simboliese skakels (CVE-2025-3445)
* **Fout**: `archiver.Unarchive()` kan ’n ZIP-simboliese skakel uitpak en dit dan volg wanneer ’n latere gewone lid dieselfde naam het, wat ’n skryfbewerking wat skynbaar binne die wortel is, in ’n skryfbewerking buite die wortel omskep.<sup>[[2]](#references)</sup>
* **Geaffekteer**: `github.com/mholt/archiver` ≤ 3.5.1 (die projek is nou afgekeur).<sup>[[2]](#references)</sup>
* **Regstelling**: Skakel oor na `mholt/archives` ≥ 0.1.0, of verwerp skakels en bepaal elke bestemmingspad onmiddellik voor dit oopgemaak word weer.<sup>[[2]](#references)</sup>
* **Minimale botsingsgenerator** (roep dan `archiver.Unarchive("exploit.zip", "/tmp/safe")` aan):<sup>[[2]](#references)</sup>
  ```python
  import zipfile

  with zipfile.ZipFile("exploit.zip", "w") as z:
      link = zipfile.ZipInfo("./x")
      link.create_system = 3
      link.external_attr = 0o120777 << 16
      z.writestr(link, "../../../tmp/PWNED")
      z.writestr("./x", b"owned\n")
  ```

### <span class="translation-source-anchor" id="cpython-filtered-tar-extraction-bypass-cve-2026-11940"></span>Omseiling van CPython se gefiltreerde TAR-uitpak (CVE-2026-11940)

Selfs `tarfile.extractall(filter="data")` en `filter="tar"` het al kwesbaarhede gehad waar die volgorde van skakels die filter omseil. In hierdie geval het ’n hardeskakel verwys na ’n simboliese skakel wat op ’n dieper pad geargiveer is; die terugvaluitpak het die relatiewe simboliese skakel by daardie dieper ligging gevalideer, maar dit by die hardeskakel se vlakker ligging herskep, waar dieselfde relatiewe teiken na buite ontsnap het. Dit is ’n nuttige algemene toets: laat die validering en die materialisering verskil oor die basislêergids of die finale lid se tipe.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="node-tar-hardlink-target-escape-through-a-symlink-chain-ghsa-83g3-92jg-28cx"></span>Node `tar`-ontsnapping via ’n hardeskielteiken deur ’n ketting van simboliese skakels (GHSA-83g3-92jg-28cx)

Die Node.js-pakket `tar` se `tar.extract()` het ’n hardeskakel aanvaar waarvan die teiken volgens die pad se teks binne die wortel gelyk het, maar wat deur twee vroeëre simboliese skakels buite die uitpakwortel opgelos is. Die aanval werk met die verstekuitpakopsies: kontroles van die bestemmingsouer het die hardeskakel se naam binne die wortel gedek, terwyl die hardeskielteiken aan die lêerstelsel deurgegee is sonder om die volledige skakelketting op te los om te bepaal of dit binne die wortel val. `tar` ≤ 7.5.7 is geaffekteer; 7.5.8 stel die probleem reg.<sup>[[13]](#references)</sup>

Die belangrike toetsopstelling is die **geordende verwantskap** tussen lede, nie hierdie letterlike name nie:<sup>[[13]](#references)</sup>

```text
a/b/c/up     -> ../..                          (symlink)
a/b/escape   -> c/up/../..                     (symlink)
exfil        => a/b/escape/<path-from-parent>  (hardlink)
```

As die uitpak slaag, bly `exfil` sigbaar binne die uitvoerboom, maar deel dit ’n inode met die gekose lêer buite die boom; om dit te lees, lek daardie lêer, en om daarin te skryf, wysig die oorspronklike. Hierdie omseiling wys waarom dit onvoldoende is om net die finale padnaam na te gaan, absolute voorvoegsels te verwyder of `..` in die hardlinksopskrif te blokkeer: valideer skakelteikens nadat al die voorheen uitgepakte lêerstelseltoestand toegepas is.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="detection-tips"></span>Wenke vir opsporing

* **Statiese inspeksie** – Lys beide lidname en skakelteikens. Merk `../`, `..\\`, absolute/gewortelde paaie, simboliese skakels, hardeskakels, spesiale lêers, duplikaatname, tipeveranderings en botsings tussen ekwivalente hoofletter-/Unicode-weergawes. Behou die volgorde van inskrywings tydens hersiening, want die uitbuiting kan van vroeëre lede afhang.<sup>[[11]](#references)</sup>

  ```bash
  bsdtar -tvf suspect.tar       # ordered TAR members, types and link targets
  7z l -slt suspect.7z          # technical metadata, one field per line
  zipinfo -v suspect.zip        # ZIP central-directory metadata and offsets
  ```

* **Kanonisering** – Maak seker dat die opgeloste ouergids plus die finale basisnaam binne die opgeloste bestemming bly (vergelyk padkomponente, nie ’n rou stringvoorvoegsel nie). Kontroleer dit weer ná elke voorafgaande lid; ’n eenmalige `realpath(join(dest, name))`-toets is kwesbaar vir skakelvervanging en kan misluk vir ’n blaar wat nog nie geskep is nie.<sup>[[3]](#references)[[11]](#references)</sup>
* **Uitpak in ’n sandkassie** – Pak uit na ’n nuwe, weggooibare gids met ’n uitpakprogram wat pad-/simbolieseskakelkontroles uitvoer (byvoorbeeld bsdtar se verstek veilige kontroles of 7-Zip ≥ 25.00), en verifieer dan dat die resulterende boom geen skakels na buite bevat nie. Isolasie moet keer dat ’n reeds geaktiveerde ontsnapping gasheerpaadjies bereik.<sup>[[1]](#references)[[9]](#references)</sup>
* **Latere leesaksies is belangrik** – ’n Simboliese skakel of hardeskakel wat agterbly, kan ’n primitief vir die lees van arbitrêre lêers word wanneer ’n voorskouprogram, CDN, lêerblaaier of pakketpyplyn later die uitgepakte naam oopmaak of bedien, selfs al het die uitpak self geen lêer buite die bestemming geskep nie.<sup>[[11]](#references)</sup>
* **Eindpuntmonitering** – Stel waarskuwings op vir nuwe uitvoerbare lêers wat kort nadat ’n argief deur WinRAR/7-Zip/ens. oopgemaak is, na `Startup`/`Run`/`cron`-liggings geskryf word.

## <span class="translation-source-anchor" id="mitigation--hardening"></span>Versagting en verharding

1. **Dateer die uitpakprogram op** – WinRAR 7.13+, 7-Zip 25.00+ en Node `tar` 7.5.8+ bevat regstellings vir die aangehaalde probleme met paaie/simboliese skakels/skakelteikens.<sup>[[1]](#references)[[5]](#references)[[13]](#references)</sup>
2. Pak argiewe indien moontlik uit met “**Moenie paaie uitpak nie**” / “**Ignoreer paaie**”. Verwerp simboliese skakels, hardeskakels, toestelle en FIFO’s vir onbetroubare invoer, tensy die toepassing dit uitdruklik nodig het.<sup>[[9]](#references)[[11]](#references)</sup>
3. Pak uit na ’n **nuwe, leë gids**. Moenie onbetroubare lede saamvoeg in ’n boom met paaie wat ’n aanvaller kan vervang nie, en moenie ’n gids hergebruik wat deur ’n vroeëre argief voorberei is nie.<sup>[[11]](#references)</sup>
4. Laat op Unix die voorregte verval en isoleer die bestemming in ’n **chroot-/monteerruimtenaamruimte**; gebruik op Windows **AppContainer** of ’n sandkassie. ’n Skandering ná uitpak is op sy eie onvoldoende, want ’n ontsnapte skryfbewerking vind plaas voordat die skandering begin.<sup>[[11]](#references)</sup>
5. Pas in pasgemaakte kode die teikenbedryfstelsel se skeidingsteken-, hoofletter- en Unicodereëls toe, en valideer beide die lid en die skakelteiken. Los die bestemming op en maak dit oop sonder om skakels te volg; moenie ’n inperkingskontrole skei van ’n latere skep-/vervangbewerking nie. Die valideerder moet presies dieselfde basis- en skakelemulasiesemantiek as die skryfpad gebruik.<sup>[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="additional-affected--historical-cases"></span>Bykomende geraakte/historiese gevalle

* 2018 – Snyk se omvangryke *Zip-Slip* -sekuriteitsadvies, wat baie Java-/Go-/JS-biblioteke raak.<sup>[[6]](#references)</sup>
* 2025 – HashiCorp `go-slug` (CVE-2025-0377): TAR-uitpakpadtraversering in slugs (reggestel in v0.16.3).<sup>[[7]](#references)</sup>
* Enige pasgemaakte onttrekkingslogika wat kopstringe valideer, maar nie skakelteikens en die finale lêerstelselpad wat vir elke skryfbewerking gebruik word nie.<sup>[[11]](#references)[[12]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Trend Micro ZDI-25-949 – 7-Zip-simboliese skakel ZIP-deurloop (CVE-2025-11001)](https://www.zerodayinitiative.com/advisories/ZDI-25-949/)
- [2] [JFrog-navorsing – mholt/archiver Zip-Slip (CVE-2025-3445)](https://research.jfrog.com/vulnerabilities/archiver-zip-slip/)
- [3] [Meziantou – Voorkom Zip Slip in .NET](https://www.meziantou.net/prevent-zip-slip-in-dotnet.htm)
- [4] [0xdf – HTB Bruno ZipSlip → DLL-kapingketting](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [5] [ESET Research – Werk WinRAR-nutsgoed nou by: RomCom en ander buit nuldagkwesbaarheid uit (CVE-2025-8088)](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [6] [Snyk – Openbare bekendmaking van ’n kritieke kwesbaarheid vir arbitrêre lêeroorskrywing: Zip Slip](https://snyk.io/blog/zip-slip-vulnerability/)
- [7] [HashiCorp – HCSEC-2025-01: go-slug kwesbaar vir Zip Slip-aanval (CVE-2025-0377)](https://discuss.hashicorp.com/t/hcsec-2025-01-hashicorp-go-slug-vulnerable-to-zip-slip-attack/72719)
- [8] [Microsoft Learn – Path.Combine-metode](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine?view=net-7.0)
- [9] [libarchive – bsdtar-vlae vir veilige onttrekking](https://github.com/libarchive/libarchive/blob/master/tar/bsdtar.c)
- [10] [NHS England Digital – Bewys-van-konsep-uitbuiting vir CVE-2025-11001 in 7-Zip aangemeld](https://digital.nhs.uk/cyber-alerts/2025/cc-4719)
- [11] [Joshua Rogers – Pret met zip-slips, tar-slips, simboliese skakels, harde skakels, botsings en meer](https://joshua.hu/tarslip-zipslip-symlink-hardlink-generator)
- [12] [Python Security Announce – CVE-2026-11940-omseiling van tarfile-onttrekkingsfilter](https://mail.python.org/archives/list/security-announce@python.org/thread/LD6QIISNQFQYOIEPJNEUIPV7S3V76FZH/)
- [13] [GitHub Security Advisory – node-tar-hardeskakelteiken ontsnap via simboliese skakelketting](https://github.com/isaacs/node-tar/security/advisories/GHSA-83g3-92jg-28cx)
- [14] [Rhino Security Labs CVE PoC – SCORM-onttrekkingswortel wat deur gebruiker beheer word](https://raw.githubusercontent.com/RhinoSecurityLabs/CVEs/master/CVE-2026-39405/README.md)
- [15] [Rhino Security Labs – Veelvuldige kwesbaarhede in Frappe LMS wat tot afgeleë kode-uitvoering lei](https://rhinosecuritylabs.com/research/multiple-vulnerabilities-in-frappe-lms-leading-to-remote-code-execution/)
{{#include ../banners/hacktricks-training.md}}
