# <span class="translation-source-anchor" id="cgroup-namespace"></span>cgroup-naamruimte

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Oorsig

Die cgroup-naamruimte vervang nie cgroups nie en dwing nie self hulpbronlimiete af nie. In plaas daarvan verander dit **hoe die cgroup-hiërargie vertoon word** aan die proses. Met ander woorde, dit virtualiseer die sigbare cgroup-pad-inligting sodat die werklas ’n aansig sien wat tot die houer beperk is, eerder as die volledige gasheerhiërargie.

Dit is hoofsaaklik ’n kenmerk vir sigbaarheid en inligtingsbeperking. Dit help om die omgewing selfstandig te laat lyk en verklap minder oor die gasheer se cgroup-uitleg. Dit klink dalk na ’n klein ding, maar dit maak steeds saak, want onnodige insig in die gasheer se struktuur kan verkenning vergemaklik en omgewingsafhanklike uitbuitingskettings vereenvoudig.

## <span class="translation-source-anchor" id="operation"></span>Bewerking

Sonder ’n private cgroup-naamruimte kan ’n proses cgroup-paaie relatief tot die gasheer sien, wat meer van die masjien se hiërargie blootlê as wat nuttig is. Met ’n private cgroup-naamruimte word `/proc/self/cgroup` en verwante waarnemings meer beperk tot die houer se eie aansig. Dit is veral nuttig in moderne looptydstapels wat wil hê dat die werklas ’n skoner omgewing moet sien wat minder oor die gasheer verklap.

Die virtualisering raak ook `/proc/<pid>/mountinfo`, nie net `/proc/<pid>/cgroup` nie. Wanneer jy ’n ander proses vanuit ’n ander cgroup-naamruimteperspektief lees, word paaie buite jou naamruimte se wortel met vooraanstaande `../`-komponente vertoon. Dit is ’n handige leidraad dat jy bo jou gedelegeerde subboom kyk. ’n Nuttige nuanse vir laboratoriums en ná-uitbuiting is dat ’n nuutgeskepte cgroup-naamruimte dikwels ’n **hermontering van cgroupfs vanuit daardie naamruimte** nodig het voordat `mountinfo` die nuwe wortel duidelik weerspieël. Anders kan jy steeds ’n monteringswortel soos `/..` sien, wat beteken dat die oorgeërfde montering steeds ’n aansig vanaf ’n voorouerwortel blootlê, al het die naamruimte self reeds verander.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Laboratorium

Jy kan ’n cgroup-naamruimte soos volg ondersoek:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

As jy wil hê dat `mountinfo` die nuwe cgroup-naamruimtewortel duideliker moet wys, hermonteer die cgroup-lêerstelsel vanuit die nuwe naamruimte en vergelyk weer:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

En vergelyk die looptydgedrag met:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

Die verandering gaan hoofsaaklik oor wat die proses kan sien, nie oor of cgroup-afdwinging bestaan nie.

## <span class="translation-source-anchor" id="security-impact"></span>Sekuriteitsimpak

Die cgroup-naamruimte word die beste verstaan as ’n **laag wat sigbaarheid verhard**. Op sy eie sal dit nie ’n uitbreek keer as die houer skryfbare cgroup-monterings, ruim vermoëns of ’n gevaarlike cgroup v1-omgewing het nie. As die gasheer se cgroup-naamruimte egter gedeel word, kom die proses meer te wete oor hoe die stelsel georganiseer is en kan dit makliker vind om cgroup-paaie relatief tot die gasheer met ander waarnemings in verband te bring.

Op **cgroup v2** begin die naamruimte ’n bietjie belangriker word omdat die delegeringsreëls strenger is. As die hiërargie met `nsdelegate` gemonteer is, behandel die kern cgroup-naamruimtes as delegeringsgrense: beheerleer van voorouers behoort buite die gedelegeerde se bereik te bly, en skryfbewerkings by die naamruimte se wortel word beperk tot lêers wat veilig gedelegeer kan word, soos `cgroup.procs`, `cgroup.threads` en `cgroup.subtree_control`.<sup>[[2]](#references)</sup> Dit maak die naamruimte op sigself steeds nie ’n ontsnappingsmeganisme nie, maar dit verander wat ’n gekompromitteerde werklading kan inspekteer en waar dit veilig sub-cgroups kan skep.

Hoewel hierdie naamruimte dus gewoonlik nie die hoofrol speel in verslae oor ontsnapping uit houers nie, dra dit steeds by tot die breër doel om inligtinglekkasie vanaf die gasheer te beperk en cgroup-delegering aan bande te lê.

## <span class="translation-source-anchor" id="abuse"></span>Misbruik

Die onmiddellike misbruikwaarde lê hoofsaaklik in verkenning. As die gasheer se cgroup-naamruimte gedeel word, vergelyk die sigbare paaie en soek na besonderhede oor die hiërargie wat die gasheer kan verklap:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

As skryfbare cgroup-paaie ook blootgestel word, kombineer dié sigbaarheid met ’n soektog na gevaarlike ouer koppelvlakke:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

Die naamruimte self bied selde onmiddellike ontsnapping, maar maak dit dikwels makliker om die omgewing in kaart te bring voordat cgroup-gebaseerde misbruiktegnieke getoets word.

’n Vinnige toets van die werklike looptydomgewing help ook om die aanvalspad te prioritiseer. Docker bied `--cgroupns=host|private`, terwyl Podman `host`, `private`, `container:<id>` en `ns:<path>` ondersteun. Op Podman spesifiek is die verstek gewoonlik **`host` op cgroup v1** en **`private` op cgroup v2**, dus vertel bloot die cgroup-weergawe reeds watter naamruimtekonfigurasie waarskynlik is, nog voordat jy die volledige OCI-konfigurasie inspekteer.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Moderne v2-verkenning: Is dit ’n gedelegeerde subboom?

Op moderne gashere is die interessante vraag dikwels nie `release_agent` nie, maar of die huidige proses binne ’n gedelegeerde **cgroup v2** -subboom sit met genoeg sigbaarheid of skryftoegang om geneste groepe te skep:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Nuttige interpretasie:

- `cgroup2fs` beteken dat jy in die verenigde v2-hiërargie is, dus behoort klassieke v1-alleen-`release_agent`-kettings nie meer jou eerste vermoede te wees nie.
- `cgroup.controllers` wys watter beheerders vanaf die ouer beskikbaar is en dus waarna die huidige subboom moontlik na kindgroepe kan vertak.
- `cgroup.subtree_control` wys watter beheerders werklik vir afstammelinge geaktiveer is.
- `cgroup.events` stel `populated=0/1` bloot, wat handig is om te sien of ’n subboom leeg geraak het, maar dit is **nie** ’n primitief vir kode-uitvoering op die gasheer soos v1 `release_agent` nie.

As jy reeds genoeg voorregte het om ’n ander proses se naamruimte direk te inspekteer, vergelyk die aansigte met:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Oorgeërfde cgroup v2-migrasiebeskrywers

’n **Skryfbare `cgroup.procs`-lêerbeskrywer wat deur ’n proses met meer voorregte oopgemaak is** , kan sy migrasiebevoegdheid behou nadat die geloofsbriewe verander; die skep van ’n private cgroup-naamruimte herroep nie daardie beskrywer nie. Gaan dit na wanneer ’n administrateur ’n aanvallerbeheerde naamruimte binnegaan met `nsenter --join-cgroup` en daar ’n program uitvoer: anders as `nsenter -C`, verskuif `--join-cgroup` die nuwe proses ook na die teiken se cgroup. Op ongepleisterde util-linux kan daardie beskrywer, wat met verhoogde voorregte oopgemaak is, steeds beskikbaar wees nadat die voorregte verlaag en die teikenprogram uitgevoer is. Die kern kontroleer migrasie met behulp van die opener se geloofsbriewe wat saam met daardie beskrywer gestoor is, nie bloot die skrywer se huidige UID nie.<sup>[[3]](#references)[[4]](#references)</sup>

Soek eers vanuit die uitgevoerde program na ’n geërfde lêerbeskrywer, en toets dan teen ’n **weggooibare PID wat in die skrywer se PID-naamruimte sigbaar is**. Skryf na die bestaande lêerbeskrywer; as jy `/proc/self/fd/N` of die cgroup-pad heropen, sal dit die huidige geloofsbriewe gebruik en kan dit misluk, selfs wanneer die geërfde lêerbeskrywer werk.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

As die teiken buite die huidige PID-naamruimte is, moet ’n proses aan die gasheerkant die lêerbeskrywer ontvang (byvoorbeeld via `SCM_RIGHTS`) en ’n PID verskaf wat op die gasheer sigbaar is. ’n Suksesvolle migrasie kan ’n gasheerproses onder die hulpbron- of vriesbeheer van die bestemmings-cgroup plaas; dit is **nie** kode-uitvoering op die gasheer of ’n outonome voorregeskalasie nie. Dit vereis dat ’n bevoorregte operateur ’n helper aanroep wat die lêerbeskrywer uitlek.<sup>[[3]](#references)</sup>

Met `nsdelegate` verwerp cgroup v2 migrasie oor die cgroup-naamruimtegrens vanuit daardie naamruimte; die aflosproses aan die gasheerkant is nodig vir die gedemonstreerde effek oor die grens heen.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Volledige voorbeeld: gedeelde cgroup-naamruimte + skryfbare cgroup v1

Die cgroup-naamruimte alleen is gewoonlik nie genoeg om te ontsnap nie. Die praktiese eskalasie vind plaas wanneer cgroup-paaie wat die gasheer blootlê, met skryfbare cgroup v1-koppelvlakke gekombineer word:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

As daardie lêers bereikbaar en skryfbaar is, skakel onmiddellik oor na die volledige `release_agent`-uitbuitingsvloei vanaf [cgroups.md](../cgroups.md). Die uitwerking is kode-uitvoering op die gasheer vanuit die houer.

Sonder skryfbare cgroup-koppelvlakke is die uitwerking gewoonlik tot verkenning beperk.

## <span class="translation-source-anchor" id="checks"></span>Kontroles

Die doel van hierdie opdragte is om vas te stel of die proses ’n private aansig van die cgroup-naamruimte het, of meer oor die gasheerhiërargie te wete kom as wat dit werklik nodig het.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Wat hier interessant is:

- As die naamruimte-identifiseerder ooreenstem met dié van ’n gasheerproses waarin jy belangstel, is die cgroup-naamruimte dalk gedeel.
- Paaie in `/proc/self/cgroup` wat die gasheer blootlê, of inskrywings in `mountinfo` wat vanaf ’n voorouerwortel begin, is nuttig vir verkenning, selfs wanneer hulle nie direk uitbuitbaar is nie.
- As `cgroup2fs` gebruik word, moet jy op delegering, sigbare beheerders en skryfbare subbome fokus, eerder as om aan te neem dat ou v1-primitiewe steeds bestaan.
- As cgroup-monterings ook skryfbaar is, word die sigbaarheidskwessie baie belangriker.

Die cgroup-naamruimte moet as ’n laag vir sigbaarheidsverharding beskou word, eerder as ’n primêre meganisme om ontsnapping te voorkom. Die onnodige blootstelling van cgroup-strukture op die gasheer bied die aanvaller bykomende verkenningswaarde.



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [cgroup_namespaces(7) — Linux-handleidingbladsy](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Beheergroep v2 — Linux-kerneldokumentasie](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup lek die magtiging om wortel-cgroups te migreer](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: maak cgroup.procs-lêerbeskrywer toe ná aansluiting om magtigingslekkasie te voorkom](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
