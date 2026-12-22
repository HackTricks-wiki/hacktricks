# <span class="translation-source-anchor" id="cgroup-namespace"></span>Nafasi ya majina ya cgroup

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

Nafasi ya majina ya cgroup haichukui nafasi ya cgroups wala yenyewe haitekelezi vikomo vya rasilimali. Badala yake, hubadilisha **jinsi daraja la cgroup linavyoonekana** kwa mchakato. Kwa maneno mengine, hufanya taarifa za njia za cgroup zinazoonekana kuwa za kimtandao, ili mzigo wa kazi uone mwonekano unaohusu kontena badala ya daraja lote la seva pangishi.

Hiki hasa ni kipengele cha kuboresha mwonekano na kupunguza taarifa. Husaidia kufanya mazingira yaonekane yamejitosheleza na kufichua machache kuhusu mpangilio wa cgroup wa seva pangishi. Huenda hilo likaonekana si jambo kubwa, lakini bado lina umuhimu kwa sababu mwonekano usio wa lazima wa muundo wa seva pangishi unaweza kusaidia upelelezi na kurahisisha misururu ya unyonyaji wa udhaifu inayotegemea mazingira.

## <span class="translation-source-anchor" id="operation"></span>Uendeshaji

Bila nafasi ya faragha ya majina ya cgroup, mchakato unaweza kuona njia za cgroup zinazohusiana na seva pangishi ambazo hufichua sehemu kubwa zaidi ya daraja la mashine kuliko inavyohitajika. Kwa nafasi ya faragha ya majina ya cgroup, `/proc/self/cgroup` na uchunguzi mwingine unaohusiana hujikita zaidi katika mwonekano wa kontena lenyewe. Hili husaidia hasa katika mifumo ya kisasa ya uendeshaji inayotaka mzigo wa kazi uone mazingira safi zaidi, yanayofichua machache kuhusu seva pangishi.

Uwekaji huu katika mazingira ya mtandao huathiri pia `/proc/<pid>/mountinfo`, si `/proc/<pid>/cgroup` pekee. Unaposoma mchakato mwingine ukiwa na mtazamo tofauti wa nafasi ya majina ya cgroup, njia zilizo nje ya mzizi wa nafasi yako huonyeshwa kwa vipengele vya `../` mwanzoni. Hiki ni kiashiria muhimu kwamba unatazama juu ya mti mdogo uliokabidhiwa kwako. Jambo muhimu la kuzingatia katika maabara na uchunguzi baada ya kupata ufikiaji ni kwamba nafasi ya majina ya cgroup iliyoundwa hivi karibuni mara nyingi huhitaji **kuweka upya cgroupfs kutoka ndani ya nafasi hiyo ya majina** kabla ya `mountinfo` kuonyesha mzizi mpya vizuri. La sivyo, bado unaweza kuona mzizi wa mfumo wa kupachika kama `/..`, kumaanisha kwamba mfumo wa kupachika uliorithiwa bado unaonyesha mwonekano wenye mzizi wa kizazi cha juu, ingawa nafasi ya majina yenyewe tayari imebadilika.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Jaribio la maabara

Unaweza kukagua nafasi ya majina ya cgroup kwa kutumia:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

Iwapo ungependa `mountinfo` ionyeshe kwa uwazi zaidi mzizi mpya wa nafasi ya majina ya cgroup, weka upya mfumo wa faili wa cgroup kutoka ndani ya nafasi hiyo mpya ya majina kisha ulinganishe tena:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Na ulinganishe tabia ya mfumo wakati wa utekelezaji kwa kutumia:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

Mabadiliko haya yanahusu zaidi kile ambacho mchakato unaweza kuona, si kama utekelezaji wa cgroup upo au la.

## <span class="translation-source-anchor" id="security-impact"></span>Athari kwa Usalama

Nafasi ya majina ya cgroup inaeleweka vyema zaidi kama **tabaka la kuimarisha usalama wa mwonekano**. Yenyewe haiwezi kuzuia kutoroka iwapo kontena lina vipachiko vya cgroup vinavyoweza kuandikwa, uwezo mpana, au mazingira hatari ya cgroup v1. Hata hivyo, iwapo nafasi ya majina ya cgroup ya seva pangishi imeshirikiwa, mchakato hujifunza zaidi kuhusu mpangilio wa mfumo na huenda ukaweza kuoanisha kwa urahisi zaidi njia za cgroup zinazohusiana na seva pangishi na uchunguzi mwingine.

Kwenye **cgroup v2**, nafasi ya majina huanza kuwa muhimu zaidi kwa kiasi fulani kwa sababu kanuni za ugawaji ni kali zaidi. Ikiwa safu ya cgroup imewekwa kwa `nsdelegate`, kernel hushughulikia nafasi za majina za cgroup kama mipaka ya ugawaji: faili za udhibiti za vikundi vya mababu zinapaswa kubaki nje ya ufikiaji wa anayekabidhiwa, na uandishi kwenye mzizi wa nafasi ya majina huzuiwa kwa faili salama kwa ugawaji kama vile `cgroup.procs`, `cgroup.threads`, na `cgroup.subtree_control`.<sup>[[2]](#references)</sup> Hata hivyo, hili halifanyi nafasi ya majina yenyewe kuwa njia ya kutoroka, lakini hubadilisha kile ambacho mzigo wa kazi ulioathiriwa unaweza kuchunguza na mahali unapoweza kuunda vikundi vidogo vya cgroup kwa usalama.

Kwa hiyo, ingawa nafasi hii ya majina kwa kawaida si mhusika mkuu katika maandishi kuhusu kutoroka kwenye kontena, bado huchangia katika lengo pana la kupunguza uvujaji wa taarifa za seva pangishi na kuweka mipaka kwa ugawaji wa cgroup.

## <span class="translation-source-anchor" id="abuse"></span>Matumizi Mabaya

Faida ya moja kwa moja ya kuitumia vibaya ni hasa upelelezi. Ikiwa nafasi ya majina ya cgroup ya seva pangishi imeshirikiwa, linganisha njia zinazoonekana na utafute maelezo ya safu yanayofichua seva pangishi:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Ikiwa pia kuna njia za cgroup zinazoweza kuandikwa, tumia mwonekano huo pamoja na kutafuta violesura hatari vya zamani:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

Nafasi ya majina yenyewe mara chache hutoa njia ya kutoroka papo hapo, lakini mara nyingi hurahisisha kuchora ramani ya mazingira kabla ya kujaribu mbinu za matumizi mabaya zinazotegemea cgroup.

Ukaguzi wa haraka wa hali halisi ya runtime pia husaidia kuweka kipaumbele kwa njia ya shambulio. Docker huonyesha `--cgroupns=host|private`, ilhali Podman hutumia `host`, `private`, `container:<id>`, na `ns:<path>`. Hasa kwa Podman, chaguomsingi kwa kawaida ni **`host` kwenye cgroup v1** na **`private` kwenye cgroup v2**; kwa hiyo, kutambua tu toleo la cgroup tayari hukuambia ni usanidi upi wa nafasi ya majina unaowezekana zaidi kabla hata hujakagua usanidi mzima wa OCI.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Upelelezi wa Kisasa wa v2: Je, Hii Ni Mti Mdogo Uliokabidhiwa?

Kwenye seva pangishi za kisasa, swali la kuvutia mara nyingi si `release_agent`, bali ni kama mchakato wa sasa uko ndani ya mti mdogo uliokabidhiwa wa **cgroup v2** wenye mwonekano au ruhusa za kuandika za kutosha kuunda vikundi vilivyopachikwa:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Tafsiri muhimu:

- `cgroup2fs` humaanisha uko kwenye safu iliyounganishwa ya v2, kwa hiyo minyororo ya kawaida ya `release_agent` ya v1 pekee haipaswi kuwa dhana yako ya kwanza.
- `cgroup.controllers` huonyesha vidhibiti vinavyopatikana kutoka kwa mzazi na hivyo ni vidhibiti vipi ambavyo mti mdogo wa sasa unaweza kusambaza kwa vikundi vya watoto.
- `cgroup.subtree_control` huonyesha vidhibiti ambavyo kwa kweli vimewashwa kwa vizazi.
- `cgroup.events` huonyesha `populated=0/1`, jambo linalofaa kufuatilia ikiwa mti mdogo umekuwa tupu, lakini **sio** mbinu ya kutekeleza msimbo kwenye seva pangishi kama v1 `release_agent`.

Ikiwa tayari una ruhusa za kutosha kukagua nafasi ya majina ya mchakato mwingine moja kwa moja, linganisha mitazamo kwa kutumia:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Vielezi vya Uhamishaji vya cgroup v2 Vilivyorithiwa

Kielezi cha faili cha **`cgroup.procs` kinachoweza kuandikwa, kilichofunguliwa na mchakato wenye ruhusa za juu zaidi** kinaweza kuhifadhi mamlaka yake ya kuhamisha hata baada ya kubadilika kwa vitambulisho vya ruhusa; kuunda nafasi binafsi ya majina ya cgroup hakufuti kielezi hicho. Kagua hili pale msimamizi anapoingia kwenye nafasi ya majina inayodhibitiwa na mshambulizi kwa `nsenter --join-cgroup` na kuendesha programu humo: tofauti na `nsenter -C`, `--join-cgroup` pia huhamisha mchakato mpya hadi kwenye cgroup ya lengo. Kwenye matoleo ya util-linux ambayo hayajapachikwa viraka, kielezi hicho kilichofunguliwa kwa ruhusa za juu kinaweza kubaki kinapatikana baada ya kushusha ruhusa na kutekeleza programu lengwa. Kernel hukagua uhamishaji kwa kutumia vitambulisho vya ruhusa vya aliyefungua vilivyohifadhiwa pamoja na kielezi hicho, si UID ya sasa ya mwandishi tu.<sup>[[3]](#references)[[4]](#references)</sup>

Kutoka kwenye programu iliyotekelezwa, kwanza tafuta faili-deskritipa iliyorithiwa, kisha jaribu kwa **PID ya muda inayoweza kutupwa inayoonekana katika nafasi ya majina ya PID ya mwandishi**. Andika kwenye faili-deskritipa iliyopo; kufungua upya `/proc/self/fd/N` au njia ya cgroup kutatumia vitambulisho vya sasa na kunaweza kushindwa hata kama faili-deskritipa iliyorithiwa inafanya kazi.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Ikiwa lengo liko nje ya nafasi ya sasa ya majina ya PID, mchakato wa upande wa seva pangishi lazima upokee faili-deskritipa (kwa mfano kupitia `SCM_RIGHTS`) na utoe PID inayoonekana kwa seva pangishi. Uhamishaji uliofanikiwa unaweza kuweka mchakato wa seva pangishi chini ya vidhibiti vya rasilimali au vya kusimamisha vya cgroup lengwa; hii **siyo** utekelezaji wa msimbo wa seva pangishi wala upandishaji wa haki za ufikiaji unaojitegemea. Hili linahitaji opereta mwenye haki za juu aendeshe programu saidizi inayovujisha faili-deskritipa.<sup>[[3]](#references)</sup>

Kwa `nsdelegate`, cgroup v2 hukataa uhamishaji unaovuka mpaka wa nafasi ya majina ya cgroup kutoka ndani ya nafasi hiyo; uelekezaji upya kupitia upande wa seva pangishi unahitajika ili kufanikisha athari ya kuvuka mpaka iliyoonyeshwa.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Mfano Kamili: Nafasi ya Majina ya cgroup Inayotumiwa Pamoja + cgroup v1 Inayoweza Kuandikika

Nafasi ya majina ya cgroup pekee kwa kawaida haitoshi kutoroka. Upandishaji wa vitendo hutokea wakati njia za cgroup zinazofichua seva pangishi zinaunganishwa na violesura vya cgroup v1 vinavyoweza kuandikika:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Ikiwa faili hizo zinafikiwa na zinaweza kuandikika, nenda mara moja kwenye mtiririko kamili wa unyonyaji wa `release_agent` kutoka [cgroups.md](../cgroups.md). Athari yake ni utekelezaji wa msimbo wa seva pangishi kutoka ndani ya kontena.

Bila violesura vya cgroup vinavyoweza kuandikika, athari kwa kawaida huwa na ukomo wa upelelezi.

## <span class="translation-source-anchor" id="checks"></span>Ukaguzi

Lengo la amri hizi ni kubaini kama mchakato una mwonekano wa faragha wa nafasi ya majina ya cgroup au unajifunza zaidi kuhusu mpangilio wa seva pangishi kuliko unavyohitaji.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Mambo ya kuzingatia hapa:

- Ikiwa kitambulisho cha nafasi ya majina kinalingana na mchakato wa seva pangishi unaoujali, huenda nafasi ya majina ya cgroup inatumiwa pamoja.
- Njia zinazofichua seva pangishi katika `/proc/self/cgroup` au maingizo ya `mountinfo` yenye mizizi katika saraka za juu ni muhimu kwa upelelezi hata kama haziwezi kunyonywa moja kwa moja.
- Ikiwa `cgroup2fs` inatumika, zingatia ugawaji wa mamlaka, vidhibiti vinavyoonekana na miti midogo inayoweza kuandikika badala ya kudhani kwamba mbinu za zamani za v1 bado zipo.
- Ikiwa vipachiko vya cgroup pia vinaweza kuandikika, suala la mwonekano huwa muhimu zaidi.

Nafasi ya majina ya cgroup inapaswa kuchukuliwa kama safu ya kuimarisha faragha ya mwonekano, badala ya kuwa njia kuu ya kuzuia kutoroka. Kufichua muundo wa cgroup wa seva pangishi bila sababu huongeza thamani ya upelelezi kwa mshambuliaji.



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [cgroup_namespaces(7) — Ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Kikundi cha Udhibiti v2 — Nyaraka za Kernel ya Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup huvujisha mamlaka ya kuhamisha cgroup ya root](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: funga faili-deskritipa ya cgroup.procs baada ya kujiunga ili kuzuia kuvuja kwa mamlaka](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
