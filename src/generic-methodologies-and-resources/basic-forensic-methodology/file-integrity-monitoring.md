# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Ufuatiliaji wa Uadilifu wa Faili

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Msingi wa Marejeo

Msingi wa marejeo huhusisha kunasa hali ya sehemu fulani za mfumo ili **kuilinganisha na hali ya baadaye na kubaini mabadiliko**.

Kwa mfano, unaweza kukokotoa na kuhifadhi heshi ya kila faili kwenye mfumo wa faili ili kujua ni faili zipi zilizorekebishwa.\
Hili pia linaweza kufanywa kwa akaunti za watumiaji zilizoundwa, michakato inayoendeshwa, huduma zinazoendeshwa na kitu kingine chochote ambacho hakipaswi kubadilika sana au kabisa.

**Msingi wa marejeo wenye manufaa** kwa kawaida huhifadhi zaidi ya muhtasari wa kriptografia pekee: ruhusa, mmiliki, kikundi, mihuri ya muda, inode, lengwa la kiungo cha ishara, ACL na sifa teule zilizopanuliwa pia zinafaa kufuatiliwa.<sup>[[4]](#references)</sup> Kwa mtazamo wa kutafuta washambuliaji, hili husaidia kubaini **udanganyifu wa ruhusa pekee**, **ubadilishaji wa faili kwa atomiki** na **kuweka njia ya kudumu kupitia faili za huduma/unit zilizorekebishwa** , hata wakati heshi ya maudhui si jambo la kwanza kubadilika.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Ufuatiliaji wa Uadilifu wa Faili

Ufuatiliaji wa Uadilifu wa Faili (FIM) ni mbinu muhimu ya usalama inayolinda mazingira na data za TEHAMA kwa kufuatilia mabadiliko katika faili. Kwa kawaida hujumuisha:<sup>[[1]](#references)[[3]](#references)</sup>

1. **Kulinganisha na msingi wa marejeo:** Hifadhi metadata na jumla hakiki za kriptografia (pendelea `SHA-256` au toleo bora zaidi) kwa ajili ya ulinganisho wa baadaye.
2. **Arifa za wakati halisi:** Jiandikishe kupokea matukio ya faili asilia ya OS ili kujua **ni faili gani iliyobadilika, lini, na ikiwezekana ni mchakato/mtumiaji gani aliyeigusa**.
3. **Kuchanganua upya mara kwa mara:** Jenga upya uhakika baada ya kuwasha upya, kupotea kwa matukio, hitilafu za wakala au shughuli za makusudi za kufuta ushahidi.

Kwa ajili ya kutafuta vitisho, FIM kwa kawaida huwa na manufaa zaidi inapolenga **njia zenye thamani kubwa** kama vile:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- Vipengee vya `systemd`, maeneo ya cron, nyenzo za SSH, moduli za PAM, mizizi ya wavuti
- Maeneo ya Windows ya kudumisha uwepo, programu za huduma, faili za kazi zilizopangwa, folda za uanzishaji
- Tabaka za kontena zinazoweza kuandikwa na siri/usanidi zilizopachikwa kwa kuunganisha

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Mifumo ya Ukusanyaji wa Wakati Halisi na Maeneo Yasiyoonekana

### Linux

Mfumo wa ukusanyaji ni muhimu:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: rahisi na ya kawaida, lakini vikomo vya ufuatiliaji vinaweza kufikiwa na baadhi ya hali maalum hukosekana.
- **`auditd` / mfumo wa ukaguzi**: bora zaidi unapohitaji kujua **nani aliyebadilisha faili** (UID ya kuingia, kitambulisho cha mchakato na jina la mchakato).
- **`eBPF` / `kprobes`**: chaguo mpya zaidi zinazotumiwa na mifumo ya kisasa ya FIM ili kuongeza maelezo kwenye matukio na kupunguza baadhi ya changamoto za kiutendaji za usanidi wa kawaida wa `inotify`.

Baadhi ya mambo ya kuzingatia kiutendaji:<sup>[[1]](#references)[[5]](#references)</sup>

- Programu **ikibadilisha** faili na `write temp -> rename`, huenda isiwe na manufaa tena kufuatilia faili yenyewe. **Fuatilia saraka mama**, si faili pekee.
- Wakusanyaji wanaotumia `inotify` wanaweza kukosa matukio au kufanya kazi vibaya kwenye **miti mikubwa ya saraka**, **shughuli za viungo vigumu** au baada ya **faili inayofuatiliwa kufutwa**.
- Seti kubwa sana za ufuatiliaji zinazojirudia zinaweza kushindwa bila taarifa ikiwa `fs.inotify.max_user_watches`, `max_user_instances`, au `max_queued_events` zimewekwa chini sana.
- Kwa ufuatiliaji unaotegemea `inotify`, mifumo ya faili ya mtandao ni eneo lisiloonekana kwa sababu mabadiliko ya mbali hayaripotiwi.

Mfano wa usanidi msingi + uthibitishaji kwa kutumia AIDE:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Mfano wa usanidi wa `osquery` FIM unaolenga njia za kudumu za mshambulizi:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

Ikiwa unahitaji **uhusishaji na mchakato** badala ya mabadiliko ya kiwango cha njia pekee, pendelea data ya ufuatiliaji inayoungwa mkono na ukaguzi, kama vile `osquery` `process_file_events` au hali ya Wazuh `whodata`.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: data ya ufuatiliaji wa syscall si FIM

Kwenye Linux za kisasa, kufuatilia `openat(2)`, `write(2)`, au sehemu nyingine za kuingilia syscall **sio sawa na kufuatilia operesheni ya mfumo wa faili inayotokana nayo**. Dhana ya uthibitisho ya **Curing** ya 2025 ilipanga foleni za maombi ya faili na mtandao kupitia `io_uring`; kwa hivyo, bidhaa au sera zilizounganishwa na sehemu husika za kuingilia syscall kwa kila operesheni pekee zilipoteza data ya ufuatiliaji wa mchakato. Katika majaribio hayo hayo, kipengele cha FIM kilichohusishwa na njia bado kiliona marekebisho ya faili, ikionyesha kwamba hili ni **pengo katika eneo la ndoano**, si kukwepa ruhusa au njia ya kushinda kila mfumo wa FIM.<sup>[[10]](#references)</sup>

Unapothibitisha kihisi, rekebisha faili ya majaribio hiyo hiyo kupitia njia kadhaa: `write` ya kawaida, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, uingizwaji wa atomiki, na `io_uring`. Thibitisha si tu kwamba mabadiliko ya hash ya mwisho yamegunduliwa, bali pia kama tukio linahifadhi mchakato uliohusika, kontena/cgroup, njia inayoonekana katika namespace, inode, na jozi ya kubadilisha jina. Tukio la wakati halisi kukosekana na kisha kutolingana kwa uchanganuzi wa mara kwa mara lazima kuchukuliwe kama **upotevu wa data ya ufuatiliaji**, si mabadiliko ya kawaida yasiyoelezeka.<sup>[[10]](#references)[[11]](#references)</sup>

Kwa ufuatiliaji unaotegemea eBPF, pendelea sehemu za kawaida za utekelezaji wa sera katika kernel badala ya orodha ya uchunguzi wa sehemu za kuingilia syscall. Kwa mfano, sera ya ufikiaji wa faili ya Tetragon hutumia `security_file_permission` kufuatilia I/O ya kawaida, `sendfile`, `copy_file_range`, AIO, na `io_uring`; pia hufuatilia uchoraji wa ramani za kumbukumbu kivyake kwa `security_mmap_file` na mabadiliko ya ukubwa kwa `security_path_truncate`. Hili pia linaonyesha kwa nini ndoano moja mara chache hutoa ufunikaji kamili.<sup>[[11]](#references)</sup>

### Windows

Kwenye Windows, FIM huwa na nguvu zaidi unapochanganya **majarida ya mabadiliko** na **data ya ufuatiliaji wa mchakato/faili yenye ishara thabiti**:<sup>[[6]](#references)[[7]](#references)</sup>

- **Jalada la NTFS USN** hutoa kumbukumbu endelevu ya mabadiliko ya faili kwa kila ujazo.
- **Tukio la 11 la Sysmon** ni muhimu kwa uundaji/ubatilishaji wa faili.
- **Tukio la 2 la Sysmon** husaidia kugundua **udanganyifu wa mihuri ya muda**.
- **Tukio la 15 la Sysmon** ni muhimu kwa **mitiririko mbadala ya data yenye majina (ADS)** kama vile `Zone.Identifier` au mitiririko ya malipo iliyofichwa.

Mifano ya uchunguzi wa haraka wa USN:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

Kwa mawazo ya kina zaidi ya kupinga uchunguzi wa kidijitali kuhusu **udanganyifu wa mihuri ya muda**, **matumizi mabaya ya ADS**, na **kuchezea USN**, angalia [Mbinu za Kupinga Uchunguzi wa Kidijitali](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Kontena

Ufuatiliaji wa uadilifu wa faili za kontena mara nyingi hukosa njia halisi ya uandishi. Kwa Docker `overlay2`, mfumo wa faili wa kontena huchanganya tabaka za picha za kusoma tu za `lowerdir` na **tabaka la juu** linaloweza kuandikwa (`upperdir`/`diff`), na uandishi kwenye faili za picha hunakiliwa hadi kwenye tabaka hilo la juu.<sup>[[8]](#references)</sup> Kwa hivyo:

- Kufuatilia njia zilizo **ndani** tu ya kontena linalodumu kwa muda mfupi kunaweza kukosa mabadiliko baada ya kontena kuundwa upya.
- Kufuatilia **njia ya seva pangishi** inayohifadhi tabaka linaloweza kuandikwa au ujazo husika uliounganishwa mara nyingi hufaa zaidi.
- Ufuatiliaji wa uadilifu wa faili kwenye tabaka za picha ni tofauti na ufuatiliaji huo kwenye mfumo wa faili wa kontena linaloendeshwa.

Kwa ulinganishaji wa picha wakati wa uchunguzi, angalia [Uchambuzi wa marekebisho ya kontena na picha za Docker](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Vidokezo vya Uwindaji kwa Mtazamo wa Mshambuliaji

- Fuatilia **ufafanuzi wa huduma** na **vipanga ratiba za kazi** kwa umakini sawa na faili za mfumo zinazotekelezeka. Mara nyingi washambuliaji hujipatia udumifu kwa kurekebisha faili ya kitengo, ingizo la cron, au XML ya kazi badala ya kubandika `/bin/sshd`.
- Hashi ya maudhui pekee haitoshi. Uingiliaji mwingi huanza kujidhihirisha kupitia **mabadiliko ya mmiliki/njia za ruhusa/xattr/ACL**.
- Ikiwa unashuku uvamizi wa muda mrefu, fanya yote mawili: **ufuatiliaji wa uadilifu wa faili wa wakati halisi** kwa shughuli mpya na **ulinganishaji wa msingi wa nje ya mtandao** kutoka kwenye midia inayoaminika.
- Ikiwa mshambuliaji ana ufikiaji wa root au utekelezaji wa kernel, ichukulie programu ya ufuatiliaji wa uadilifu wa faili na hifadhidata yake kuwa zisizoaminika. Hifadhi kumbukumbu na misingi kwenye seva za mbali au midia ya kusoma tu inapowezekana.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Zana

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh Ufuatiliaji wa Uadilifu wa Faili / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Moduli ya Uadilifu wa Faili ya Elastic Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Ufuatiliaji wa Uadilifu wa Faili kwa kutumia osquery](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Kufuatilia Linux: Kesi ya matumizi ya ufuatiliaji wa uadilifu wa faili (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Ufuatiliaji wa Uadilifu wa Faili wa Wazuh (Syscheck na hali ya whodata)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [Mwongozo wa AIDE Toleo la 0.16.2](https://aide.github.io/doc/)
- [5] [Ukurasa wa mwongozo wa Linux wa inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [Kiendeshi cha hifadhi cha OverlayFS](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Mipangilio ya kina ya Wazuh FIM](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [Rootkit ya io_uring inakwepa zana za usalama za Linux (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Ufikiaji wa jina la faili: kushughulikia njia za ulinganifu, zisizolingana, zilizopangwa kwenye kumbukumbu na za kufupisha (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
