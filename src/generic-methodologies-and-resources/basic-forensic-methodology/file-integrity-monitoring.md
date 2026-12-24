# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Lêerintegriteitsmonitering

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Basislyn

’n Basislyn behels dat ’n momentopname van sekere dele van ’n stelsel gemaak word om **dit met ’n toekomstige toestand te vergelyk en veranderinge uit te lig**.

Jy kan byvoorbeeld die hash van elke lêer in die lêerstelsel bereken en stoor om te kan vasstel watter lêers gewysig is.\
Dit kan ook gedoen word met die gebruikersrekeninge wat geskep is, prosesse wat loop, dienste wat loop en enige ander ding wat nie veel, of glad nie, behoort te verander nie.

’n **nuttige basislyn** stoor gewoonlik meer as net ’n kontrolesom: toestemmings, eienaar, groep, tydstempels, inode, teiken van simboliese skakels, ACL’s en uitgesoekte uitgebreide eienskappe is ook die moeite werd om na te spoor.<sup>[[4]](#references)</sup> Vanuit ’n aanvallerjagperspektief, help dit om **peutering wat slegs toestemmings raak**, **atomiese lêervervanging** en **volharding via gewysigde diens-/eenheidlêers** op te spoor, selfs wanneer die inhoudshash nie die eerste ding is wat verander nie.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Lêerintegriteitsmonitering

Lêerintegriteitsmonitering (FIM) is ’n kritieke sekuriteitstegniek wat IT-omgewings en data beskerm deur veranderinge aan lêers na te spoor. Dit kombineer gewoonlik:<sup>[[1]](#references)[[3]](#references)</sup>

1. **Basislynvergelyking:** Stoor metadata en kriptografiese kontrolesomme (verkieslik `SHA-256` of beter) vir toekomstige vergelykings.
2. **Intydse kennisgewings:** Teken in op bedryfstelsel-eie lêergebeurtenisse om te weet **watter lêer verander het, wanneer, en verkieslik watter proses/gebruiker daaraan geraak het**.
3. **Periodieke herskandering:** Herstel vertroue ná herlaaie, gemiste gebeurtenisse, agentonderbrekings of doelbewuste anti-forensiese aktiwiteit.

Vir bedreigingsjag is FIM gewoonlik nuttiger wanneer dit op **hoëwaarde-paaie** fokus, soos:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- `systemd`-eenhede, cron-liggings, SSH-materiaal, PAM-modules, webwortels
- Windows-volhardingsliggings, diensbinêre lêers, geskeduleerde taaklêers, opstartvouers
- Skryfbare houerlae en bind-gemonteerde geheime/konfigurasie

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Intydse agterkante en blindekolle

### Linux

Die versamelingsagterkant maak saak:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: maklik en algemeen, maar waglimiete kan uitgeput word en sommige randgevalle word gemis.
- **`auditd` / ouditraamwerk**: beter wanneer jy moet weet **wie die lêer verander het** (aanmeld-UID, proses-ID en prosesnaam).
- **`eBPF` / `kprobes`**: nuwer opsies wat deur moderne FIM-stapels gebruik word om gebeurtenisse te verryk en van die bedryfsprobleme van gewone `inotify`-ontplooiings te verminder.

Enkele praktiese slaggate:<sup>[[1]](#references)[[5]](#references)</sup>

- As ’n program ’n lêer **vervang** met `write temp -> rename`, kan dit ophou om nuttig te wees om die lêer self dop te hou. **Hou die ouergids dop**, nie net die lêer nie.
- `inotify`-gebaseerde versamelaars kan gebeurtenisse mis of swakker presteer met **enorme gidshiërargieë**, **hardeskakelaktiwiteit**, of nadat ’n **lêer waarop gewag word, uitgevee is**.
- Baie groot rekursiewe dophoustelle kan ongemerk misluk as `fs.inotify.max_user_watches`, `max_user_instances` of `max_queued_events` te laag is.
- Vir `inotify`-gebaseerde monitering is netwerklêerstelsels ’n blinde kol, omdat afgeleë veranderinge nie gerapporteer word nie.

Voorbeeld van ’n basislyn + verifikasie met AIDE:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Voorbeeld van ’n `osquery`-FIM-konfigurasie wat op aanvallers se volhardingspaaie fokus:<sup>[[1]](#references)</sup>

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

As jy **proses-toeskrywing** nodig het eerder as net veranderinge op padvlak, verkies ouditgesteunde telemetrie soos `osquery` `process_file_events` of Wazuh se `whodata`-modus.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: stelseloproeptelemetrie is nie FIM nie

Op moderne Linux is dit **nie gelykstaande aan die monitering van die gevolglike lêerstelselbewerking nie** om `openat(2)`, `write(2)` of ander intreepunte vir stelseloproepe dop te hou. Die **Curing** -bewys-van-konsep uit 2025 het lêer- en netwerkversoeke deur `io_uring` in ’n tou geplaas, sodat produkte of beleide wat net aan die ooreenstemmende stelseloproepinskrywings per bewerking gekoppel was, prosestelemetrie verloor het. In dieselfde toetse het ’n pad-afgebakende FIM-komponent steeds lêerveranderinge waargeneem. Dit wys dat dit ’n **blinde kol weens haakplekplasing** is, nie ’n omseiling van toestemmings of ’n manier om elke FIM-agterkant te verslaan nie.<sup>[[10]](#references)</sup>

Wanneer jy ’n sensor valideer, wysig dieselfde kanarie via verskeie paaie: gewone `write`, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, atomiese vervanging en `io_uring`. Kontroleer nie net of die finale hash-afwyking gevind word nie, maar ook of die gebeurtenis die verantwoordelike proses, houer/cgroup, naamruimte-sigbare pad, inode en hernoemingspaar behou. ’n Ontbrekende intydse gebeurtenis, gevolg deur ’n verskil in die periodieke skandering, moet as **telemetrieverlies** hanteer word, nie as ’n gewone, onverklaarde verandering nie.<sup>[[10]](#references)[[11]](#references)</sup>

Vir eBPF-gebaseerde monitering, verkies algemene afdwingingspunte in die kern bo ’n lys van peilings by intreepunte vir stelseloproepe. Tetragon se lêertoegangsbeleid gebruik byvoorbeeld `security_file_permission` om gewone I/O, `sendfile`, `copy_file_range`, AIO en `io_uring` te dek; dit dek geheuekarterings afsonderlik met `security_mmap_file` en grootteveranderings met `security_path_truncate`. Dit illustreer ook waarom een haak selde volledige dekking bied.<sup>[[11]](#references)</sup>

### Windows

Op Windows is FIM sterker wanneer jy **veranderingsjoernale** met **proses-/lêertelemetrie met ’n hoë seinwaarde** kombineer:<sup>[[6]](#references)[[7]](#references)</sup>

- **NTFS USN Journal** bied ’n volgehoue logboek per volume van lêerveranderinge.
- **Sysmon Event ID 11** is nuttig vir lêerskepping/-oorwriting.
- **Sysmon Event ID 2** help om **tydstempelmanipulasie** op te spoor.
- **Sysmon Event ID 15** is nuttig vir **benoemde alternatiewe datastrome (ADS)** , soos `Zone.Identifier` of versteekte loonvragstrome.

Vinnige USN-triagevoorbeelde:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

Vir meer gevorderde anti-forensiese idees oor **tydstempelmanipulasie**, **misbruik van ADS** en **USN-peutery**, kyk na [Anti-Forensic Techniques](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Houers

Container-FIM mis dikwels die werklike skryfpad. Met Docker `overlay2` kombineer die container-lêerstelsel leesalleenbeeldlae `lowerdir` met ’n skryfbare **boonste laag** (`upperdir`/`diff`), en skryfaksies na beeldlêers word na daardie boonste laag gekopieer.<sup>[[8]](#references)</sup> Daarom:

- Monitering van slegs paaie **binne** ’n kortstondige container kan veranderinge miskyk nadat die container herskep is.
- Monitering van die **gasheerpad** wat die skryfbare laag of die betrokke bind-gemonteerde volume onderlê, is dikwels nuttiger.
- FIM op beeldlae verskil van FIM op die lêerstelsel van die container wat loop.

Vir momentopnamevergelykings tydens ’n ondersoek, sien [Ontleding van Docker-container- en beeldwysigings](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Aantekeninge vir aanvallersgerigte jag

- Volg **diensdefinisies** en **taakskeduleerders** net so noukeurig soos binêre lêers. Aanvallers verkry dikwels volharding deur ’n eenheidlêer, cron-inskrywing of taak-XML te wysig eerder as om `/bin/sshd` reg te maak.
- ’n Inhoudshutsmerk alleen is onvoldoende. Baie inbrake word aanvanklik sigbaar as **afwykings in eienaar/modus/xattr/ACL**.
- As jy ’n gesofistikeerde inbraak vermoed, doen albei: **intydse FIM** vir vars aktiwiteit en ’n **vergelyking met ’n vanlyn basislyn** vanaf betroubare media.
- As die aanvaller wortel- of kernuitvoering het, beskou die FIM-agent en sy databasis as onbetroubaar. Stoor logs en basislyne waar moontlik afgeleë of op leesalleenmedia.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Gereedskap

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh-lêerintegriteitsmonitering / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Elastic Auditbeat-lêerintegriteitsmodule](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Lêerintegriteitsmonitering met osquery](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Linux naspoor: ’n Gebruiksgeval vir lêerintegriteitsmonitering (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Wazuh-lêerintegriteitsmonitering (Syscheck- en whodata-modus)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [AIDE-handleiding weergawe 0.16.2](https://aide.github.io/doc/)
- [5] [inotify(7) Linux-handleidingbladsy](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [OverlayFS-bergingdrywer](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Gevorderde Wazuh-FIM-instellings](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [io_uring-rootkit omseil Linux-sekuriteitnutsgoed (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Lêernaamtoegang: dekking van sinchroniese, asinchroniese, gekarteerde en afkappingspaaie (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
