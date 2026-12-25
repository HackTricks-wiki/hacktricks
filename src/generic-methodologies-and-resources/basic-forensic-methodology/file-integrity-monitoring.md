# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Nadgledanje integriteta datoteka

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Osnovna verzija

Osnovna verzija podrazumeva pravljenje snimka određenih delova sistema kako bi se **uporedio sa budućim stanjem i uočile promene**.

Na primer, možete da izračunate i sačuvate heš svake datoteke u sistemu datoteka kako biste mogli da utvrdite koje su datoteke izmenjene.\
Isto možete da uradite i za kreirane korisničke naloge, pokrenute procese i usluge, kao i sve drugo što ne bi trebalo da se mnogo menja ili uopšte menja.

**Korisna osnovna verzija** obično čuva više od samog sažetka: vredi pratiti i dozvole, vlasnika, grupu, vremenske oznake, inode, odredište simboličke veze, ACL-ove i odabrane proširene atribute.<sup>[[4]](#references)</sup> Iz perspektive potrage za napadačima, ovo pomaže u otkrivanju **neovlašćenih izmena samo dozvola**, **atomske zamene datoteka** i **održavanja pristupa pomoću izmenjenih datoteka usluga/jedinica** , čak i kada heš sadržaja nije prva stvar koja se menja.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Nadgledanje integriteta datoteka

Nadgledanje integriteta datoteka (FIM) je ključna bezbednosna tehnika koja štiti IT okruženja i podatke praćenjem promena u datotekama. Obično obuhvata:<sup>[[1]](#references)[[3]](#references)</sup>

1. **Poređenje sa osnovnom verzijom:** Čuvanje metapodataka i kriptografskih kontrolnih suma (po mogućstvu `SHA-256` ili boljih) za buduća poređenja.
2. **Obaveštenja u realnom vremenu:** Praćenje događaja datotečnog sistema specifičnih za OS da biste znali **koja datoteka je promenjena, kada i, idealno, koji proces/korisnik ju je dirao**.
3. **Povremeno ponovno skeniranje:** Ponovno uspostavljanje pouzdanosti nakon ponovnog pokretanja sistema, propuštenih događaja, prekida rada agenta ili namernih anti-forenzičkih aktivnosti.

U potrazi za pretnjama, FIM je obično korisniji kada je usmeren na **putanje od velike vrednosti** , kao što su:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- `systemd` jedinice, lokacije cron zadataka, SSH materijali, PAM moduli, koreni veb-sajtova
- Lokacije za održavanje pristupa u Windowsu, binarne datoteke usluga, datoteke zakazanih zadataka, fascikle za pokretanje
- Upisivi slojevi kontejnera i tajne/konfiguracija montirane povezivanjem

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Pozadinski sistemi u realnom vremenu i slepe tačke

### Linux

Važan je pozadinski sistem za prikupljanje:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: jednostavni su i uobičajeni, ali ograničenja broja nadgledanja mogu biti dostignuta, a neki granični slučajevi mogu biti propušteni.
- **`auditd` / okvir za reviziju**: bolji izbor kada vam treba podatak o tome **ko je promenio datoteku** (UID za prijavu, ID procesa i naziv procesa).
- **`eBPF` / `kprobes`**: novije opcije koje koriste savremeni FIM sistemi za obogaćivanje događaja i smanjenje dela operativnih poteškoća pri korišćenju običnih `inotify` implementacija.

Nekoliko praktičnih zamki:<sup>[[1]](#references)[[5]](#references)</sup>

- Ako program **zameni** datoteku pomoću `write temp -> rename`, nadgledanje same datoteke možda više neće biti korisno. **Nadgledajte nadređeni direktorijum**, a ne samo datoteku.
- Sakupljači zasnovani na `inotify` mogu da propuste događaje ili da rade lošije sa **ogromnim stablima direktorijuma**, **aktivnostima nad tvrdim vezama** ili nakon što je **nadgledana datoteka izbrisana**.
- Веома велики рекурзивни скупови за надгледање могу неприметно да откажу ако су вредности `fs.inotify.max_user_watches`, `max_user_instances` или `max_queued_events` прениске.
- Код надгледања заснованог на `inotify`, мрежни системи датотека представљају слепу тачку јер се удаљене промене не пријављују.

Пример основне конфигурације и провере помоћу AIDE:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Пример конфигурације `osquery` FIM-а усмерене на путање које нападачи користе за одржавање постојаности:<sup>[[1]](#references)</sup>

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

Ако вам је потребно **приписивање процесу** , а не само промене на нивоу путање, дајте предност телеметрији заснованој на ревизији, као што су `osquery` `process_file_events` или Wazuh режим `whodata`.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: телеметрија системских позива није FIM

На савременом Linux-у, надгледање `openat(2)`, `write(2)` или других улазних тачака системских позива **није исто што и надгледање операције над системом датотека која из њих проистиче**. Доказ концепта **Curing** из 2025. прослеђивао је захтеве за датотеке и мрежу преко `io_uring`, па су производи или политике повезани само са одговарајућим улазним тачкама системских позива за сваку операцију губили телеметрију процеса. У истим тестовима, FIM компонента ограничена на путању и даље је уочавала измене датотека, што показује да је ово **слепа тачка у постављању удице**, а не заобилажење дозвола нити начин да се онемогуће сви FIM механизми.<sup>[[10]](#references)</sup>

При провери сензора, измените исту канарску датотеку на више начина: уобичајеним `write`, преко `mmap` + `msync`, помоћу `truncate`, `sendfile`/`copy_file_range`, атомском заменом и преко `io_uring`. Проверите не само да ли је откривена промена коначног хеша већ и да ли догађај чува податке о одговорном процесу, контејнеру/cgroup-у, путањи видљивој у именском простору, иноду и пару преименовања. Недостајући догађај у реалном времену, праћен неслагањем при периодичном скенирању, треба третирати као **губитак телеметрије**, а не као уобичајену необјашњену промену.<sup>[[10]](#references)[[11]](#references)</sup>

За надгледање засновано на eBPF-у, дајте предност уобичајеним тачкама за спровођење правила у језгру уместо списку сонди на улазним тачкама системских позива. На пример, Tetragon-ова политика приступа датотекама користи `security_file_permission` за покривање уобичајеног У/И-ја, операција `sendfile`, `copy_file_range`, AIO-а и `io_uring`; мапирања меморије покрива засебно помоћу `security_mmap_file`, а промене величине помоћу `security_path_truncate`. То такође показује зашто једна удица ретко обезбеђује потпуну покривеност.<sup>[[11]](#references)</sup>

### Windows

На Windows-у је FIM делотворнији када комбинујете **дневнике промена** са **телеметријом процеса и датотека са високим сигналом**:<sup>[[6]](#references)[[7]](#references)</sup>

- **NTFS USN Journal** обезбеђује трајни дневник промена датотека за сваки волумен.
- **Sysmon Event ID 11** је користан за откривање креирања и преписивања датотека.
- **Sysmon Event ID 2** помаже у откривању **манипулације временским ознакама (timestomping)**.
- **Sysmon Event ID 15** је користан за **именоване алтернативне токове података (ADS)** , као што је `Zone.Identifier` или скривени токови корисног садржаја.

Примери за брзу анализу USN-а:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

За детаљније идеје о антифорензици у вези са **манипулацијом временским ознакама**, **злоупотребом ADS-а** и **неовлашћеним изменама USN-а**, погледајте [Антифорензичке технике](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Контејнери

FIM контејнера често не уочава стварну путању уписа. Код Docker-а `overlay2`, систем датотека контејнера спаја слојеве слике само за читање `lowerdir` са уписивим **горњим слојем** (`upperdir`/`diff`), а уписи у датотеке слике копирају се у тај горњи слој.<sup>[[8]](#references)</sup> Зато:

- Надгледање само путања **унутар** краткотрајног контејнера може пропустити промене након поновног креирања контејнера.
- Често је корисније надгледати **путању на хосту** која представља уписиви слој или релевантни волумен монтиран повезивањем.
- FIM на слојевима слике разликује се од FIM-а на систему датотека покренутог контејнера.

За поређења снимака током истраге погледајте [Анализу измена Docker контејнера и слике](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Белешке о лову усмереном на нападаче

- Пратите **дефиниције услуга** и **планере задатака** једнако пажљиво као и бинарне датотеке. Нападачи често обезбеђују постојаност изменом датотеке јединице, cron уноса или XML-а задатка, уместо крпљењем датотеке `/bin/sshd`.
- Сам хеш садржаја није довољан. Многи упади се најпре испоље као **одступање власника/режима/xattr/ACL-а**.
- Ако сумњате на добро развијен упад, урадите обоје: **FIM у реалном времену** за свеже активности и **поређење са хладном основном линијом** са поузданог медијума.
- Ако нападач има root приступ или извршава код у језгру, сматрајте FIM агента и његову базу података непоузданима. Чувајте евиденције и основне линије на удаљеној локацији или на медијуму само за читање кад год је то могуће.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Алати

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh FIM / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Модул за интегритет датотека Elastic Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Праћење интегритета датотека помоћу osquery-ја](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Праћење Linux-а: пример употребе надгледања интегритета датотека (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Wazuh надгледање интегритета датотека (Syscheck и режим whodata)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [Приручник за AIDE, верзија 0.16.2](https://aide.github.io/doc/)
- [5] [Страница приручника за Linux inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [Драјвер за складиштење OverlayFS](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Напредна подешавања Wazuh FIM-а](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [Rootkit заобилази Linux безбедносне алате помоћу io_uring-а (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Приступ датотекама: покривање синхроних, асинхроних, мапираних и путања скраћивања (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
