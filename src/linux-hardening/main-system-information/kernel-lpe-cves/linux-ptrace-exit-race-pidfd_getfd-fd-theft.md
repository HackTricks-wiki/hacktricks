# <span class="translation-source-anchor" id="linux-ptrace-exit-race-pidfd_getfd-fd-theft"></span>Mbio za kutoka za Linux ptrace `pidfd_getfd()` na wizi wa FD

{{#include ../../../banners/hacktricks-training.md}}

**Muundo wa kuinua haki katika kernel ya Linux** unaofaa ni kutumia **hitilafu ya uidhinishaji wa ptrace** kuiba **file descriptor** kutoka kwa mchakato wenye haki za juu.

Katika uchunguzi kifani wa Qualys `__ptrace_may_access()` (CVE-2026-46333), mshambuliaji hushindana na **mchakato wenye haki za juu unaomaliza kazi au unaoacha haki zake** na hutumia `pidfd_getfd()` kunakili FD katika mchakato wa mshambuliaji.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="core-idea"></span>Wazo kuu

`pidfd_getfd()` hunakili file descriptor kutoka kwa mchakato mwingine, lakini kwanza hukagua ruhusa za aina ya ptrace dhidi ya mchakato lengwa.<sup>[[3]](#references)</sup> Ikiwa uidhinishaji huo utatolewa kimakosa wakati wa **kipindi cha kuvunjwa kwa mchakato**, mshambuliaji asiye na haki za juu anaweza kunakili:

- FD za **faili nyeti** ambazo tayari zimefunguliwa na programu saidizi yenye haki za juu
- FD za **njia za IPC zilizoidhinishwa** ambazo tayari zimeidhinishwa kama root

Hili hugeuza hitilafu ya uidhinishaji upande wa kernel kuwa uwezo wa vitendo sana katika userspace.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-the-primitive-is-dangerous"></span>Kwa nini uwezo huu ni hatari

Shambulio hili **halihitaji** hitilafu katika programu saidizi yenye haki za juu yenyewe. Programu hiyo inahitaji tu kushikilia kwa muda kitu chenye thamani:

- `/etc/shadow`
- `/etc/ssh/*_key`
- muunganisho wa D-Bus / systemd wenye haki za juu
- siri nyingine yoyote iliyofunguliwa tayari au njia ya mawasiliano iliyoidhinishwa

Baada ya kunakiliwa katika mchakato wa mshambuliaji, nakala hiyo hurejelea maelezo yale yale ya faili iliyofunguliwa. Kwa hiyo, usomaji au maombi ya IPC yanayofuata hutumia FD ambayo tayari imefunguliwa badala ya kufungua upya njia asili ya faili au kuanzisha mchakato mpya wa uthibitishaji.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exploitation-pattern"></span>Muundo wa utekelezaji wa shambulio

1. Tambua **binary ya setuid / setgid / file-capability** au **daemon ya root** inayofungua faili nyeti au kudumisha miunganisho muhimu ya IPC.<sup>[[2]](#references)</sup>
2. Pata uhusiano unaotimiza ukaguzi husika wa sera ya ptrace kwa njia inayolengwa (kwa mfano, kuwa **mchakato mzazi** wa mchakato mtoto wenye haki za juu ulioanzishwa chini ya mipangilio ya YAMA inayoruhusu hilo).<sup>[[2]](#references)[[4]](#references)</sup>
3. Shindana na mchakato huo wakati **unamaliza kazi**, **unaacha haki zake**, au unaingia kwa namna nyingine katika hali ambayo ufikiaji wa ptrace ulipaswa kutopatikana tena.<sup>[[2]](#references)</sup>
4. Tumia `pidfd_open()` + `pidfd_getfd()` kunakili FD lengwa wakati wa kipindi kifupi cha uidhinishaji.<sup>[[2]](#references)[[3]](#references)[[5]](#references)</sup>
5. Tumia tena FD iliyoibiwa kutoka katika mazingira yasiyo na haki za juu.<sup>[[2]](#references)</sup>
   - `read()` siri kutoka kwa file descriptor yenye haki za juu
   - tuma maombi kupitia njia ya IPC iliyoidhinishwa iliyoibiwa ili kupata **vitendo vinavyotekelezwa upande wa root**

Muundo wa msingi wa uwezo huu.<sup>[[1]](#references)[[3]](#references)[[5]](#references)</sup>

```c
int p = pidfd_open(victim_pid, 0);
int stolen = pidfd_getfd(p, victim_fd, 0);
/* use stolen with read()/write()/sendmsg()/ioctl() depending on target */
```

## <span class="translation-source-anchor" id="malengo-ya-vitendo-ya-kukagua"></span><span class="translation-source-anchor" id="practical-targets-to-audit"></span>Malengo ya kiutendaji ya kukagua

Zipe kipaumbele programu tekelezi na daemoni ambazo, hata kwa muda mfupi, hufanya mojawapo ya yafuatayo:<sup>[[1]](#references)[[2]](#references)</sup>

- hufungua faili zinazoweza kufunguliwa na root pekee kabla ya kukamilisha mabadiliko ya ruhusa
- huunganisha kwenye **system bus** na kudumisha njia ya mawasiliano iliyoidhinishwa tayari
- hupitisha FD zenye ruhusa za juu kati ya programu saidizi
- hufanya kazi inayohusu usalama wakati wa uondoaji wa mchakato unaohusiana na `do_exit()`

Malengo mazuri ya kuchunguza:<sup>[[1]](#references)</sup>

- programu saidizi za usimamizi wa nywila / akaunti
- programu saidizi za SSH
- programu saidizi zinazotumia PolicyKit / D-Bus
- daemoni za mazingira ya eneo-kazi zinazoendeshwa kama root na kutoa mbinu za D-Bus

## <span class="translation-source-anchor" id="yama-as-an-exploit-gate"></span>YAMA kama kizuizi cha exploit

`kernel.yama.ptrace_scope` ni kizuizi kikubwa cha kiutendaji kwa matumizi mabaya ya familia ya ptrace:<sup>[[3]](#references)[[4]](#references)</sup>

- `0`: tabia ya kawaida ya ptrace kwa michakato yenye UID ileile
- `1`: kwa kawaida huruhusu mchakato mzazi -> kufuatilia mchakato mtoto, jambo linaloweza kufanya baadhi ya njia za exploit zilizowekwa wazi ziendelee kupatikana
- `2`: huhitaji `CAP_SYS_PTRACE` kwa ufikiaji wa aina ya attach na huzuia matumizi mabaya ya `pidfd_getfd()` na watumiaji wasio na ruhusa za juu kupitia njia hii
- `3`: huzima kabisa ptrace attach hadi mfumo uwashwe upya

Kwa mbinu hii, `ptrace_scope=2` ni **hatua ya muda ya kupunguza hatari** yenye nguvu kwa sababu huzuia njia ya exploit ya `pidfd_getfd()` iliyowekwa wazi, inayotumia `-EPERM` kwa watumiaji wasio na ruhusa za juu.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="mawazo-ya-detection--review"></span><span class="translation-source-anchor" id="detection--review-ideas"></span>Mawazo ya ugunduzi / ukaguzi

Unapokagua programu za Linux zenye ruhusa za juu, tafuta miunganiko hii:

- **mchakato mtoto wenye ruhusa za juu** + **mchakato mzazi unaodhibitiwa na mshambuliaji**.<sup>[[2]](#references)[[4]](#references)</sup>
- ufikiaji wa muda kwa **faili muhimu zilizo wazi**
- ufikiaji wa muda kwa **njia za mawasiliano za D-Bus/systemd zilizoidhinishwa**.<sup>[[2]](#references)</sup>
- maamuzi ya usalama yanayotumia tena **uidhinishaji wa aina ya ptrace** nje ya `ptrace(2)` ya kawaida
- API za kernel zinazoweza **kunakili, kurithi, au kusambaza upya** FD zilizopo zenye ruhusa za juu

Unapokagua kernel, chukulia njia yoyote inayofanya **uidhinishaji unaolingana na ptrace** wakati wa **uondoaji wa mchakato** kuwa yenye hatari kubwa, hasa ikiwa kufanikiwa kunatoa ufikiaji wa moja kwa moja kwa `task->files` au rasilimali nyingine za mchakato zilizoidhinishwa tayari.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [CVE-2026-46333: Kupandisha ruhusa hadi root ndani ya mfumo na kufichuliwa kwa taarifa za uthibitisho katika njia ya ptrace ya kernel ya Linux (Qualys)](https://blog.qualys.com/vulnerabilities-threat-research/2026/05/20/cve-2026-46333-local-root-privilege-escalation-and-credential-disclosure-in-the-linux-kernel-ptrace-path)
- [2] [Tahadhari ya Qualys katika muundo wa TXT](https://cdn2.qualys.com/advisory/2026/05/20/cve-2026-46333-ptrace.txt)
- [3] [Ukurasa wa mwongozo wa pidfd_getfd(2)](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
- [4] [Nyaraka za Yama za kernel ya Linux](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)
- [5] [Ukurasa wa mwongozo wa pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)

{{#include ../../../banners/hacktricks-training.md}}
