# <span class="translation-source-anchor" id="linux-hardening"></span>Uimarishaji wa Linux

{{#include ../banners/hacktricks-training.md}}

Tumia sehemu hii kuchunguza mashine za Linux, kuelewa mipaka ya ruhusa, na kukagua vidhibiti vinavyozuia ufikiaji wa ndani. Anza na [Misingi ya Linux](linux-basics/README.md) na [orodha hakiki ya kupandisha ruhusa](main-system-information/linux-privilege-escalation-checklist.md) kwa tathmini ya jumla, kisha fuata mada husika hapa chini.

- [Misingi ya Linux](linux-basics/README.md): mbinu za kupandisha ruhusa, amri muhimu, vigeu vya mazingira, na njia za kukwepa vizuizi.
- [Taarifa kuu za mfumo](main-system-information/README.md): kernel, moduli, sudo, tabia ya mfumo wa faili, jela, na orodha hakiki ya kupandisha ruhusa.
- [Taarifa za mtumiaji](user-information/README.md): utambulisho wa Linux, vikundi, uelekezaji wa wakala wa SSH, na muunganisho wa Active Directory.
- [Faili na ruhusa zinazovutia](interesting-files-permissions/README.md): njia zinazoweza kuandikika, uwezo, tabia ya SUID, NFS, upanuzi wa vibambo-jokofu, na SELinux.
- [Taarifa za mtandao](network-information/README.md): huduma za ndani, soketi, na mifano ya unyonyaji inayohusiana na mtandao.
- [Taarifa za programu](software-information/README.md): moduli za uthibitishaji na maeneo ya mashambulizi mahususi kwa programu.
- [Taratibu, crontab, systemd, na D-Bus](processes-crontab-systemd-dbus/README.md): utekelezaji ulioratibiwa na mawasiliano baina ya michakato.
- [Kontena na nafasi za majina](containers-namespaces/README.md): mazingira ya utekelezaji, mipaka ya utenganishaji, na uimarishaji wa kontena.
- [Matumizi mabaya ya faili za udhibiti wa sera za AppArmor](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): tathmini iwapo programu saidizi yenye mapendeleo inaweza kuandika kwenye faili ya udhibiti wa AppArmor iliyofunguliwa na mtumiaji wa ndani.
- [Baada ya unyonyaji](post-exploitation/README.md): ugunduzi wa vitambulisho vya kuingia, kudumisha ufikiaji, na mbinu za ufuatiliaji katika kiwango cha mashine.

Kwenye kernel zilizoathiriwa, kufungua faili ya udhibiti wa sera ya AppArmor securityfs kama mtumiaji asiye na mapendeleo kunaweza kufanikiwa ingawa uandishi wa moja kwa moja umekataliwa. Ikiwa programu saidizi yenye mapendeleo itarithi faili hiyo kama stdout, uandishi wake unaweza kubadilisha sera iliyopakiwa; hii ni njia tofauti ya shambulio la ndani na si sawa na kugundua tu wasifu dhaifu wa kontena. Kagua kernel ya msambazaji na marekebisho ya programu saidizi kabla ya kuijaribu.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Majibu ya matukio ya usalama

Kwa ukusanyaji wa data kutoka kwa mashine inayotumika, ushahidi wa mfumo wa faili, na uchanganuzi wa awali wa ufuatiliaji wa syscall, tumia [Uchunguzi wa Kiforensiki wa Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). Sehemu yake ya [telemetria ya eBPF na utafutaji wa rootkit](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) inahusu programu na ramani za BPF. Kwa syslog, majarida, auditd, historia za amri, na historia ya matukio ya USB, tumia [uchanganuzi wa kumbukumbu za Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Ushauri wa kiufundi wa Qualys kuhusu CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Msingi wa maarifa wa uwezekano wa kuathiriwa wa Ubuntu CrackArmor](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
