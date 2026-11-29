# <span class="translation-source-anchor" id="muhtasari-wa-ulinzi-wa-container"></span><span class="translation-source-anchor" id="container-protections-overview"></span>Muhtasari wa Ulinzi wa Kontena

{{#include ../../../../banners/hacktricks-training.md}}

Wazo muhimu zaidi katika kuimarisha usalama wa kontena ni kwamba hakuna udhibiti mmoja unaoitwa "usalama wa kontena". Kile ambacho watu hukiita utengaji wa kontena kwa kweli ni matokeo ya mifumo kadhaa ya usalama na usimamizi wa rasilimali ya Linux inayofanya kazi pamoja. Nyaraka zikieleza mmoja tu wa mifumo hiyo, wasomaji huwa wanakadiria kupita kiasi nguvu yake. Nyaraka zikiorodhesha yote bila kueleza jinsi yanavyoingiliana, wasomaji hupata orodha ya majina lakini hawapati modeli halisi. Sehemu hii inajaribu kuepuka makosa yote mawili.

Kiini cha modeli hii ni **namespaces**, ambazo hutenga kile ambacho workload inaweza kuona. Huzipa michakato mwonekano wa faragha au wa faragha kwa kiasi fulani wa mount za mfumo wa faili, PID, mitandao, vitu vya IPC, majina ya host, ulinganishaji wa user/group, njia za cgroup, na baadhi ya saa. Lakini namespaces pekee haziainishi kile ambacho mchakato unaruhusiwa kufanya. Hapo ndipo tabaka zinazofuata zinapoingia. <sup>[[1]](#references)</sup>

**cgroups** hudhibiti matumizi ya rasilimali. Kimsingi si mpaka wa utengaji kwa maana ileile ya mount au PID namespaces, lakini ni muhimu sana kiutendaji kwa sababu hudhibiti memory, CPU, PID, I/O na ufikiaji wa vifaa. Pia zina umuhimu wa kiusalama kwa sababu mbinu za kihistoria za kuvuka mipaka zilitumia vibaya vipengele vya cgroup vinavyoweza kuandikwa, hasa katika mazingira ya cgroup v1. <sup>[[2]](#references)</sup>

**Capabilities** hugawanya modeli ya zamani ya root mwenye mamlaka yote katika vitengo vidogo vya upendeleo. Hili ni la msingi kwa kontena kwa sababu workload nyingi bado huendeshwa kama UID 0 ndani ya kontena. Kwa hiyo, swali si tu "je, mchakato ni root?", bali "ni capabilities zipi zimebakia, ndani ya namespaces zipi, na chini ya vizuizi vipi vya seccomp na MAC?" Ndiyo maana mchakato wa root katika kontena moja unaweza kuzuiwa kwa kiasi fulani, huku mchakato wa root katika kontena jingine ukiwa, kiutendaji, karibu usiotofautiana na root wa host. <sup>[[3]](#references)</sup>

**seccomp** huchuja syscalls na kupunguza eneo la kernel linaloweza kushambuliwa ambalo workload inafichuliwa nalo. Mara nyingi huu ndio utaratibu unaozuia miito hatari kama `unshare`, `mount`, `keyctl`, na syscalls nyingine zinazotumiwa katika minyororo ya kuvuka mipaka, pale ambapo profile inayotumika inazikataa. Hata kama mchakato una capability ambayo ingeweza kuruhusu operesheni hiyo, seccomp bado inaweza kuzuia njia ya syscall kabla kernel haijaichakata kikamilifu. <sup>[[4]](#references)</sup>

**AppArmor** na **SELinux** huongeza Mandatory Access Control juu ya ukaguzi wa kawaida wa mfumo wa faili na upendeleo. Hizi ni muhimu hasa kwa sababu zinaendelea kuwa na umuhimu hata pale kontena linapokuwa na capabilities nyingi kuliko inavyopaswa. Workload inaweza kuwa na upendeleo wa kinadharia wa kujaribu kitendo fulani, lakini bado ikazuiwa kukitekeleza kwa sababu lebo au profile yake inakataza ufikiaji wa njia, kitu, au operesheni husika.

Hatimaye, kuna tabaka za ziada za uimarishaji wa usalama ambazo hazipewi kipaumbele sana lakini huwa muhimu mara kwa mara katika mashambulizi halisi: `no_new_privs`, njia za procfs zilizofichwa, njia za mfumo zilizo za kusoma tu, mifumo ya faili ya root iliyo ya kusoma tu, na mipangilio chaguomsingi ya runtime iliyowekwa kwa uangalifu. Mara nyingi mifumo hii huzuia hatua ya "mwisho kabisa" ya uvamizi, hasa mshambuliaji anapojaribu kubadilisha utekelezaji wa msimbo kuwa ongezeko pana zaidi la upendeleo.

Sehemu zilizosalia za folda hii zinaeleza kila mmoja wa mifumo hii kwa undani zaidi, ikijumuisha primitive halisi ya kernel inayotekelezwa, jinsi ya kuichunguza ndani ya mfumo, jinsi runtime zinazotumika sana zinavyoitumia, na jinsi waendeshaji wanavyoidhoofisha bila kukusudia.

## <span class="translation-source-anchor" id="soma-ifuatayo"></span><span class="translation-source-anchor" id="read-next"></span>Soma Inayofuata

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

Njia nyingi halisi za kutoroka hutegemea pia maudhui ya host yaliyowekwa ndani ya workload kama mount, kwa hivyo baada ya kusoma kuhusu ulinzi mkuu, ni vyema kuendelea na:

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [namespaces(7) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Control Group v2 - nyaraka za Linux kernel](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - nyaraka za Linux kernel](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
