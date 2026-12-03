# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

**seccomp** ni utaratibu unaowezesha kernel kutumia kichujio kwenye miito ya mfumo ambayo mchakato unaweza kutekeleza. Katika mazingira ya kontena, seccomp kwa kawaida hutumiwa katika hali ya kichujio ili mchakato usiwekwe tu alama ya "kuzuiwa" kwa maana isiyo wazi, bali udhibitiwe na sera mahususi ya miito ya mfumo. Jambo hili ni muhimu kwa sababu mashambulizi mengi ya kutoroka kwenye kontena huhitaji kufikia violesura mahususi sana vya kernel. Ikiwa mchakato hauwezi kutekeleza kwa mafanikio miito husika ya mfumo, aina nyingi za mashambulizi huondolewa kabla hata ya masuala ya nafasi za majina au uwezo kuanza kuwa muhimu.

Mfano mkuu wa kuelewa ni rahisi: nafasi za majina huamua **mchakato unaweza kuona nini**, uwezo huamua **ni vitendo vipi vya upendeleo ambavyo mchakato unaruhusiwa rasmi kujaribu**, na seccomp huamua **iwapo kernel itakubali hata sehemu ya kuingilia ya mwito wa mfumo kwa kitendo kinachojaribiwa**. Hii ndiyo sababu seccomp mara nyingi huzuia mashambulizi ambayo vinginevyo yangeonekana kuwezekana kwa kuzingatia uwezo pekee.

## <span class="translation-source-anchor" id="athari-za-usalama"></span><span class="translation-source-anchor" id="security-impact"></span>Athari kwa Usalama

Sehemu kubwa ya kernel iliyo hatari inaweza kufikiwa kupitia seti ndogo kiasi ya miito ya mfumo pekee. Mifano ambayo mara kwa mara huwa muhimu katika kuimarisha usalama wa kontena ni pamoja na `mount`, `unshare`, `clone` au `clone3` yenye bendera mahususi, `bpf`, `ptrace`, `keyctl`, na `perf_event_open`. Mshambulizi anayeweza kufikia miito hiyo ya mfumo anaweza kuunda nafasi mpya za majina, kuchezea mifumo midogo ya kernel, au kuingiliana na sehemu ya mashambulizi ambayo programu ya kawaida ya kontena haihitaji kabisa.

Hii ndiyo sababu wasifu chaguomsingi wa seccomp wa mazingira ya uendeshaji ni muhimu sana. Si "ulinzi wa ziada" tu. Katika mazingira mengi, ndio tofauti kati ya kontena linaloweza kutumia sehemu pana ya utendakazi wa kernel na lile lililowekewa mipaka ya miito ya mfumo inayokaribia zaidi mahitaji halisi ya programu.

## <span class="translation-source-anchor" id="modes-na-uundaji-wa-filter"></span><span class="translation-source-anchor" id="modes-and-filter-construction"></span>Hali na Uundaji wa Vichujio

Kihistoria, seccomp ilikuwa na hali kali ambapo seti ndogo sana ya miito ya mfumo ndiyo iliyobaki kupatikana, lakini hali inayohusika na mazingira ya kisasa ya uendeshaji wa kontena ni hali ya kichujio cha seccomp, ambayo mara nyingi huitwa **seccomp-bpf**. Katika muundo huu, kernel hutathmini programu ya kichujio inayoamua iwapo mwito wa mfumo unapaswa kuruhusiwa, kukataliwa kwa errno, kunaswa, kurekodiwa, au mchakato ukomeshwe.<sup>[[1]](#references)</sup> Mazingira ya uendeshaji wa kontena hutumia utaratibu huu kwa sababu una uwezo wa kutosha kuzuia aina pana za miito hatari ya mfumo huku ukiruhusu tabia ya kawaida ya programu.

Mifano miwili ya kiwango cha chini inasaidia kwa sababu inaonyesha utaratibu huu kwa uwazi badala ya kuufanya uonekane wa kimiujiza. Hali kali inaonyesha muundo wa zamani wa "seti ndogo tu ya miito ya mfumo ndiyo inayosalia":

```c
#include <fcntl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void) {
  int output = open("output.txt", O_WRONLY);
  const char *val = "test";
  prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  write(output, val, strlen(val) + 1);
  open("output.txt", O_RDONLY);
}
```

`open` ya mwisho husababisha mchakato kukomeshwa kwa sababu haimo katika seti ndogo ya hali kali.

Mfano wa kichujio cha libseccomp unaonyesha kwa uwazi zaidi muundo wa kisasa wa sera:

```c
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(getpid), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 2,
    SCMP_A0(SCMP_CMP_EQ, 1),
    SCMP_A2(SCMP_CMP_LE, 512));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(write), 1,
    SCMP_A0(SCMP_CMP_NE, 1));
  seccomp_load(ctx);
  seccomp_release(ctx);
  printf("pid=%d\n", getpid());
}
```

Huu ndio mtindo wa sera ambao wasomaji wengi wanapaswa kuwazia wanapofikiria kuhusu wasifu wa seccomp wa mazingira ya uendeshaji.

## <span class="translation-source-anchor" id="maabara"></span><span class="translation-source-anchor" id="lab"></span>Jaribio la maabara

Njia rahisi ya kuthibitisha kuwa seccomp inatumika kwenye kontena ni:

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

Unaweza pia kujaribu operesheni ambayo kwa kawaida huzuiwa na profaili chaguomsingi:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

Ikiwa kontena linaendeshwa kwa kutumia profaili ya kawaida ya seccomp chaguomsingi, operesheni za aina ya `unshare` mara nyingi huzuiwa. Huu ni mfano wenye manufaa kwa sababu unaonyesha kwamba hata kama zana ya userspace ipo ndani ya picha, njia ya kernel inayohitajika huenda bado isipatikane.
Ikiwa kontena linaendeshwa kwa kutumia profaili ya kawaida ya seccomp chaguomsingi, operesheni za aina ya `unshare` mara nyingi huzuiwa hata kama zana ya userspace ipo ndani ya picha.

Ili kukagua hali ya mchakato kwa ujumla zaidi, endesha:

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-usage"></span>Matumizi ya runtime

Docker inasaidia profaili za seccomp chaguomsingi na maalum, na inawaruhusu wasimamizi kuzizima kwa kutumia `--security-opt seccomp=unconfined`.<sup>[[2]](#references)</sup> Podman ina usaidizi unaofanana na mara nyingi huunganisha seccomp na utekelezaji bila root katika usanidi chaguomsingi unaofaa sana. Kubernetes hutoa seccomp kupitia usanidi wa mzigo wa kazi, ambapo `RuntimeDefault` kwa kawaida ndiyo msingi unaofaa, na `Unconfined` inapaswa kuchukuliwa kuwa hali ya kipekee inayohitaji sababu, si chaguo la kubofya kwa urahisi.<sup>[[3]](#references)</sup>

Katika mazingira yanayotegemea containerd na CRI-O, njia halisi ina tabaka nyingi zaidi, lakini kanuni ni ileile: injini au orchestrator ya kiwango cha juu huamua kinachopaswa kutokea, na hatimaye runtime husakinisha sera ya seccomp inayotokana na uamuzi huo kwa mchakato wa kontena. Matokeo bado hutegemea usanidi wa mwisho wa runtime unaofikishwa kwa kernel.

### <span class="translation-source-anchor" id="mfano-wa-custom-policy"></span><span class="translation-source-anchor" id="custom-policy-example"></span>Mfano wa Sera Maalum

Docker na injini zinazofanana zinaweza kupakia profaili maalum ya seccomp kutoka kwenye JSON. Mfano mdogo unaokataa `chmod` huku ukiruhusu kila kitu kingine unaonekana hivi:

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "name": "chmod",
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}
```

Tekeleza kwa kutumia:

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

Amri inashindwa kwa ujumbe `Operation not permitted`, ikionyesha kwamba kizuizi kinatokana na sera ya syscall badala ya ruhusa za kawaida za faili pekee. Katika uimarishaji halisi wa usalama, orodha zinazoruhusu syscall maalum kwa kawaida huwa imara zaidi kuliko mipangilio chaguomsingi inayoruhusu mengi na kutumia orodha fupi ya vilivyopigwa marufuku.

## <span class="translation-source-anchor" id="miskonfiguresheni"></span><span class="translation-source-anchor" id="misconfigurations"></span>Mipangilio Isiyo Sahihi

Kosa kubwa zaidi ni kuweka seccomp kuwa **unconfined** kwa sababu programu imeshindwa kufanya kazi chini ya sera chaguomsingi. Hili hutokea mara nyingi wakati wa utatuzi na ni hatari sana likiachwa kuwa suluhisho la kudumu. Kichujio kikiondolewa, mbinu nyingi za kuvunja vizuizi zinazotegemea syscall zinaweza kufikiwa tena, hasa kunapokuwapo pia uwezo wenye nguvu au kushiriki nafasi za majina za host.

Tatizo jingine linalojitokeza mara nyingi ni kutumia **profaili maalum inayoruhusu mengi** iliyonakiliwa kutoka kwenye blogu au suluhisho la muda la ndani bila kukaguliwa kwa makini. Wakati mwingine timu huacha karibu syscall zote hatari kwa kuruhusiwa kwa sababu tu profaili iliundwa kwa kuzingatia "kuzuia programu isiharibike" badala ya "kutoa ruhusa kwa kile tu ambacho programu inahitaji hasa". Dhana potofu ya tatu ni kudhani kwamba seccomp si muhimu sana kwa kontena zisizo za root. Kwa kweli, sehemu kubwa ya mashambulizi yanayolenga kernel bado ni muhimu hata wakati mchakato si UID 0.

## <span class="translation-source-anchor" id="abuse"></span>Matumizi Mabaya

Ikiwa seccomp haipo au imedhoofishwa sana, mshambuliaji anaweza kuweza kuita syscall za kuunda namespace, kupanua eneo la mashambulizi ya kernel linalofikika kupitia `bpf` au `perf_event_open`, kutumia vibaya `keyctl`, au kuunganisha njia hizo za syscall na uwezo hatari kama vile `CAP_SYS_ADMIN`. Katika mashambulizi mengi halisi, seccomp si udhibiti pekee unaokosekana, lakini kutokuwepo kwake kunafupisha sana njia ya kutumia udhaifu kwa sababu huondoa mojawapo ya kinga chache zinazoweza kuzuia syscall hatari kabla hata mfumo mwingine wa ruhusa haujaanza kutumika.

Jaribio la vitendo lenye manufaa zaidi ni kujaribu familia halisi za syscall ambazo kwa kawaida huzuiwa na wasifu chaguomsingi. Zikianza kufanya kazi ghafla, hali ya usalama wa kontena imebadilika sana:

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

Ikiwa `CAP_SYS_ADMIN` au uwezo mwingine wenye nguvu upo, jaribu ikiwa seccomp ndiyo kizuizi pekee kinachokosekana kabla ya matumizi mabaya yanayotegemea mount:

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

Kwenye baadhi ya mifumo lengwa, manufaa ya mara moja si kutoroka kikamilifu bali ni kukusanya taarifa na kupanua eneo la mashambulizi ya kernel. Amri hizi husaidia kubaini ikiwa njia nyeti hasa za syscall zinaweza kufikiwa:

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

Ikiwa seccomp haipo na kontena pia lina upendeleo kwa njia nyingine, hapo ndipo inafaa kuendelea na mbinu mahususi zaidi za kutoroka kontena ambazo tayari zimeandikwa katika kurasa za zamani kuhusu kutoroka kontena.

### <span class="translation-source-anchor" id="mfano-kamili-seccomp-ndicho-kitu-pekee-kilichokuwa-kinazuia-unshare"></span><span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>Mfano Kamili: Seccomp Ndiyo Pekee Iliyokuwa Inazuia `unshare`

Kwenye mifumo lengwa mingi, athari ya vitendo ya kuondoa seccomp ni kwamba syscall za kuunda namespace au za mount huanza kufanya kazi ghafla. Ikiwa kontena pia lina `CAP_SYS_ADMIN`, mfuatano ufuatao unaweza kuwezekana:

```bash
grep Seccomp /proc/self/status
capsh --print | grep cap_sys_admin
mkdir -p /tmp/nsroot
unshare -m sh -c '
  mount -t tmpfs tmpfs /tmp/nsroot &&
  mkdir -p /tmp/nsroot/proc &&
  mount -t proc proc /tmp/nsroot/proc &&
  mount | grep /tmp/nsroot
'
```

Hili pekee bado si kutoroka kwenye seva pangishi, lakini linaonyesha kwamba seccomp ilikuwa kizuizi kilichozuia unyonyaji unaohusiana na mount.

### <span class="translation-source-anchor" id="mfano-kamili-seccomp-imezimwa--cgroup-v1-release_agent"></span><span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>Mfano Kamili: Seccomp Imezimwa + `release_agent` ya cgroup v1

Ikiwa seccomp imezimwa na kontena linaweza ku-mount safu za cgroup v1, mbinu ya `release_agent` kutoka sehemu ya cgroups inakuwa inawezekana:

```bash
grep Seccomp /proc/self/status
mount | grep cgroup
unshare -UrCm sh -c '
  mkdir /tmp/c
  mount -t cgroup -o memory none /tmp/c
  echo 1 > /tmp/c/notify_on_release
  echo /proc/self/exe > /tmp/c/release_agent
  (sleep 1; echo 0 > /tmp/c/cgroup.procs) &
  while true; do sleep 1; done
'
```

Huu si unyonyaji unaotegemea seccomp pekee. Hoja ni kwamba seccomp inapokuwa bila vizuizi, misururu ya kutoroka inayotumia syscall nyingi ambayo hapo awali ilizuiwa inaweza kuanza kufanya kazi kama ilivyoandikwa.

## <span class="translation-source-anchor" id="checks"></span>Ukaguzi

Lengo la ukaguzi huu ni kubaini iwapo seccomp inatumika kabisa, iwapo `no_new_privs` inaambatana nayo, na iwapo usanidi wa runtime unaonyesha wazi kuwa seccomp imezimwa.

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

Mambo ya kuzingatia hapa:

- Thamani ya `Seccomp` isiyo sifuri inamaanisha uchujaji unatumika; `0` kwa kawaida humaanisha hakuna kinga ya seccomp.
- Ikiwa chaguo za usalama za runtime zinajumuisha `seccomp=unconfined`, mzigo wa kazi umepoteza mojawapo ya kinga zake muhimu zaidi katika kiwango cha syscall.
- `NoNewPrivs` si seccomp yenyewe, lakini kuona vyote viwili pamoja kwa kawaida huashiria hali ya ugumu wa usalama iliyo makini zaidi kuliko kutokuwepo kwa vyote.

Ikiwa kontena tayari lina mount zinazotia shaka, uwezo mpana, au namespace za seva pangishi zinazoshirikiwa, na seccomp pia haina vizuizi, mchanganyiko huo unapaswa kuchukuliwa kuwa ishara kubwa ya hatari ya kupandisha mamlaka. Huenda bado isiwe rahisi kutoroka kutoka kwenye kontena, lakini idadi ya sehemu za kuingilia kwenye kernel zinazopatikana kwa mshambuliaji imeongezeka kwa kiasi kikubwa.

## <span class="translation-source-anchor" id="defaults-za-runtime"></span><span class="translation-source-anchor" id="runtime-defaults"></span>Mipangilio Chaguomsingi ya Mazingira ya Uendeshaji

| Mazingira ya uendeshaji / mfumo | Hali chaguomsingi | Tabia chaguomsingi | Njia za kawaida za kudhoofisha mwenyewe |
| --- | --- | --- | --- |
| Docker Engine | Kwa kawaida huwashwa kwa chaguomsingi | Hutumia wasifu chaguomsingi wa seccomp uliojengewa ndani ya Docker, isipokuwa ubatilishwe | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | Kwa kawaida huwashwa kwa chaguomsingi | Hutumia wasifu chaguomsingi wa seccomp wa mazingira ya utekelezaji, isipokuwa ubatilishwe | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **Haijahakikishwa kwa chaguomsingi** | Ikiwa `securityContext.seccompProfile` haijawekwa, chaguomsingi ni `Unconfined`, isipokuwa kubelet iwashwe `--seccomp-default`; vinginevyo, ni lazima uweke wazi `RuntimeDefault` au `Localhost` | `securityContext.seccompProfile.type: Unconfined`, na kuacha seccomp bila kuwekwa kwenye klasta zisizo na `seccompDefault`, `privileged: true` |
| containerd / CRI-O chini ya Kubernetes | Hufuata mipangilio ya nodi na Pod za Kubernetes | Wasifu wa mazingira ya utekelezaji hutumika Kubernetes inapoomba `RuntimeDefault` au uwekaji chaguomsingi wa seccomp wa kubelet unapowashwa | Sawa na safu ya Kubernetes; usanidi wa moja kwa moja wa CRI/OCI unaweza pia kuacha seccomp bila kuwekwa kabisa |

Tabia ya Kubernetes ndiyo inayowashangaza waendeshaji mara nyingi zaidi. Katika klasta nyingi, seccomp bado haijawekwa isipokuwa Pod iombe itumike au kubelet isanidiwe kutumia `RuntimeDefault` kama chaguomsingi.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Nyaraka za kinu cha Linux: Seccomp BPF (SECure COMPuting with filters)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Nyaraka za Kubernetes: Zuia miito ya mfumo ya kontena kwa kutumia seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
