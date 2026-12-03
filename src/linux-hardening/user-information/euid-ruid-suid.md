# <span class="translation-source-anchor" id="euid-ruid-suid"></span>kitambulisho cha mtumiaji kinachotumika, kitambulisho halisi cha mtumiaji, kitambulisho cha mtumiaji kilichohifadhiwa

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Vigezo vya Utambulisho wa Mtumiaji

- **`ruid`**: **ID halisi ya mtumiaji** humtambulisha mtumiaji aliyeanzisha mchakato.<sup>[[1]](#references)</sup>
- **`euid`**: Hujulikana kama **ID yenye ufanisi ya mtumiaji**, na huwakilisha utambulisho wa mtumiaji unaotumiwa na mfumo kubaini ruhusa za mchakato. Kwa kawaida, `euid` hulingana na `ruid`, isipokuwa katika hali kama vile utekelezaji wa programu-jalizi ya SetUID (wakati mabadiliko ya set-user-ID yanapotekelezwa), ambapo `euid` huchukua utambulisho wa mmiliki wa faili, na hivyo kutoa ruhusa maalum za uendeshaji.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Hii **ID ya mtumiaji iliyohifadhiwa** ni muhimu wakati mchakato wenye ruhusa za juu (kwa kawaida unaoendeshwa kama root) unahitaji kuacha kwa muda ruhusa zake ili kutekeleza kazi fulani, kisha baadaye kurejesha hali yake ya awali yenye ruhusa za juu.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Dokezo Muhimu

Mchakato usio na ruhusa za juu unaweza kubadilisha `euid` yake ili ilingane tu na `ruid`, `euid`, au `suid` ya sasa.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Kuelewa Kazi za set\*uid

- **`setuid`**: Kinyume na dhana za awali, `setuid` huweka `euid` ya mchakato unaoiita. Kwa mchakato wenye ruhusa za juu, pia huweka `ruid` na `suid` kuwa za mtumiaji aliyebainishwa; baada ya kuweka vitambulisho vyote kuwa vya root, mchakato hauwezi kurejesha utambulisho wa awali kwa kutumia `setuid`. Maelezo ya kina yanapatikana katika [ukurasa wa mwongozo wa setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** na **`setresuid`**: `setreuid` hubadilisha `ruid` na `euid`, huku `setresuid` ikibadilisha vitambulisho vyote vitatu. Kwa mchakato usio na ruhusa za juu, `setresuid` huzuia kila thamani lengwa kuwa mojawapo tu ya `ruid`, `euid`, au `suid` ya sasa; `setreuid` huzuia `euid` kuwa mojawapo ya thamani hizo na `ruid` kuwa `ruid` au `euid` ya sasa. Mchakato wenye `CAP_SETUID` unaweza kuweka thamani zozote kwa vitambulisho vinavyoungwa mkono na kila mwito. Maelezo zaidi yanapatikana katika [ukurasa wa mwongozo wa setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) na [ukurasa wa mwongozo wa setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Utendaji huu haujaundwa kama utaratibu wa usalama, bali kuwezesha mtiririko wa uendeshaji uliokusudiwa, kama vile programu kuchukua utambulisho wa mtumiaji mwingine kwa kubadilisha ID yake yenye ufanisi ya mtumiaji.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Jambo muhimu ni kwamba mwito wa `setuid` unaofanywa na mchakato wenye ruhusa za juu unaweza kuweka vitambulisho vyote vitatu, ilhali `setreuid` na `setresuid` hutoa vidhibiti tofauti; kutofautisha kazi hizi ni muhimu ili kuelewa mabadiliko ya ID ya mtumiaji.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Mbinu za Utekelezaji wa Programu katika Linux

#### <span class="translation-source-anchor" id="execve-system-call"></span>**Mwito wa Mfumo wa `execve`**

- **Utendaji**: `execve` huanzisha programu, inayobainishwa na hoja ya kwanza. Hupokea hoja mbili za aina ya safu: `argv` kwa hoja na `envp` kwa mazingira.<sup>[[5]](#references)</sup>
- **Tabia**: Huhifadhi nafasi ya kumbukumbu ya mwitoji, lakini husasisha staka, heap na sehemu za data. Msimbo wa programu hubadilishwa na programu mpya.<sup>[[5]](#references)</sup>
- **Uhifadhi wa ID ya Mtumiaji**:
  - `ruid` na ID za vikundi vya ziada hubaki bila kubadilika.<sup>[[5]](#references)</sup>
  - `euid` kwa kawaida hubaki bila kubadilika, lakini inaweza kubadilika ikiwa programu mpya ina biti ya SetUID iliyowekwa.<sup>[[5]](#references)</sup>
  - `suid` husasishwa kutoka `euid` baada ya utekelezaji.<sup>[[5]](#references)</sup>
- **Nyaraka**: Maelezo ya kina yanapatikana kwenye [`execve` ukurasa wa mwongozo](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Kazi ya `system`**

- **Utendaji**: Tofauti na `execve`, `system` hufanya kana kwamba inaunda mchakato wa mtoto kwa kutumia `fork` na kutekeleza amri ndani ya mchakato huo wa mtoto kwa kutumia `execl`.<sup>[[6]](#references)</sup>
- **Utekelezaji wa Amri**: Hutekeleza amri kupitia `sh` kwa kutumia `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Tabia**: Kwa kuwa `execl` ni mwito wa familia ya `exec`, hufanya kazi kwa namna inayofanana na `execve`, lakini katika muktadha wa mchakato mpya wa mtoto.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Nyaraka**: Maelezo zaidi yanapatikana kwenye [`system` ukurasa wa mwongozo](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Tabia ya `bash` na `sh` zinapotumia SUID**

- **`bash`**:
  - Ina chaguo la `-p` linaloathiri jinsi `euid` na `ruid` zinavyoshughulikiwa.<sup>[[7]](#references)</sup>
  - Bila `-p`, `bash` huweka `euid` kuwa `ruid` ikiwa zilitofautiana mwanzoni.<sup>[[7]](#references)</sup>
  - Kwa kutumia `-p`, `euid` ya awali huhifadhiwa.<sup>[[7]](#references)</sup>
  - Maelezo zaidi yanapatikana kwenye [`bash` ukurasa wa mwongozo](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh` haifafanui chaguo la `-p` la kuhifadhi mapendeleo kama la Bash.<sup>[[8]](#references)</sup>
  - Orodha yake ya chaguo za POSIX inajumuisha `-i`, inayochagua hali ya mwingiliano na huenda ikakataliwa ikiwa vitambulisho halisi na faafu vinatofautiana.<sup>[[8]](#references)</sup>
  - Maelezo ya ziada yanapatikana kwenye [`sh` ukurasa wa mwongozo](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Mbinu hizi, ambazo hutofautiana katika utendaji wake, hutoa chaguo mbalimbali za kutekeleza programu na kubadilisha kutoka programu moja hadi nyingine, zikiwa na tofauti mahususi kuhusu jinsi vitambulisho vya mtumiaji vinavyodhibitiwa na kuhifadhiwa.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Kujaribu Tabia za Vitambulisho vya Mtumiaji katika Utekelezaji

Mifano iliyochukuliwa kutoka https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, iangalie kwa maelezo zaidi.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Kesi ya 1: Kutumia `setuid` pamoja na `system`

**Lengo**: Kuelewa athari ya `setuid` ikitumiwa pamoja na `system` na `bash` kama `sh`.

**Msimbo wa C**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    system("id");
    return 0;
}
```

**Ukusanyaji na Ruhusa:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Uchambuzi:**

- `ruid` na `euid` huanza zikiwa 99 (nobody) na 1000 (frank) mtawalia.
- Katika muktadha huu usio na upendeleo, `setuid(1000)` huacha `ruid` ikiwa 99 na `euid` ikiwa 1000.<sup>[[1]](#references)</sup>
- `system` hutekeleza `/bin/bash -c id` kutokana na kiungo cha ishara kutoka sh hadi bash.
- `bash`, bila `-p`, hurekebisha `euid` ilingane na `ruid`, na hivyo zote kuwa 99 (nobody).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Kesi ya 2: Kutumia setreuid pamoja na system

**Msimbo wa C**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setreuid(1000, 1000);
    system("id");
    return 0;
}
```

**Ukusanyaji na Ruhusa:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Utekelezaji na Matokeo:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Uchambuzi:**

- `setreuid` huweka ruid na euid zote kuwa 1000.
- `system` huita bash, ambayo huhifadhi vitambulisho vya mtumiaji kwa kuwa ni sawa, na hivyo kufanya kazi kama frank.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Kesi ya 3: Kutumia setuid pamoja na execve

Lengo: Kuchunguza mwingiliano kati ya setuid na execve.

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/usr/bin/id", NULL, NULL);
    return 0;
}
```

**Utekelezaji na Matokeo:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Uchambuzi:**

- `ruid` hubaki 99, lakini euid huwekwa kuwa 1000, kulingana na athari ya setuid.<sup>[[1]](#references)</sup>

**Mfano wa Msimbo wa C 2 (Kuita Bash):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/bin/bash", NULL, NULL);
    return 0;
}
```

**Utekelezaji na Matokeo:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Uchambuzi:**

- Ingawa `euid` imewekwa kuwa 1000 na `setuid`, `bash` huweka tena euid kuwa `ruid` (99) kwa kuwa `-p` haipo.<sup>[[1]](#references)</sup>

**Mfano wa Msimbo wa C 3 (Kutumia bash -p):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char *const paramList[10] = {"/bin/bash", "-p", NULL};
    setuid(1000);
    execve(paramList[0], paramList, NULL);
    return 0;
}
```

**Utekelezaji na Matokeo:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Shimo la Sungura la SetUID - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - ukurasa wa mwongozo wa setuid](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - ukurasa wa mwongozo wa setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - ukurasa wa mwongozo wa setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - ukurasa wa mwongozo wa execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - ukurasa wa mwongozo wa system](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - ukurasa wa mwongozo wa bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - ukurasa wa mwongozo wa POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
