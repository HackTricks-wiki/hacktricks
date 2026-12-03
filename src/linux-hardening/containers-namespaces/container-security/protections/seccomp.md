# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Огляд

**seccomp** — це механізм, який дає змогу ядру застосовувати фільтр до системних викликів, які може викликати процес. У контейнеризованих середовищах seccomp зазвичай використовується в режимі фільтрації, щоб процес не просто позначався нечітким статусом «обмежений», а підпорядковувався конкретній політиці системних викликів. Це важливо, оскільки для багатьох способів виходу з контейнера потрібно звертатися до дуже конкретних інтерфейсів ядра. Якщо процес не може успішно викликати відповідні системні виклики, значний клас атак відпадає ще до того, як узагалі стають важливими нюанси просторів імен або можливостей.

Ключова модель проста: простори імен визначають **що може бачити процес**, можливості визначають **які привілейовані дії процес формально може спробувати виконати**, а seccomp визначає **чи прийме ядро взагалі точку входу системного виклику для спроби виконати цю дію**. Саме тому seccomp часто запобігає атакам, які на перший погляд здаються можливими, якщо зважати лише на можливості.

## <span class="translation-source-anchor" id="security-impact"></span>Вплив на безпеку

До значної частини небезпечних можливостей ядра можна дістатися лише через відносно невеликий набір системних викликів. Приклади, які регулярно мають значення для посилення безпеки контейнерів: `mount`, `unshare`, `clone` або `clone3` з певними прапорцями, `bpf`, `ptrace`, `keyctl` і `perf_event_open`. Зловмисник, який може викликати ці системні виклики, може створювати нові простори імен, маніпулювати підсистемами ядра або взаємодіяти з поверхнею атаки, яка звичайному контейнеру застосунку взагалі не потрібна.

Саме тому стандартні профілі seccomp середовища виконання такі важливі. Це не просто «додатковий захист». У багатьох середовищах саме вони визначають, чи зможе контейнер використовувати значну частину функціональності ядра, чи буде обмежений набором системних викликів, ближчим до того, що справді потрібно застосунку.

## <span class="translation-source-anchor" id="режими-та-побудова-фільтрів"></span><span class="translation-source-anchor" id="modes-and-filter-construction"></span>Режими та створення фільтрів

Історично seccomp мав строгий режим, у якому залишався доступним лише дуже малий набір системних викликів, але для сучасних середовищ виконання контейнерів важливий режим фільтрації seccomp, який часто називають **seccomp-bpf**. У цій моделі ядро обчислює програму фільтрації, яка визначає, чи дозволити системний виклик, відхилити його з кодом помилки errno, перехопити, записати в журнал, чи завершити процес.<sup>[[1]](#references)</sup> Середовища виконання контейнерів використовують цей механізм, оскільки він достатньо гнучкий, щоб блокувати широкі класи небезпечних системних викликів і водночас дозволяти звичайну роботу застосунків.

Корисно розглянути два низькорівневі приклади: вони роблять механізм конкретним, а не магічним. Строгий режим демонструє стару модель, у якій «залишається лише мінімальний набір системних викликів»:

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

Останній виклик `open` призводить до завершення процесу, оскільки він не входить до мінімального набору строгого режиму.

Приклад фільтра libseccomp наочніше демонструє сучасну модель політик:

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

Саме такий стиль політик більшість читачів має уявляти, коли йдеться про профілі seccomp середовища виконання.

## <span class="translation-source-anchor" id="лабораторна-робота"></span><span class="translation-source-anchor" id="lab"></span>Практична робота

Переконатися, що seccomp активний у контейнері, можна простим способом:

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

Також можна спробувати операцію, яку зазвичай обмежують типові профілі:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

Якщо контейнер працює зі звичайним типовим профілем seccomp, операції на кшталт `unshare` часто блокуються. Це корисна демонстрація, адже вона показує: навіть якщо інструмент користувацького простору є в образі, потрібний йому шлях через ядро все одно може бути недоступним.
Якщо контейнер працює зі звичайним типовим профілем seccomp, операції на кшталт `unshare` часто блокуються, навіть якщо інструмент користувацького простору є в образі.

Щоб загальніше переглянути стан процесу, виконайте:

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="використання-під-час-роботи"></span><span class="translation-source-anchor" id="runtime-usage"></span>Використання середовища виконання

Docker підтримує типові й користувацькі профілі seccomp та дає адміністраторам змогу вимкнути їх за допомогою `--security-opt seccomp=unconfined`.<sup>[[2]](#references)</sup> Podman також підтримує seccomp і часто поєднує його із запуском без прав root, що є цілком доцільним типовим налаштуванням. Kubernetes надає доступ до seccomp через конфігурацію робочого навантаження: `RuntimeDefault` зазвичай є розумним базовим варіантом, тоді як `Unconfined` слід використовувати лише як виняток, що потребує обґрунтування, а не як зручний перемикач.<sup>[[3]](#references)</sup>

У середовищах на базі containerd і CRI-O шлях дещо складніший, але принцип той самий: високорівневий рушій або оркестратор визначає, що має статися, а середовище виконання зрештою встановлює для процесу контейнера відповідну політику seccomp. Результат і далі залежить від остаточної конфігурації середовища виконання, яка передається ядру.

### <span class="translation-source-anchor" id="приклад-custom-policy"></span><span class="translation-source-anchor" id="custom-policy-example"></span>Приклад користувацької політики

Docker та подібні рушії можуть завантажувати користувацький профіль seccomp із JSON. Мінімальний приклад, який забороняє `chmod`, але дозволяє все інше, виглядає так:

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

Застосуйте за допомогою:

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

Команда завершується помилкою `Operation not permitted`, що демонструє: обмеження накладає політика системних викликів, а не лише звичайні дозволи на файли. Для реального посилення захисту списки дозволених викликів зазвичай надійніші за дозвільні типові налаштування з невеликим списком заборон.

## <span class="translation-source-anchor" id="неправильні-конфігурації"></span><span class="translation-source-anchor" id="misconfigurations"></span>Помилкові налаштування

Найгрубіша помилка — встановити для seccomp значення **unconfined** , бо програма не працює з типовою політикою. Так часто роблять під час усунення несправностей, і як постійне виправлення це дуже небезпечно. Після видалення фільтра знову стають доступними багато механізмів виходу з контейнера, заснованих на системних викликах, особливо якщо також наявні потужні можливості або спільний простір імен хоста.

Ще одна поширена проблема — використання **дозвільного користувацького профілю** , скопійованого з якогось блогу чи внутрішнього обхідного рішення без ретельної перевірки. Команди іноді залишають майже всі небезпечні системні виклики лише тому, що профіль створювали з думкою «не дати програмі зламатися», а не «надати лише те, що їй справді потрібно». Третя хибна думка — вважати, що seccomp менш важливий для контейнерів без прав root. Насправді значна частина поверхні атаки ядра залишається актуальною, навіть коли процес не має UID 0.

## <span class="translation-source-anchor" id="abuse"></span>Зловживання

Якщо seccomp відсутній або значно послаблений, зловмисник може викликати системні виклики для створення просторів імен, розширити доступну поверхню атаки ядра через `bpf` або `perf_event_open`, зловживати `keyctl`, або поєднати ці шляхи системних викликів із небезпечними можливостями, як-от `CAP_SYS_ADMIN`. У багатьох реальних атаках seccomp — не єдиний відсутній засіб контролю, але його відсутність значно скорочує шлях експлуатації, оскільки усуває один із небагатьох механізмів захисту, здатних зупинити ризикований системний виклик ще до того, як почне діяти решта моделі привілеїв.

Найкорисніша практична перевірка — спробувати викликати саме ті сімейства системних викликів, які зазвичай блокують типові профілі. Якщо вони раптом працюють, рівень захищеності контейнера суттєво змінився:

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

Якщо наявний `CAP_SYS_ADMIN` або інша потужна можливість, перевірте, чи є seccomp єдиним відсутнім бар’єром перед зловживанням монтуванням:

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

На деяких цілях безпосередня користь полягає не в повному виході з контейнера, а в зборі інформації та розширенні поверхні атаки ядра. Ці команди допоможуть з’ясувати, чи доступні особливо чутливі шляхи системних викликів:

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

Якщо seccomp відсутній, а контейнер також має інші привілеї, саме тоді доречно перейти до конкретніших методів виходу з контейнера, описаних у застарілих матеріалах про втечу з контейнера.

### <span class="translation-source-anchor" id="повний-приклад-seccomp-був-єдиним-що-блокувало-unshare"></span><span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>Повний приклад: лише seccomp блокував `unshare`

У багатьох цілях практичний наслідок вимкнення seccomp полягає в тому, що системні виклики для створення просторів імен або монтування раптом починають працювати. Якщо контейнер також має `CAP_SYS_ADMIN`, може стати можливою така послідовність:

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

Саме по собі це ще не означає виходу на хост, але демонструє, що seccomp був бар’єром, який перешкоджав експлуатації, пов’язаній із монтуванням.

### <span class="translation-source-anchor" id="повний-приклад-seccomp-disabled--cgroup-v1-release_agent"></span><span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>Повний приклад: seccomp вимкнено + `release_agent` у cgroup v1

Якщо seccomp вимкнено, а контейнер може монтувати ієрархії cgroup v1, стає доступним метод `release_agent` з розділу про cgroups:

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

Це не експлойт, що спирається лише на seccomp. Суть у тому, що після переходу seccomp у неконфайнений режим ланцюжки виходу з контейнера з численними системними викликами, які раніше блокувалися, можуть почати працювати саме так, як описано.

## <span class="translation-source-anchor" id="checks"></span>Перевірки

Мета цих перевірок — з’ясувати, чи активний seccomp, чи використовується разом із ним `no_new_privs`, а також чи вказано в конфігурації середовища виконання явне вимкнення seccomp.

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

Що тут важливо:

- Ненульове значення `Seccomp` означає, що фільтрація активна; `0` зазвичай означає відсутність захисту seccomp.
- Якщо серед параметрів безпеки середовища виконання є `seccomp=unconfined`, робоче навантаження втратило один із найкорисніших засобів захисту на рівні системних викликів.
- `NoNewPrivs` — це не сам seccomp, але наявність обох параметрів зазвичай свідчить про ретельніше посилення захисту, ніж відсутність обох.

Якщо контейнер уже має підозрілі точки монтування, широкі повноваження або спільні простори імен хоста, а seccomp також працює в неконфайненому режимі, таке поєднання слід вважати серйозною ознакою можливого підвищення привілеїв. Контейнер усе ще може бути не таким, з якого легко вийти, але кількість точок входу в ядро, доступних зловмиснику, різко зросла.

## <span class="translation-source-anchor" id="типові-налаштування-runtime"></span><span class="translation-source-anchor" id="runtime-defaults"></span>Типові налаштування середовищ виконання

| Середовище виконання / платформа | Стан за замовчуванням | Поведінка за замовчуванням | Поширене послаблення вручну |
| --- | --- | --- | --- |
| Docker Engine | Зазвичай увімкнено за замовчуванням | Використовує вбудований профіль seccomp Docker за замовчуванням, якщо його не перевизначено | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | Зазвичай увімкнено за замовчуванням | Застосовує профіль seccomp середовища виконання за замовчуванням, якщо його не перевизначено | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **За замовчуванням не гарантовано** | Якщо `securityContext.seccompProfile` не задано, за замовчуванням використовується `Unconfined`, якщо kubelet не ввімкнув `--seccomp-default`; інакше потрібно явно задати `RuntimeDefault` або `Localhost` | `securityContext.seccompProfile.type: Unconfined`, відсутність налаштування seccomp у кластерах без `seccompDefault`, `privileged: true` |
| containerd / CRI-O у Kubernetes | Дотримується налаштувань вузла Kubernetes і Pod | Профіль середовища виконання використовується, коли Kubernetes запитує `RuntimeDefault` або коли ввімкнено встановлення значень seccomp за замовчуванням у kubelet | Так само, як у рядку Kubernetes; пряма конфігурація CRI/OCI також може повністю не містити налаштувань seccomp |

Саме поведінка Kubernetes найчастіше дивує операторів. У багатьох кластерах seccomp досі не налаштовано, якщо Pod не запитує його або kubelet не налаштовано використовувати `RuntimeDefault` за замовчуванням.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Документація ядра Linux: Seccomp BPF (SECure COMPuting with filters)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Документація Kubernetes: обмеження системних викликів контейнера за допомогою seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
