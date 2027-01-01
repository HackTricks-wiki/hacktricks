# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Посилення захисту самостійно розгорнутих LLM-систем інференсу

{{#include ../banners/hacktricks-training.md}}

Запуск локального сервера LLM для конфіденційних даних створює іншу поверхню атаки, ніж хмарні API: кінцеві точки інференсу й налагодження можуть розкрити промпти, стек обслуговування зазвичай відкриває зворотний проксі, а вузли пристроїв GPU надають доступ до великих поверхонь `ioctl()`. Якщо ви оцінюєте або розгортаєте локальну службу інференсу, перевірте щонайменше такі пункти.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Витік промптів через кінцеві точки налагодження та моніторингу

Ставтеся до API інференсу як до **чутливої до багатокористувацького доступу служби**. Маршрути налагодження або моніторингу можуть розкривати вміст промптів, стан слотів, метадані моделі або внутрішню інформацію про чергу.<sup>[[1]](#references)</sup>

У поточній версії `llama.cpp` `GET /slots` увімкнено типово, але зазвичай він повертає метрики обробки та параметри семплювання, а не повні промпти.<sup>[[2]](#references)[[5]](#references)</sup> Встановлення `LLAMA_SERVER_SLOTS_DEBUG` у ненульове значення знову розкриває промпти та згенерований текст у відповідях слотів.<sup>[[6]](#references)</sup> У спільних розгортаннях залишайте цю змінну невстановленою або задавайте їй нульове значення; сама лише доступність відповіді `/slots` не доводить розкриття промптів.<sup>[[6]](#references)[[1]](#references)</sup>

Для зняття відбитків методом чорної скриньки й тестування відкритих серверів моделей та пов’язаних служб ШІ див. [Відкриті автономно розміщені служби ШІ](AI-Exposed-Self-Hosted-AI-Services.md).

- Розмістіть зворотний проксі перед сервером інференсу й **забороніть усе за замовчуванням**.
- Дозволяйте лише точні комбінації HTTP-методу та шляху, потрібні клієнту або інтерфейсу користувача.
- За можливості вимикайте кінцеві точки інтроспекції безпосередньо в бекенді, наприклад за допомогою `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Прив’яжіть зворотний проксі до `127.0.0.1` і надайте до нього доступ через автентифікований транспорт, наприклад переадресацію локального порту SSH, замість публікації в локальній мережі.

Приклад списку дозволених маршрутів для nginx:

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Контейнери без привілеїв, без мережі та з UNIX-сокетами

Якщо демон інференсу підтримує прослуховування UNIX-сокета, надайте перевагу цьому варіанту перед TCP і запускайте контейнер в **ізольованому мережевому просторі імен без мережевого підключення**.<sup>[[9]](#references)</sup>

Приклад CUDA потребує згенерованої специфікації NVIDIA CDI та дозволів хостового пристрою для користувача, від імені якого працює контейнер. Явно виберіть один GPU, а не надавайте доступ до всіх GPU.<sup>[[7]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --device nvidia.com/gpu=0 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none` усуває вхідний і вихідний доступ через TCP/IP та позбавляє потреби у допоміжних засобах користувацького режиму, які інакше були б потрібні контейнерам без привілеїв.
- UNIX-сокет дає змогу використовувати дозволи POSIX і ACL для шляху до сокета як перший рівень контролю доступу.
- `--userns=keep-id` і Podman без привілеїв зменшують наслідки виходу з контейнера, оскільки root у контейнері — це не root на хості.
- Монтування моделей лише для читання зменшує ризик підміни моделей зсередини контейнера.

Для постійних розгортань ті самі обмеження можна задати як модулі Podman Quadlet. Якщо доступ до GPU надається через Container Device Interface, звузьте специфікацію пристроїв CDI настільки, наскільки можливо, замість надання доступу до всіх вузлів прискорювачів.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Мінімізація вузлів пристроїв GPU

Для інференсу з використанням GPU файли `/dev/nvidia*` є цінними локальними поверхнями атаки, оскільки вони відкривають доступ до великих обробників драйвера `ioctl()` і потенційно спільних шляхів керування пам’яттю GPU.<sup>[[1]](#references)</sup>

- Не залишайте `/dev/nvidia*` доступними для запису всім.
- Використовуйте `NVreg_DeviceFileUID/GID/Mode` і ACL для зіставлених користувачів для `/dev/nvidia[0-9]*` та `/dev/nvidiactl`, але окремо встановлюйте дозволи для `/dev/nvidia-uvm` і `/dev/nvidia-uvm-tools`, оскільки шлях їх створення через `nvidia-modprobe` не читає ці параметри модуля.<sup>[[8]](#references)[[1]](#references)</sup>
- Заблокуйте непотрібні модулі, як-от `nvidia_drm`, `nvidia_modeset` і `nvidia_peermem`, на безголових хостах для інференсу.
- Завантажуйте під час запуску лише потрібні модулі, замість того щоб дозволяти середовищу виконання за нагоди завантажувати їх за допомогою `modprobe` під час запуску інференсу.

Приклад файлу `/etc/modprobe.d/nvidia-devices.conf` для основних вузлів пристроїв NVIDIA:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Не вважайте, що наведені вище налаштування модуля захистили вузли UVM. Окремо встановіть для них режим доступу й ACL для зіставлених користувачів за допомогою правила або служби створення пристроїв, а потім перевірте фактичні дозволи після перезавантаження драйвера та перезапуску системи.<sup>[[8]](#references)[[1]](#references)</sup>

Один важливий момент перевірки — це **`/dev/nvidia-uvm`**. Навіть якщо робоче навантаження явно не використовує `cudaMallocManaged()`, для новіших середовищ виконання CUDA усе одно може знадобитися `nvidia-uvm`. Оскільки цей пристрій спільний і керує віртуальною пам’яттю GPU, розглядайте його як поверхню ризику витоку даних між орендарями. Якщо серверна частина інференсу це підтримує, Vulkan може бути цікавим компромісом, оскільки дає змогу взагалі не надавати контейнеру доступ до `nvidia-uvm`.<sup>[[1]](#references)</sup>

Про межі просторів імен і доступу до пристроїв див. [Безпека контейнерів](../linux-hardening/containers-namespaces/container-security/).

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Ізоляція LSM для робочих процесів інференсу

Для багаторівневого захисту процесу інференсу слід використовувати AppArmor/SELinux/seccomp:<sup>[[1]](#references)</sup>

- Дозволяйте лише ті спільні бібліотеки, шляхи до моделей, каталоги сокетів і вузли пристроїв GPU, які справді потрібні.
- Явно забороняйте небезпечні можливості, як-от `sys_admin`, `sys_module`, `sys_rawio` і `sys_ptrace`.
- Зробіть каталог моделей доступним лише для читання, а доступ на запис обмежте каталогами сокетів і кешу середовища виконання.
- Відстежуйте журнали відмов, оскільки вони надають корисні дані телеметрії для виявлення спроб сервера моделей або корисного навантаження після експлуатації вийти за межі очікуваної поведінки.

Приклад правил AppArmor для робочого процесу з GPU:

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Synacktiv — детальний огляд розгортання локального сервера LLM із низькими привілеями](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [README сервера llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Quadlet-файли Podman: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [Специфікація інтерфейсу пристроїв контейнерів CNCF (CDI)](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — типово ввімкнути моніторинг слотів із відповіддю лише з метриками](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — серіалізація слотів і керування доступом у режимі налагодження](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — підтримка CDI](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — ініціалізація прав доступу до вузлів пристроїв і створення UVM](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Запуск Podman — мережеві простори імен і доступ до пристроїв](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
