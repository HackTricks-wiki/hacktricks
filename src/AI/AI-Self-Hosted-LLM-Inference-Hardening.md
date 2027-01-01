# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Zabezpieczanie samodzielnie hostowanego wnioskowania LLM

{{#include ../banners/hacktricks-training.md}}

Uruchomienie lokalnego serwera LLM do obsługi poufnych danych tworzy inną powierzchnię ataku niż korzystanie z interfejsów API hostowanych w chmurze: punkty końcowe wnioskowania i debugowania mogą ujawniać prompty, stos obsługujący model zwykle udostępnia odwrotny serwer proxy, a węzły urządzeń GPU dają dostęp do rozbudowanych powierzchni `ioctl()`. Jeśli oceniasz lub wdrażasz lokalną usługę wnioskowania, sprawdź co najmniej następujące kwestie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Wyciek promptów przez punkty końcowe debugowania i monitorowania

Traktuj API inferencji jako **usługę wrażliwą na dostęp wielu użytkowników**. Trasy debugowania lub monitorowania mogą ujawniać treść promptów, stan slotów, metadane modelu lub informacje o wewnętrznej kolejce.<sup>[[1]](#references)</sup>

W aktualnej wersji `llama.cpp` `GET /slots` jest domyślnie włączone, ale zwykle zwraca metryki przetwarzania i ustawienia próbkowania, a nie pełne prompty.<sup>[[2]](#references)[[5]](#references)</sup> Ustawienie `LLAMA_SERVER_SLOTS_DEBUG` na wartość niezerową ponownie ujawnia prompty i wygenerowany tekst w odpowiedziach slotów.<sup>[[6]](#references)</sup> W środowiskach współdzielonych pozostaw tę zmienną nieustawioną lub ustaw ją na zero; sama dostępność odpowiedzi `/slots` nie dowodzi ujawnienia promptów.<sup>[[6]](#references)[[1]](#references)</sup>

Aby przeprowadzać rozpoznanie metodą czarnej skrzynki i testować ujawnione środowiska uruchomieniowe modeli oraz powiązane usługi AI, sprawdź [Ujawnione samodzielnie hostowane usługi AI](AI-Exposed-Self-Hosted-AI-Services.md).

- Umieść odwrotny serwer proxy przed serwerem wnioskowania i **domyślnie odmawiaj dostępu**.
- Dodaj do listy dozwolonych wyłącznie dokładne kombinacje metody HTTP i ścieżki wymagane przez klienta/interfejs użytkownika.
- W miarę możliwości wyłączaj punkty końcowe introspekcji bezpośrednio w zapleczu, na przykład za pomocą `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Powiąż odwrotny serwer proxy z `127.0.0.1` i udostępniaj go przez uwierzytelniony transport, taki jak lokalne przekierowanie portu SSH, zamiast publikować go w sieci LAN.

Przykładowa lista dozwolonych reguł dla nginx:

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

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Kontenery bez uprawnień administratora, bez sieci i z gniazdami UNIX

Jeśli demon inferencji obsługuje nasłuchiwanie na gnieździe UNIX, wybierz je zamiast TCP i uruchom kontener w **izolowanej przestrzeni nazw sieciowych, bez łączności sieciowej**.<sup>[[9]](#references)</sup>

Przykład CUDA wymaga wygenerowanej specyfikacji NVIDIA CDI oraz uprawnień hosta do urządzeń dla mapowanego użytkownika kontenera. Wybierz jawnie jeden procesor GPU zamiast udostępniać wszystkie procesory GPU.<sup>[[7]](#references)</sup>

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
- `--network none` usuwa ekspozycję na przychodzący i wychodzący ruch TCP/IP oraz eliminuje potrzebę stosowania pomocników działających w trybie użytkownika, których w przeciwnym razie wymagałyby kontenery bez uprawnień administratora.
- Gniazdo UNIX pozwala użyć uprawnień POSIX/ACL do ścieżki gniazda jako pierwszej warstwy kontroli dostępu.
- `--userns=keep-id` i Podman działający bez uprawnień administratora ograniczają skutki ucieczki z kontenera, ponieważ administrator kontenera nie jest administratorem hosta.
- Montowanie modeli tylko do odczytu zmniejsza ryzyko ich modyfikacji z poziomu kontenera.

W przypadku wdrożeń trwałych te same ograniczenia można wyrazić za pomocą jednostek Podman Quadlet. Jeśli dostęp do GPU jest delegowany za pośrednictwem interfejsu Container Device Interface, specyfikacja urządzeń CDI powinna być możliwie wąska, zamiast obejmować wszystkie węzły akceleratorów.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Ograniczanie liczby węzłów urządzeń GPU

W przypadku wnioskowania wspomaganego przez GPU pliki `/dev/nvidia*` stanowią cenne lokalne powierzchnie ataku, ponieważ udostępniają rozbudowane procedury obsługi sterownika `ioctl()` i potencjalnie współdzielone ścieżki zarządzania pamięcią GPU.<sup>[[1]](#references)</sup>

- Nie pozostawiaj plików `/dev/nvidia*` z prawem zapisu dla wszystkich.
- Użyj `NVreg_DeviceFileUID/GID/Mode` oraz list ACL dla mapowanych użytkowników w przypadku `/dev/nvidia[0-9]*` i `/dev/nvidiactl`, ale osobno wymuś uprawnienia dla `/dev/nvidia-uvm` i `/dev/nvidia-uvm-tools`, ponieważ ścieżka tworzenia tych urządzeń przez `nvidia-modprobe` nie odczytuje tych parametrów modułu.<sup>[[8]](#references)[[1]](#references)</sup>
- Umieść na czarnej liście niepotrzebne moduły, takie jak `nvidia_drm`, `nvidia_modeset` i `nvidia_peermem`, na hostach bez interfejsu graficznego używanych do inferencji.
- Wczytuj przy uruchamianiu tylko wymagane moduły, zamiast pozwalać środowisku wykonawczemu na ich doraźne ładowanie za pomocą `modprobe` podczas inicjowania inferencji.

Przykładowy plik `/etc/modprobe.d/nvidia-devices.conf` dla głównych węzłów urządzeń NVIDIA:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Nie zakładaj, że powyższe ustawienia modułu zabezpieczyły węzły UVM. Osobno wymuś ich tryb dostępu i listy ACL dla mapowanych użytkowników za pomocą reguły lub usługi tworzenia urządzeń, a następnie zweryfikuj efektywne uprawnienia po ponownym załadowaniu sterownika i po ponownym uruchomieniu systemu.<sup>[[8]](#references)[[1]](#references)</sup>

Ważnym elementem przeglądu jest **`/dev/nvidia-uvm`**. Nawet jeśli obciążenie nie korzysta jawnie z `cudaMallocManaged()`, nowsze środowiska wykonawcze CUDA mogą nadal wymagać `nvidia-uvm`. Ponieważ to urządzenie jest współdzielone i obsługuje zarządzanie pamięcią wirtualną GPU, należy traktować je jako powierzchnię ryzyka ujawnienia danych między dzierżawcami. Jeśli zaplecze inferencyjne to obsługuje, zaplecze Vulkan może stanowić interesujący kompromis, ponieważ może całkowicie wyeliminować konieczność udostępniania kontenerowi `nvidia-uvm`.<sup>[[1]](#references)</sup>

Informacje o granicach przestrzeni nazw i dostępu do urządzeń znajdziesz w sekcji [Bezpieczeństwo kontenerów](../linux-hardening/containers-namespaces/container-security/).

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Ograniczanie procesów roboczych inferencji za pomocą LSM

Należy stosować AppArmor/SELinux/seccomp jako dodatkową warstwę ochrony procesu inferencji:<sup>[[1]](#references)</sup>

- Zezwalaj wyłącznie na dostęp do wymaganych bibliotek współdzielonych, ścieżek modeli, katalogu gniazd i węzłów urządzeń GPU.
- Jawnie zabroń niebezpiecznych uprawnień, takich jak `sys_admin`, `sys_module`, `sys_rawio` i `sys_ptrace`.
- Ustaw katalog modelu jako tylko do odczytu, a zapisywanie ogranicz wyłącznie do katalogów gniazd i pamięci podręcznej środowiska wykonawczego.
- Monitoruj logi odmów dostępu, ponieważ dostarczają przydatnych danych telemetrycznych do wykrywania prób ucieczki z oczekiwanego środowiska przez serwer modelu lub ładunek uruchomiony po wykorzystaniu podatności.

Przykładowe reguły AppArmor dla procesu roboczego korzystającego z GPU:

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

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Synacktiv - szczegółowa analiza wdrożenia lokalnego serwera LLM o ograniczonych uprawnieniach](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [Plik README serwera llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Quadlety Podmana: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [Specyfikacja Container Device Interface (CDI) CNCF](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — domyślne włączenie monitorowania slotów z odpowiedzią zawierającą wyłącznie metryki](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — serializacja slotów i sterowanie dostępnością w trybie debugowania](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — obsługa CDI](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — inicjalizacja uprawnień węzłów urządzeń i tworzenie UVM](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Uruchamianie Podmana — przestrzenie nazw sieci i dostęp do urządzeń](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
