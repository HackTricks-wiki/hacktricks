# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Omówienie

**seccomp** to mechanizm, który pozwala jądru stosować filtr do wywołań systemowych, które może wykonywać proces. W środowiskach konteneryzowanych seccomp jest zwykle używany w trybie filtrowania, dzięki czemu proces nie jest po prostu ogólnie oznaczany jako „ograniczony”, lecz podlega konkretnej polityce dotyczącej wywołań systemowych. Ma to znaczenie, ponieważ wiele ataków polegających na wydostaniu się z kontenera wymaga dostępu do bardzo konkretnych interfejsów jądra. Jeśli proces nie może pomyślnie wykonać odpowiednich wywołań systemowych, znika cała klasa ataków, zanim w ogóle znaczenie nabiorą niuanse dotyczące przestrzeni nazw czy uprawnień.

Najprostszy model myślowy jest następujący: przestrzenie nazw określają **co proces może zobaczyć**, uprawnienia określają **jakich uprzywilejowanych działań proces może nominalnie próbować dokonać**, a seccomp określa **czy jądro w ogóle zaakceptuje punkt wejścia wywołania systemowego dla próby wykonania danego działania**. Dlatego seccomp często zapobiega atakom, które na podstawie samych uprawnień wydawałyby się możliwe.

## <span class="translation-source-anchor" id="security-impact"></span>Wpływ na bezpieczeństwo

Do wielu niebezpiecznych funkcji jądra można uzyskać dostęp tylko za pomocą stosunkowo niewielkiego zestawu wywołań systemowych. Przykłady istotne przy zabezpieczaniu kontenerów to między innymi `mount`, `unshare`, `clone` lub `clone3` z określonymi flagami, `bpf`, `ptrace`, `keyctl` i `perf_event_open`. Atakujący, który może wykonywać te wywołania systemowe, może być w stanie tworzyć nowe przestrzenie nazw, manipulować podsystemami jądra lub uzyskiwać dostęp do obszaru podatnego na ataki, którego zwykły kontener aplikacji w ogóle nie potrzebuje.

Dlatego domyślne profile seccomp środowiska uruchomieniowego są tak ważne. Nie są jedynie „dodatkową ochroną”. W wielu środowiskach to one decydują o tym, czy kontener może korzystać z szerokiego zakresu funkcji jądra, czy też jego dostęp do wywołań systemowych jest ograniczony do zestawu bliższego rzeczywistym potrzebom aplikacji.

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>Tryby i tworzenie filtrów

Historycznie seccomp oferował tryb ścisły, w którym dostępny pozostawał tylko niewielki zestaw wywołań systemowych, ale trybem istotnym dla współczesnych środowisk uruchomieniowych kontenerów jest tryb filtrowania seccomp, często nazywany **seccomp-bpf**. W tym modelu jądro ocenia program filtrujący, który decyduje, czy wywołanie systemowe należy dopuścić, odrzucić z kodem błędu errno, przechwycić, rejestrować, czy zakończyć proces.<sup>[[1]](#references)</sup> Środowiska uruchomieniowe kontenerów korzystają z tego mechanizmu, ponieważ jest on wystarczająco elastyczny, by blokować całe klasy niebezpiecznych wywołań systemowych, a zarazem umożliwiać normalne działanie aplikacji.

Dwa przykłady niskopoziomowe pomagają zrozumieć działanie mechanizmu i pokazują, że nie jest on magiczny. Tryb ścisły ilustruje starszy model, w którym „pozostaje tylko minimalny zestaw wywołań systemowych”:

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

Końcowe `open` powoduje zakończenie procesu, ponieważ nie należy do minimalnego zestawu dozwolonego w trybie ścisłym.

Przykład filtra libseccomp lepiej pokazuje nowoczesny model polityki:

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

Taki model polityki większość czytelników powinna mieć na myśli, mówiąc o profilach seccomp środowiska uruchomieniowego.

## <span class="translation-source-anchor" id="lab"></span>Laboratorium

Prostym sposobem sprawdzenia, czy seccomp jest aktywny w kontenerze, jest:

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

Możesz też spróbować operacji, które domyślne profile zazwyczaj ograniczają:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

Jeśli kontener działa ze standardowym domyślnym profilem seccomp, operacje typu `unshare` są często blokowane. To przydatna demonstracja, ponieważ pokazuje, że nawet jeśli narzędzie działające w przestrzeni użytkownika znajduje się w obrazie, ścieżka jądra, której potrzebuje, może być niedostępna.
Jeśli kontener działa ze standardowym domyślnym profilem seccomp, operacje typu `unshare` są często blokowane, nawet jeśli narzędzie działające w przestrzeni użytkownika znajduje się w obrazie.

Aby ogólniej sprawdzić stan procesu, uruchom:

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-usage"></span>Korzystanie ze środowisk uruchomieniowych

Docker obsługuje zarówno domyślne, jak i niestandardowe profile seccomp i pozwala administratorom je wyłączyć za pomocą `--security-opt seccomp=unconfined`.<sup>[[2]](#references)</sup> Podobną obsługę oferuje Podman i często łączy seccomp z wykonywaniem bez uprawnień roota, co stanowi bardzo rozsądne ustawienie domyślne. Kubernetes udostępnia seccomp za pośrednictwem konfiguracji obciążenia, gdzie `RuntimeDefault` jest zazwyczaj rozsądnym ustawieniem bazowym, a `Unconfined` należy traktować jako wyjątek wymagający uzasadnienia, a nie wygodny przełącznik.<sup>[[3]](#references)</sup>

W środowiskach opartych na containerd i CRI-O ścieżka jest bardziej złożona, ale zasada pozostaje taka sama: silnik wyższego poziomu lub orkiestrator decyduje, co ma się wydarzyć, a środowisko uruchomieniowe ostatecznie instaluje wynikową politykę seccomp dla procesu kontenera. Wynik nadal zależy od końcowej konfiguracji środowiska uruchomieniowego przekazywanej do jądra.

### <span class="translation-source-anchor" id="custom-policy-example"></span>Przykład niestandardowej polityki

Docker i podobne silniki mogą wczytać niestandardowy profil seccomp z pliku JSON. Minimalny przykład, który blokuje `chmod`, a zezwala na wszystko inne, wygląda tak:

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

Zastosuj za pomocą:

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

Polecenie kończy się błędem `Operation not permitted`, co pokazuje, że ograniczenie wynika z polityki wywołań systemowych, a nie tylko ze zwykłych uprawnień do plików. W rzeczywistym utwardzaniu zabezpieczeń listy dozwolonych operacji są zazwyczaj skuteczniejsze niż liberalne ustawienia domyślne z krótką listą blokowanych operacji.

## <span class="translation-source-anchor" id="misconfigurations"></span>Błędna konfiguracja

Najbardziej rażącym błędem jest ustawienie seccomp na **unconfined** , ponieważ aplikacja nie działała przy domyślnej polityce. To częste podczas diagnozowania problemów i bardzo niebezpieczne jako trwałe rozwiązanie. Po usunięciu filtra ponownie staje się dostępnych wiele mechanizmów ucieczki opartych na wywołaniach systemowych, zwłaszcza gdy obecne są również potężne uprawnienia lub współdzielenie przestrzeni nazw hosta.

Innym częstym problemem jest użycie **niestandardowego, liberalnego profilu** , skopiowanego z jakiegoś bloga lub wewnętrznego obejścia bez dokładnego sprawdzenia. Zespoły czasami pozostawiają niemal wszystkie niebezpieczne wywołania systemowe, ponieważ profil przygotowano z myślą o „tym, by aplikacja przestała się psuć”, a nie o „przyznaniu tylko tych uprawnień, których aplikacja rzeczywiście potrzebuje”. Trzecim błędnym przekonaniem jest założenie, że seccomp ma mniejsze znaczenie w kontenerach działających bez uprawnień roota. W rzeczywistości znaczna część powierzchni ataku jądra pozostaje istotna nawet wtedy, gdy proces nie działa z UID 0.

## <span class="translation-source-anchor" id="abuse"></span>Nadużycie

Jeśli seccomp jest nieobecny lub znacznie osłabiony, atakujący może być w stanie wywoływać wywołania systemowe tworzące przestrzenie nazw, rozszerzać dostępną powierzchnię ataku na jądro za pomocą `bpf` lub `perf_event_open`, nadużywać `keyctl`, lub łączyć te ścieżki wywołań systemowych z niebezpiecznymi uprawnieniami, takimi jak `CAP_SYS_ADMIN`. W wielu rzeczywistych atakach seccomp nie jest jedynym brakującym zabezpieczeniem, ale jego brak znacząco skraca ścieżkę wykorzystania luki, ponieważ usuwa jedną z niewielu ochron, które mogą zablokować ryzykowne wywołanie systemowe, zanim w grę wejdzie reszta modelu uprawnień.

Najbardziej przydatny praktyczny test polega na wypróbowaniu dokładnych rodzin wywołań systemowych, które zwykle blokują domyślne profile. Jeśli nagle działają, poziom zabezpieczeń kontenera uległ znaczącej zmianie:

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

Jeśli dostępne jest `CAP_SYS_ADMIN` lub inne silne uprawnienie, sprawdź, czy seccomp jest jedyną brakującą barierą przed nadużyciami wykorzystującymi montowanie:

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

W przypadku niektórych celów bezpośrednią korzyścią nie jest pełne wydostanie się z kontenera, lecz zbieranie informacji i rozszerzenie powierzchni ataku na jądro. Te polecenia pomagają ustalić, czy dostępne są szczególnie wrażliwe ścieżki wywołań systemowych:

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

Jeśli seccomp jest nieobecny, a kontener jest również uprzywilejowany na inne sposoby, wtedy warto przejść do bardziej szczegółowych technik wydostania się z kontenera, opisanych już na starszych stronach poświęconych ucieczkom z kontenerów.

### <span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>Pełny przykład: seccomp był jedyną barierą blokującą `unshare`

W przypadku wielu celów praktycznym skutkiem usunięcia seccomp jest to, że nagle zaczynają działać wywołania systemowe tworzące przestrzenie nazw lub montujące. Jeśli kontener ma również `CAP_SYS_ADMIN`, możliwa może stać się następująca sekwencja:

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

Samo w sobie nie oznacza to jeszcze wydostania się na hosta, ale pokazuje, że seccomp stanowił barierę uniemożliwiającą wykorzystanie luk związanych z montowaniem.

### <span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>Pełny przykład: seccomp wyłączony + `release_agent` w cgroup v1

Jeśli seccomp jest wyłączony, a kontener może montować hierarchie cgroup v1, dostępna staje się technika `release_agent` opisana w sekcji dotyczącej cgroups:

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

Nie jest to exploit wykorzystujący wyłącznie seccomp. Chodzi o to, że po wyłączeniu ograniczeń seccomp łańcuchy wydostania się z kontenera, intensywnie wykorzystujące wywołania systemowe i wcześniej blokowane, mogą zacząć działać dokładnie tak, jak opisano.

## <span class="translation-source-anchor" id="checks"></span>Kontrole

Celem tych kontroli jest ustalenie, czy seccomp jest w ogóle aktywny, czy towarzyszy mu `no_new_privs` oraz czy konfiguracja środowiska uruchomieniowego wskazuje na jawne wyłączenie seccomp.

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

Na co warto zwrócić uwagę:

- Niezerowa wartość `Seccomp` oznacza, że filtrowanie jest aktywne; wartość `0` zwykle oznacza brak ochrony seccomp.
- Jeśli opcje zabezpieczeń środowiska uruchomieniowego zawierają `seccomp=unconfined`, obciążenie utraciło jedną z najbardziej przydatnych zabezpieczeń na poziomie wywołań systemowych.
- `NoNewPrivs` to nie sam seccomp, ale obecność obu tych ustawień zwykle wskazuje na staranniejsze podejście do wzmacniania zabezpieczeń niż brak ich obu.

Jeśli kontener ma już podejrzane montowania, szerokie uprawnienia lub współdzielone przestrzenie nazw hosta, a seccomp jest dodatkowo nieograniczony, taką kombinację należy traktować jako poważny sygnał eskalacji. Kontener nadal może nie być łatwy do przejęcia, ale liczba punktów wejścia do jądra dostępnych dla atakującego gwałtownie wzrosła.

## <span class="translation-source-anchor" id="runtime-defaults"></span>Domyślne ustawienia środowiska uruchomieniowego

| Środowisko uruchomieniowe / platforma | Stan domyślny | Domyślne działanie | Typowe ręczne osłabianie zabezpieczeń |
| --- | --- | --- | --- |
| Docker Engine | Zwykle domyślnie włączone | Używa wbudowanego domyślnego profilu seccomp Dockera, chyba że zostanie on zastąpiony | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | Zwykle domyślnie włączone | Stosuje domyślny profil seccomp środowiska uruchomieniowego, chyba że zostanie on zastąpiony | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **Domyślnie nie jest to gwarantowane** | Jeśli `securityContext.seccompProfile` nie jest ustawione, wartością domyślną jest `Unconfined`, chyba że kubelet włącza `--seccomp-default`; w przeciwnym razie należy jawnie ustawić `RuntimeDefault` lub `Localhost` | `securityContext.seccompProfile.type: Unconfined`, pozostawienie seccomp nieustawionego w klastrach bez `seccompDefault`, `privileged: true` |
| containerd / CRI-O w Kubernetes | Uwzględnia ustawienia węzła i Poda w Kubernetes | Profil środowiska uruchomieniowego jest używany, gdy Kubernetes żąda `RuntimeDefault` lub gdy włączone jest domyślne ustawianie seccomp przez kubelet | Tak samo jak w wierszu dotyczącym Kubernetes; bezpośrednia konfiguracja CRI/OCI może również całkowicie pomijać seccomp |

Zachowanie Kubernetes najczęściej zaskakuje administratorów. W wielu klastrach seccomp nadal nie jest ustawiony, chyba że zażąda tego Pod lub kubelet skonfigurowano tak, aby domyślnie ustawiać `RuntimeDefault`.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Dokumentacja jądra Linuksa: Seccomp BPF (SECure COMPuting with filters)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Dokumentacja Kubernetes: Ograniczanie wywołań systemowych kontenera za pomocą seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
