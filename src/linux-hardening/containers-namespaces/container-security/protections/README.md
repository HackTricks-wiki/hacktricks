# <span class="translation-source-anchor" id="container-protections-overview"></span>Przegląd zabezpieczeń kontenerów

{{#include ../../../../banners/hacktricks-training.md}}

Najważniejsza idea związana z zabezpieczaniem kontenerów jest taka, że nie istnieje pojedynczy mechanizm o nazwie „bezpieczeństwo kontenerów”. Izolacja kontenerów, o której mówią ludzie, jest w rzeczywistości wynikiem współdziałania kilku mechanizmów bezpieczeństwa i zarządzania zasobami w systemie Linux. Jeśli dokumentacja opisuje tylko jeden z nich, czytelnicy mają tendencję do przeceniania jego skuteczności. Jeśli dokumentacja wymienia je wszystkie, ale nie wyjaśnia, jak ze sobą współdziałają, czytelnicy dostają katalog nazw, ale nie uzyskują rzeczywistego modelu. Ta sekcja ma na celu uniknięcie obu tych błędów.

W centrum tego modelu znajdują się **przestrzenie nazw (namespaces)**, które izolują to, co może zobaczyć obciążenie. Zapewniają one procesowi prywatny lub częściowo prywatny widok punktów montowania systemu plików, PID-ów, sieci, obiektów IPC, nazw hostów, mapowań użytkowników/grup, ścieżek cgroup oraz niektórych zegarów. Same przestrzenie nazw nie decydują jednak o tym, co proces może robić. Tę rolę pełnią kolejne warstwy. <sup>[[1]](#references)</sup>

**cgroups** zarządzają zużyciem zasobów. Nie stanowią przede wszystkim granicy izolacji w tym samym sensie co przestrzenie nazw montowań lub PID-ów, ale są kluczowe z punktu widzenia działania, ponieważ ograniczają pamięć, CPU, PID-y, operacje wejścia/wyjścia oraz dostęp do urządzeń. Mają też znaczenie dla bezpieczeństwa, ponieważ historyczne techniki wydostawania się z kontenerów wykorzystywały zapisywalne funkcje cgroup, zwłaszcza w środowiskach cgroup v1. <sup>[[2]](#references)</sup>

**Możliwości (capabilities)** dzielą dawny model wszechpotężnego użytkownika root na mniejsze jednostki uprawnień. Ma to fundamentalne znaczenie dla kontenerów, ponieważ wiele obciążeń nadal działa jako UID 0 wewnątrz kontenera. Pytanie nie brzmi więc tylko „czy proces działa jako root?”, ale raczej „które możliwości zachował, w jakich przestrzeniach nazw i przy jakich ograniczeniach seccomp oraz MAC?”. Dlatego proces root w jednym kontenerze może być stosunkowo ograniczony, podczas gdy proces root w innym kontenerze może w praktyce być niemal nieodróżnialny od użytkownika root na hoście. <sup>[[3]](#references)</sup>

**seccomp** filtruje wywołania systemowe i zmniejsza powierzchnię ataku jądra udostępnioną obciążeniu. Często właśnie ten mechanizm blokuje niebezpieczne wywołania, takie jak `unshare`, `mount`, `keyctl` i inne wywołania systemowe wykorzystywane w łańcuchach wydostawania się z kontenera, gdy aktywny profil ich zabrania. Nawet jeśli proces ma możliwość, która w innych warunkach pozwalałaby na daną operację, seccomp może nadal zablokować ścieżkę wywołania systemowego, zanim jądro w pełni ją przetworzy. <sup>[[4]](#references)</sup>

**AppArmor** i **SELinux** dodają obowiązkową kontrolę dostępu (MAC) do standardowych kontroli systemu plików i uprawnień. Są one szczególnie ważne, ponieważ nadal mają znaczenie nawet wtedy, gdy kontener ma więcej możliwości, niż powinien. Obciążenie może mieć teoretyczne uprawnienia do podjęcia próby wykonania danej czynności, ale mimo to może nie móc jej przeprowadzić, ponieważ jego etykieta lub profil zabrania dostępu do odpowiedniej ścieżki, obiektu lub operacji.

Na koniec istnieją dodatkowe warstwy wzmacniania zabezpieczeń, którym poświęca się mniej uwagi, ale które regularnie mają znaczenie w rzeczywistych atakach: `no_new_privs`, maskowane ścieżki procfs, ścieżki systemowe tylko do odczytu, główne systemy plików tylko do odczytu oraz starannie dobrane ustawienia domyślne środowiska uruchomieniowego. Mechanizmy te często powstrzymują „ostatni etap” naruszenia bezpieczeństwa, zwłaszcza gdy atakujący próbuje przekształcić wykonanie kodu w szersze podniesienie uprawnień.

Pozostała część tego folderu dokładniej omawia każdy z tych mechanizmów, w tym to, co faktycznie robi prymityw jądra, jak obserwować go lokalnie, jak korzystają z niego popularne środowiska uruchomieniowe oraz jak operatorzy przypadkowo osłabiają jego działanie.

## <span class="translation-source-anchor" id="read-next"></span>Przeczytaj dalej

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

Wiele rzeczywistych sposobów wydostania się z kontenera zależy również od tego, jakie zasoby hosta zostały zamontowane w obciążeniu, dlatego po zapoznaniu się z podstawowymi zabezpieczeniami warto przejść dalej do:

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [namespaces(7) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Grupa kontrolna v2 — dokumentacja jądra Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF — dokumentacja jądra Linux](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
