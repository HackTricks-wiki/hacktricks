# <span class="translation-source-anchor" id="cgroup-namespace"></span>Przestrzeń nazw cgroup

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Omówienie

Przestrzeń nazw cgroup nie zastępuje cgroups i sama nie egzekwuje limitów zasobów. Zmienia natomiast **sposób, w jaki hierarchia cgroup jest widoczna** dla procesu. Innymi słowy, wirtualizuje widoczne informacje o ścieżkach cgroup, dzięki czemu obciążenie widzi widok ograniczony do kontenera, a nie pełną hierarchię hosta.

Jest to przede wszystkim funkcja ograniczająca widoczność i ilość ujawnianych informacji. Pomaga sprawić, by środowisko wyglądało na samowystarczalne, i ujawnia mniej informacji o układzie cgroup hosta. Może się to wydawać niewielką zmianą, ale nadal ma znaczenie, ponieważ niepotrzebny wgląd w strukturę hosta może ułatwić rozpoznanie i uprościć łańcuchy exploitów zależnych od środowiska.

## <span class="translation-source-anchor" id="operation"></span>Działanie

Bez prywatnej przestrzeni nazw cgroup proces może widzieć ścieżki cgroup odnoszące się do hosta, które ujawniają większą część hierarchii maszyny, niż jest to potrzebne. W prywatnej przestrzeni nazw cgroup `/proc/self/cgroup` i powiązane obserwacje są bardziej ograniczone do widoku samego kontenera. Jest to szczególnie przydatne we współczesnych stosach środowisk uruchomieniowych, które mają zapewnić obciążeniu czystsze środowisko, ujawniające mniej informacji o hoście.

Wirtualizacja wpływa również na `/proc/<pid>/mountinfo`, a nie tylko na `/proc/<pid>/cgroup`. Gdy odczytujesz informacje o innym procesie z perspektywy innej przestrzeni nazw cgroup, ścieżki spoza katalogu głównego twojej przestrzeni nazw są wyświetlane z początkowymi komponentami `../`, co stanowi przydatną wskazówkę, że zaglądasz poza przydzielone poddrzewo. Przydatna wskazówka dotycząca laboratoriów i działań po uzyskaniu dostępu: nowo utworzona przestrzeń nazw cgroup często wymaga **ponownego zamontowania cgroupfs z poziomu tej przestrzeni nazw** , zanim `mountinfo` będzie poprawnie odzwierciedlać nowy katalog główny. W przeciwnym razie nadal możesz zobaczyć katalog główny montowania, taki jak `/..`, co oznacza, że odziedziczone montowanie nadal udostępnia widok zakorzeniony w katalogu nadrzędnym, mimo że sama przestrzeń nazw już się zmieniła.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Laboratorium

Możesz sprawdzić przestrzeń nazw cgroup za pomocą:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

Jeśli chcesz, aby `mountinfo` wyraźniej pokazywał nowy katalog główny przestrzeni nazw cgroup, zamontuj ponownie system plików cgroup z poziomu nowej przestrzeni nazw i porównaj wyniki:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Porównaj też działanie środowiska uruchomieniowego za pomocą:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

Zmiana dotyczy głównie tego, co proces może zobaczyć, a nie tego, czy egzekwowanie ograniczeń cgroup jest dostępne.

## <span class="translation-source-anchor" id="security-impact"></span>Wpływ na bezpieczeństwo

Przestrzeń nazw cgroup najlepiej rozumieć jako **warstwę wzmacniającą ochronę przez ograniczenie widoczności**. Sama w sobie nie powstrzyma ucieczki z kontenera, jeśli ma on zapisywalne montowania cgroup, szerokie uprawnienia lub niebezpieczne środowisko cgroup v1. Jeśli jednak współdzielona jest przestrzeń nazw cgroup hosta, proces uzyskuje więcej informacji o organizacji systemu i może mu być łatwiej dopasować ścieżki cgroup odnoszące się do hosta do innych obserwacji.

W przypadku **cgroup v2** przestrzeń nazw zaczyna mieć nieco większe znaczenie, ponieważ reguły delegowania są bardziej rygorystyczne. Jeśli hierarchia jest zamontowana z `nsdelegate`, jądro traktuje przestrzenie nazw cgroup jako granice delegowania: pliki sterujące przodków powinny pozostać poza zasięgiem delegowanego, a zapisy w katalogu głównym przestrzeni nazw są ograniczone do plików bezpiecznych przy delegowaniu, takich jak `cgroup.procs`, `cgroup.threads` i `cgroup.subtree_control`.<sup>[[2]](#references)</sup> Samo w sobie nie sprawia to jednak, że przestrzeń nazw staje się prymitywem umożliwiającym ucieczkę, ale zmienia zakres informacji, które może sprawdzić przejęte obciążenie, oraz miejsca, w których może bezpiecznie tworzyć podgrupy cgroup.

Dlatego choć ta przestrzeń nazw rzadko odgrywa główną rolę w opisach ucieczek z kontenerów, nadal przyczynia się do szerszego celu, jakim jest ograniczenie wycieku informacji o hoście i kontrolowanie delegowania cgroup.

## <span class="translation-source-anchor" id="abuse"></span>Nadużycie

Bezpośrednia wartość w kontekście nadużyć polega głównie na rozpoznaniu. Jeśli współdzielona jest przestrzeń nazw cgroup hosta, porównaj widoczne ścieżki i poszukaj szczegółów hierarchii ujawniających informacje o hoście:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Jeśli dostępne są również zapisywalne ścieżki cgroup, połącz tę widoczność z wyszukiwaniem niebezpiecznych starszych interfejsów:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

Sama przestrzeń nazw rzadko umożliwia natychmiastową ucieczkę, ale często ułatwia rozpoznanie środowiska przed testowaniem mechanizmów nadużyć opartych na cgroup.

Szybkie sprawdzenie rzeczywistej konfiguracji środowiska uruchomieniowego pomaga też ustalić priorytety ścieżki ataku. Docker udostępnia `--cgroupns=host|private`, a Podman obsługuje `host`, `private`, `container:<id>` i `ns:<path>`. W przypadku Podmana domyślnie jest to zwykle **`host` w cgroup v1** oraz **`private` w cgroup v2**, więc samo ustalenie wersji cgroup już podpowiada, jakiego ustawienia przestrzeni nazw można się spodziewać, zanim jeszcze sprawdzisz pełną konfigurację OCI.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Rozpoznanie w nowoczesnym v2: czy to delegowane poddrzewo?

We współczesnych hostach interesujące pytanie często nie dotyczy `release_agent`, lecz tego, czy bieżący proces znajduje się w delegowanym poddrzewie **cgroup v2** z wystarczającą widocznością lub prawami zapisu, by tworzyć zagnieżdżone grupy:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Przydatna interpretacja:

- `cgroup2fs` oznacza, że znajdujesz się w ujednoliconej hierarchii v2, więc klasyczne łańcuchy `release_agent` charakterystyczne wyłącznie dla v1 nie powinny być pierwszym podejrzewanym mechanizmem.
- `cgroup.controllers` pokazuje, które kontrolery są dostępne z poziomu katalogu nadrzędnego, a zatem jakie kontrolery bieżące poddrzewo może potencjalnie udostępnić grupom potomnym.
- `cgroup.subtree_control` pokazuje, które kontrolery są faktycznie włączone dla potomków.
- `cgroup.events` udostępnia wartość `populated=0/1`, przydatną do sprawdzania, czy poddrzewo stało się puste, ale **nie** jest mechanizmem umożliwiającym wykonywanie kodu na hoście, takim jak `release_agent` w wersji v1.

Jeśli masz już wystarczające uprawnienia, by bezpośrednio sprawdzić przestrzeń nazw innego procesu, porównaj widoki za pomocą:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Odziedziczone deskryptory migracji cgroup v2

**Deskryptor pliku `cgroup.procs` z prawem zapisu, otwarty przez proces o wyższych uprawnieniach** może zachować uprawnienia do migracji po zmianie danych uwierzytelniających; utworzenie prywatnej przestrzeni nazw cgroup nie unieważnia tego deskryptora. Sprawdź to w sytuacji, gdy administrator wchodzi do przestrzeni nazw kontrolowanej przez atakującego za pomocą `nsenter --join-cgroup` i uruchamia tam program: w przeciwieństwie do `nsenter -C`, `--join-cgroup` przenosi nowy proces również do cgroup procesu docelowego. W niezałatanym util-linux ten deskryptor otwarty z wyższymi uprawnieniami może pozostać dostępny po obniżeniu uprawnień i uruchomieniu programu docelowego. Jądro sprawdza uprawnienia do migracji na podstawie danych uwierzytelniających otwierającego, zapisanych przy tym deskryptorze, a nie wyłącznie bieżącego UID procesu zapisującego.<sup>[[3]](#references)[[4]](#references)</sup>

W uruchomionym programie najpierw poszukaj odziedziczonego deskryptora, a następnie przetestuj go z użyciem **jednorazowego PID-u widocznego w przestrzeni nazw PID procesu zapisującego**. Zapisuj do istniejącego deskryptora; ponowne otwarcie `/proc/self/fd/N` lub ścieżki cgroup użyłoby bieżących poświadczeń i może się nie powieść, nawet jeśli odziedziczony deskryptor działa.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Jeśli cel znajduje się poza bieżącą przestrzenią nazw PID, proces po stronie hosta musi otrzymać deskryptor (na przykład przez `SCM_RIGHTS`) i podać PID widoczny na hoście. Pomyślna migracja może objąć proces hosta kontrolą zasobów lub zamrażania w docelowej grupie cgroup; **nie** oznacza to wykonania kodu hosta ani samoczynnego podniesienia uprawnień. Wymaga to, by uprzywilejowany operator uruchomił pomocniczy program, który ujawnia deskryptor.<sup>[[3]](#references)</sup>

Przy włączonym `nsdelegate` cgroup v2 odrzuca migrację przez granicę przestrzeni nazw cgroup wykonywaną z jej wnętrza; do uzyskania opisanego efektu przekraczającego tę granicę potrzebny jest przekaźnik po stronie hosta.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Pełny przykład: współdzielona przestrzeń nazw cgroup + zapisywalne cgroup v1

Sama przestrzeń nazw cgroup zwykle nie wystarcza do ucieczki. Do praktycznego podniesienia uprawnień dochodzi, gdy ujawniające hosta ścieżki cgroup połączy się z zapisywalnymi interfejsami cgroup v1:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Jeśli te pliki są dostępne i można do nich zapisywać, natychmiast przejdź do pełnego scenariusza wykorzystania `release_agent` z [cgroups.md](../cgroups.md). Skutkiem jest wykonanie kodu hosta z wnętrza kontenera.

Bez zapisywalnych interfejsów cgroup skutki zwykle ograniczają się do rozpoznania.

## <span class="translation-source-anchor" id="checks"></span>Kontrole

Celem tych poleceń jest sprawdzenie, czy proces ma prywatny widok przestrzeni nazw cgroup, czy też uzyskuje więcej informacji o hierarchii hosta, niż faktycznie potrzebuje.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Na co warto zwrócić uwagę:

- Jeśli identyfikator przestrzeni nazw jest zgodny z identyfikatorem procesu hosta, który Cię interesuje, przestrzeń nazw cgroup może być współdzielona.
- Ścieżki ujawniające hosta w `/proc/self/cgroup` lub wpisy w `mountinfo` zakotwiczone w katalogu głównym przodka są przydatne do rozpoznania, nawet jeśli nie da się ich bezpośrednio wykorzystać.
- Jeśli używany jest `cgroup2fs`, skup się na delegowaniu, widocznych kontrolerach i zapisywalnych poddrzewach, zamiast zakładać, że nadal dostępne są dawne mechanizmy v1.
- Jeśli punkty montowania cgroup również są zapisywalne, kwestia widoczności staje się znacznie ważniejsza.

Przestrzeń nazw cgroup należy traktować jako warstwę ograniczającą widoczność, a nie podstawowy mechanizm zapobiegania ucieczce. Niepotrzebne ujawnianie struktury cgroup hosta dostarcza atakującemu dodatkowych informacji rozpoznawczych.



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [cgroup_namespaces(7) — podręcznik systemu Linux](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Control Group v2 — dokumentacja jądra Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup ujawnia uprawnienia roota do migracji cgroup](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: zamknij deskryptor cgroup.procs po dołączeniu, aby zapobiec wyciekowi uprawnień](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
