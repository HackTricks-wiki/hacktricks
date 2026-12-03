# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Lista kontrolna eskalacji uprawnień w systemie Linux

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Lista kontrolna — eskalacja uprawnień w systemie Linux



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Najlepsze narzędzie do wyszukiwania lokalnych wektorów eskalacji uprawnień w systemie Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Informacje o systemie](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Uzyskaj **informacje o systemie operacyjnym**
- [ ] Sprawdź [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path) — czy znajduje się w nim jakiś **zapisywalny katalog**?
- [ ] Sprawdź [**zmienne środowiskowe**](../linux-basics/linux-privilege-escalation/index.html#env-info) — czy zawierają poufne informacje?
- [ ] Wyszukaj [**exploity jądra**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **za pomocą skryptów** (DirtyCow?)
- [ ] Przed uruchomieniem PoC wykorzystującego lukę w jądrze sprawdź jego **rzeczywiste wymagania wstępne**, a nie tylko `uname -r`: architekturę, wymagane opcje `CONFIG_*` i moduły, możliwość tworzenia przestrzeni nazw oraz aktywne zabezpieczenia ograniczające wykorzystanie luk. Na przykład sprawdź dostępność przestrzeni nazw użytkownika i sieci za pomocą `unshare -Urn true`; współczesne exploity netfilter mogą wymagać `CONFIG_USER_NS`, nieuprzywilejowanych przestrzeni nazw użytkownika i `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Sprawdź** , czy [**używana wersja sudo jest podatna na ataki** ](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** : weryfikacja podpisu nie powiodła się](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Sprawdź [**błędną konfigurację modułów jądra i ich ładowania**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations): `insmod`, `modinfo`, `lsmod`, `dmesg`, wymuszanie weryfikacji podpisów i `modules_disabled`.
- [ ] Sprawdź [**możliwości nadużycia kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks), jeśli ścieżkę pomocniczą można zmienić lub wywołać.
- [ ] Sprawdź [**zapisywalne ścieżki w /lib/modules**](kernel-modules-and-modprobe.md#writable-libmodules-review), w tym zapisywalne pliki `.ko*` i metadane `modules.*`.
- [ ] Więcej informacji o systemie ([data, statystyki systemu, informacje o procesorze, drukarki](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Sprawdź więcej zabezpieczeń](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Dyski](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Wyświetl zamontowane** dyski
- [ ] **Czy są jakieś niezamontowane dyski?**
- [ ] **Czy w pliku fstab są jakieś dane logowania?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Zainstalowane oprogramowanie**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Sprawdź, czy**[ **przydatne oprogramowanie**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **jest zainstalowane**
- [ ] **Sprawdź, czy** [**podatne oprogramowanie**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **jest zainstalowane**
- [ ] W systemie Debian/Ubuntu sprawdź, czy **skanowanie interpreterów przez needrestart** jest zainstalowane/włączone: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Podatne kompilacje przekraczały granicę uprawnień, ponownie wykorzystując kontrolowane przez atakującego zmienne `PYTHONPATH`/`RUBYLIB`, ścigając się z `/proc/<pid>/exe` lub skanując kontrolowane przez atakującego ścieżki Perla, gdy APT lub `unattended-upgrades` uruchamiały needrestart jako root.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Procesy](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Czy działa jakieś **nieznane oprogramowanie**?
- [ ] Czy jakieś oprogramowanie działa z **większymi uprawnieniami, niż powinno**?
- [ ] Poszukaj **luk w zabezpieczeniach uruchomionych procesów** (zwłaszcza w używanej wersji).
- [ ] Czy możesz **zmodyfikować plik binarny** któregoś z uruchomionych procesów?
- [ ] **Monitoruj procesy** i sprawdzaj, czy często działa któryś interesujący proces.
- [ ] Czy możesz **odczytać** interesującą **pamięć procesu** (w której mogą być zapisane hasła)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Zadania zaplanowane/Cron?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Czy jakiś cron modyfikuje [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)i czy możesz w niej **zapisywać** ?
- [ ] Czy w zadaniu cron występuje [**wieloznacznik** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)?
- [ ] Czy jakiś [**modyfikowalny skrypt** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink)jest **wykonywany** lub znajduje się w **modyfikowalnym katalogu**?
- [ ] Czy wykryto, że jakiś **skrypt** może być lub jest [**wykonywany** bardzo **często**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs)? (co 1, 2 lub 5 minut)

### <span class="translation-source-anchor" id="services"></span>[Usługi](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Czy istnieje **zapisywalny plik .service** ?
- [ ] Czy usługa **wykonuje** jakiś **zapisywalny plik binarny** ?
- [ ] Czy istnieje zapisywalny **pomocniczy plik, plik konfiguracyjny lub plik środowiskowy wskazany przez jednostkę roota** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Sprawdź scaloną jednostkę za pomocą `systemctl cat <unit>` i przejrzyj [nadużycia plików usług/gniazd](../interesting-files-permissions/write-to-root.md).
- [ ] Czy uprzywilejowany przepływ pracy uruchamiany na żądanie uruchamia program pomocniczy w zapisywalnym katalogu o niższych uprawnieniach? Sprawdź program pomocniczy i jego katalog nadrzędny pod kątem [uruchamiania jako root ścieżek modyfikowalnych przez użytkownika](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries); krótkotrwałe programy pomocnicze mogą być widoczne tylko podczas działania przepływu pracy.
- [ ] Czy istnieje **zapisywalny katalog w ścieżce systemd PATH**?
- [ ] Czy istnieje **zapisywalny plik uzupełniający jednostki systemd** w `/etc/systemd/system/<unit>.d/*.conf`, który może nadpisać `ExecStart`/`User`?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Timery](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Czy istnieje jakiś **zapisywalny timer**?

### <span class="translation-source-anchor" id="sockets"></span>[Gniazda](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Czy istnieje jakiś **zapisywalny plik .socket** ?
- [ ] Czy możesz **komunikować się z dowolnym gniazdem**?
- [ ] **Gniazda HTTP** zawierające interesujące informacje?
- [ ] Czy możesz uzyskać dostęp do [**interfejsu API środowiska uruchomieniowego kontenerów lub agenta węzła**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md), na przykład do `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` lub punktu końcowego kubeleta? Przetestuj surowe API HTTP/gRPC, nawet jeśli jego zwykłe CLI nie jest dostępne.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Czy możesz **komunikować się z dowolnym D-Bus**?

### <span class="translation-source-anchor" id="network"></span>[Sieć](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Zbadaj sieć, aby ustalić, gdzie jesteś
- [ ] **Otwarte porty, do których nie można było uzyskać dostępu** przed uzyskaniem powłoki na maszynie?
- [ ] Czy możesz **podsłuchiwać ruch** za pomocą `tcpdump`?

### <span class="translation-source-anchor" id="users"></span>[Użytkownicy](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] Ogólne **rozpoznanie** użytkowników/grup
- [ ] Czy masz **bardzo duży UID**? Czy **maszyna** jest **podatna**?
- [ ] Czy możesz [**podnieść uprawnienia dzięki grupie**](../user-information/interesting-groups-linux-pe/index.html), do której należysz?
- [ ] Dane **schowka** ?
- [ ] Zasady dotyczące haseł?
- [ ] Spróbuj **użyć** każdego **znanego hasła** , które udało Ci się wcześniej odkryć, aby zalogować się **na każdym** możliwym **koncie użytkownika**. Spróbuj też zalogować się bez hasła.

### <span class="translation-source-anchor" id="writable-path"></span>[Zapisywalny PATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Jeśli masz **uprawnienia do zapisu w którymś katalogu ze zmiennej PATH** , możesz być w stanie podnieść uprawnienia

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[Polecenia SUDO i SUID](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Czy możesz uruchomić **dowolne polecenie z sudo**? Czy możesz użyć go do ODCZYTU, ZAPISU lub WYKONANIA dowolnych operacji jako root? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Jeśli `sudo -l` zezwala na `sudoedit`, sprawdź **wstrzykiwanie argumentów sudoedit** (CVE-2023-22809) za pośrednictwem `SUDO_EDITOR`/`VISUAL`/`EDITOR`, aby edytować dowolne pliki w podatnych wersjach (`sudo -V` < 1.9.12p2). Przykład: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Czy istnieje **podatny plik binarny SUID**? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Czy polecenia [**sudo** są **ograniczone** przez **ścieżkę**? Czy możesz **obejść te ograniczenia** ](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] [**Plik binarny Sudo/SUID bez podanej ścieżki**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**Plik binarny SUID ze wskazaną ścieżką**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Obejście
- [ ] [**Podatność LD_PRELOAD**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Brak biblioteki .so w pliku binarnym SUID**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) w zapisywalnym katalogu?
- [ ] [**SUID RPATH/RUNPATH lub zapisywalna ścieżka biblioteki**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] [**Dostępne tokeny SUDO**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)? [**Czy możesz utworzyć token SUDO**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] Czy możesz [**odczytywać lub modyfikować pliki sudoers**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)?
- [ ] Czy możesz [**modyfikować /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)?
- [ ] Polecenie [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas)

### <span class="translation-source-anchor" id="capabilities"></span>[Możliwości](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Czy jakikolwiek plik binarny ma **nieoczekiwane możliwości**?

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Czy jakikolwiek plik ma **nieoczekiwaną listę ACL**?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Otwarte sesje powłoki](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **ekran**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**Przewidywalny generator liczb pseudolosowych OpenSSL — CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Ciekawe wartości konfiguracji SSH**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Ciekawe pliki](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Pliki profilu** — odczyt wrażliwych danych? Zapis w celu eskalacji uprawnień?
- [ ] **Pliki passwd/shadow** — odczyt wrażliwych danych? Zapis w celu eskalacji uprawnień?
- [ ] **Sprawdź często interesujące katalogi** w poszukiwaniu wrażliwych danych
- [ ] **Pliki w nietypowych lokalizacjach/należące do użytkownika,** do których możesz uzyskać dostęp lub które możesz zmienić — pliki wykonywalne
- [ ] **Zmodyfikowane** w ciągu ostatnich minut
- [ ] **Pliki baz danych SQLite**
- [ ] **Ukryte pliki**
- [ ] **Skrypty/pliki binarne ze zmiennej PATH**
- [ ] **Pliki internetowe** (hasła?)
- [ ] **Kopie zapasowe**?
- [ ] **Znane pliki zawierające hasła**: użyj **Linpeas** i **LaZagne**
- [ ] **Wyszukiwanie ogólne**

### <span class="translation-source-anchor" id="writable-files"></span>[**Pliki z prawem zapisu**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] Zmodyfikować **bibliotekę Pythona** , aby wykonywać dowolne polecenia?
- [ ] Czy możesz **modyfikować pliki dziennika**? Exploit **Logtotten**
- [ ] Czy możesz **modyfikować /etc/sysconfig/network-scripts/**? Exploit dla CentOS/Red Hat
- [ ] Czy możesz [**zapisywać w plikach ini, int.d, systemd lub rc.d**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Inne sztuczki**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Czy możesz [**wykorzystać NFS do eskalacji uprawnień**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)?
- [ ] Czy musisz [**wydostać się z ograniczonej powłoki**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)?



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Informacja o luce w sudo: sudoedit umożliwia edycję dowolnego pliku](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Dokumentacja Oracle Linux: konfiguracja dodatkowa systemd](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: wymagania dotyczące exploita CVE-2024-1086 i badania](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Biuletyn bezpieczeństwa Qualys: lokalne eskalacje uprawnień w needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
