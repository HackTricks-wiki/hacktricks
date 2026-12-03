# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Checkliste zur Linux-Privilege-Eskalation

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Checkliste – Linux-Privilege-Eskalation



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Bestes Tool zum Auffinden lokaler Privilege-Escalation-Angriffsvektoren unter Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Systeminformationen](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] **Betriebssysteminformationen** abrufen
- [ ] [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path) überprüfen: Gibt es einen **beschreibbaren Ordner**?
- [ ] [**Umgebungsvariablen**](../linux-basics/linux-privilege-escalation/index.html#env-info) überprüfen: Gibt es vertrauliche Informationen?
- [ ] Mit **Skripten** nach [**Kernel-Exploits**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) suchen (DirtyCow?)
- [ ] Bevor Sie einen Kernel-PoC ausführen, überprüfen Sie die **tatsächlichen Voraussetzungen** und verlassen Sie sich nicht nur auf `uname -r`: Architektur, erforderliche `CONFIG_*`-Optionen/Module, das Erstellen von Namespaces und aktive Schutzmaßnahmen. Testen Sie beispielsweise die Verfügbarkeit von Benutzer- und Netzwerk-Namespaces mit `unshare -Urn true`; moderne Netfilter-Exploits erfordern möglicherweise `CONFIG_USER_NS`, unprivilegierte Benutzer-Namespaces und `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Prüfen** , ob die [**sudo-Version** verwundbar ist](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** -Signaturüberprüfung fehlgeschlagen](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] [**Fehlkonfigurationen bei Kernelmodulen und beim Laden von Modulen**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations) überprüfen: `insmod`, `modinfo`, `lsmod`, `dmesg`, Signaturprüfung und `modules_disabled`.
- [ ] [**Missbrauchsmöglichkeiten von kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) überprüfen, falls sich der Hilfsprogrammpfad ändern oder auslösen lässt.
- [ ] [**Beschreibbare Pfade unter /lib/modules**](kernel-modules-and-modprobe.md#writable-libmodules-review) überprüfen, einschließlich beschreibbarer `.ko*`-Dateien und `modules.*`-Metadaten.
- [ ] Weitere Systeminformationen ermitteln ([Datum, Systemstatistiken, CPU-Informationen, Drucker](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Weitere Schutzmaßnahmen erfassen](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Laufwerke](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Eingehängte** Laufwerke auflisten
- [ ] **Gibt es nicht eingehängte Laufwerke?**
- [ ] **Gibt es Zugangsdaten in der fstab?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Installierte Software**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Nach**[ **nützlicher Software**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **suchen, die installiert ist**
- [ ] **Prüfen auf** [**verwundbare Software**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **installiert**
- [ ] Prüfen Sie auf Debian/Ubuntu, ob **der needrestart-Interpreter-Scan** installiert/aktiviert ist: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Verwundbare Builds überschritten die Privilegiengrenze, indem sie ein vom Angreifer kontrolliertes `PYTHONPATH`/`RUBYLIB` wiederverwendeten, mit `/proc/<pid>/exe` konkurrierten oder vom Angreifer kontrollierte Perl-Pfade scannten, wenn APT oder `unattended-upgrades` needrestart als Root aufrief.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Prozesse](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Läuft **unbekannte Software**?
- [ ] Läuft Software mit **mehr Rechten als sie haben sollte**?
- [ ] Suchen Sie nach **Exploits für laufende Prozesse** (insbesondere für die ausgeführte Version).
- [ ] Können Sie bei einem beliebigen laufenden Prozess die **Binärdatei ändern** ?
- [ ] **Überwachen Sie Prozesse** und prüfen Sie, ob ein interessanter Prozess häufig läuft.
- [ ] Können Sie den **Speicher eines interessanten Prozesses** **auslesen** (in dem Passwörter gespeichert sein könnten)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Geplante Aufgaben/Cron-Jobs?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Wird der [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)durch einen Cronjob geändert, und können Sie dort **schreiben** ?
- [ ] Gibt es einen [**Platzhalter** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)in einem Cron-Job?
- [ ] Wird ein [**änderbares Skript** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink) **ausgeführt** oder befindet es sich in einem **änderbaren Ordner**?
- [ ] Haben Sie festgestellt, dass ein **Skript** möglicherweise oder tatsächlich [sehr **häufig** **ausgeführt** ](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) wird? (alle 1, 2 oder 5 Minuten)

### <span class="translation-source-anchor" id="services"></span>[Dienste](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Gibt es eine **beschreibbare .service-Datei** ?
- [ ] Gibt es eine **beschreibbare Binärdatei** , die von einem **Dienst** ausgeführt wird?
- [ ] Gibt es eine beschreibbare **Hilfs-, Konfigurations- oder Umgebungsdatei, auf die eine Root-Unit verweist** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Untersuchen Sie die zusammengeführte Unit mit `systemctl cat <unit>` und prüfen Sie auf [Missbrauch von Service-/Socket-Dateien](../interesting-files-permissions/write-to-root.md).
- [ ] Führt ein privilegierter Workflow bei Bedarf einen Helfer in einem beschreibbaren Verzeichnis mit geringeren Privilegien aus? Prüfen Sie den Helfer und dessen übergeordnetes Verzeichnis auf [Root-Ausführung benutzerveränderbarer Pfade](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries); kurzlebige Helfer sind möglicherweise nur während der Ausführung des Workflows sichtbar.
- [ ] Gibt es ein **beschreibbares Verzeichnis im systemd-PATH**?
- [ ] Gibt es ein **beschreibbares systemd-Unit-Drop-in** unter `/etc/systemd/system/<unit>.d/*.conf`, das `ExecStart`/`User` überschreiben kann?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Timer](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Gibt es einen **beschreibbaren Timer**?

### <span class="translation-source-anchor" id="sockets"></span>[Socketverbindungen](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Gibt es eine **beschreibbare .socket** -Datei?
- [ ] Kannst du mit einem beliebigen **Socket kommunizieren**?
- [ ] Gibt es **HTTP-Sockets** mit interessanten Informationen?
- [ ] Kannst du auf eine [**API einer Container-Runtime oder eines Node-Agents**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md) zugreifen, etwa auf `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` oder einen Kubelet-Endpunkt? Teste die rohe HTTP-/gRPC-API, auch wenn die übliche CLI nicht vorhanden ist.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Kannst du mit einem beliebigen **D-Bus kommunizieren**?

### <span class="translation-source-anchor" id="network"></span>[Netzwerk](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Ermittle das Netzwerk, um herauszufinden, wo du bist
- [ ] Gibt es **offene Ports, auf die du vorher nicht zugreifen konntest** , bevor du dir eine Shell auf dem Rechner verschafft hast?
- [ ] Kannst du mit `tcpdump` **Datenverkehr mitschneiden** ?

### <span class="translation-source-anchor" id="users"></span>[Benutzer](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] Allgemeine **Aufzählung** von Benutzern und Gruppen
- [ ] Hast du eine **sehr hohe UID**? Ist der **Rechner** **verwundbar**?
- [ ] Kannst du [**deine Berechtigungen aufgrund einer Gruppe, der du angehörst, erweitern**](../user-information/interesting-groups-linux-pe/index.html)?
- [ ] **Zwischenablage** -Daten?
- [ ] Passwortrichtlinie?
- [ ] Versuche, jedes **bekannte Passwort** , das du zuvor entdeckt hast, zu **verwenden** , um dich bei **jedem** möglichen **Benutzer** anzumelden. Versuche auch, dich ohne Passwort anzumelden.

### <span class="translation-source-anchor" id="writable-path"></span>[Beschreibbarer PATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Wenn du **Schreibrechte für einen Ordner im PATH** hast, kannst du möglicherweise deine Berechtigungen erweitern.

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[SUDO- und SUID-Befehle](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Kannst du **beliebige Befehle mit sudo** ausführen? Kannst du damit alles als root LESEN, SCHREIBEN oder AUSFÜHREN? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Wenn `sudo -l` `sudoedit` erlaubt, prüfe auf **sudoedit-Argument-Injection** (CVE-2023-22809) über `SUDO_EDITOR`/`VISUAL`/`EDITOR`, um bei anfälligen Versionen beliebige Dateien zu bearbeiten (`sudo -V` < 1.9.12p2). Beispiel: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Gibt es eine **ausnutzbare SUID-Binärdatei**? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Sind [**sudo** -Befehle durch den **Pfad** **beschränkt**? Kannst du die **Beschränkungen umgehen** ](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] [**Sudo-/SUID-Binärdatei ohne angegebenen Pfad**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**SUID-Binärdatei mit angegebenem Pfad**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Umgehung
- [ ] [**LD_PRELOAD-Sicherheitslücke**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Fehlende .so-Bibliothek in einer SUID-Binärdatei**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) aus einem beschreibbaren Ordner?
- [ ] [**SUID-RPATH/RUNPATH oder beschreibbarer Bibliothekspfad**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] [**SUDO-Token verfügbar**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)? [**Kannst du ein SUDO-Token erstellen**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] Kannst du [**sudoers-Dateien lesen oder ändern**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)?
- [ ] Kannst du [**/etc/ld.so.conf.d/ ändern**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)?
- [ ] [**OpenBSD-DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas)-Befehl

### <span class="translation-source-anchor" id="capabilities"></span>[Funktionen](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Hat eine Binärdatei eine **unerwartete Capability**?

### <span class="translation-source-anchor" id="acls"></span>[Zugriffssteuerungslisten](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Hat eine Datei eine **unerwartete ACL**?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Offene Shell-Sitzungen](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **Bildschirm**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**Vorhersagbarer OpenSSL-PRNG – CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Interessante SSH-Konfigurationswerte**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Interessante Dateien](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Profil-Dateien** – Vertrauliche Daten auslesen? Zur Rechteausweitung schreiben?
- [ ] **passwd-/shadow-Dateien** – Vertrauliche Daten auslesen? Zur Rechteausweitung schreiben?
- [ ] **Häufig interessante Ordner überprüfen** auf vertrauliche Daten
- [ ] **Dateien an ungewöhnlichen Speicherorten/in Ihrem Besitz,** auf die Sie zugreifen oder deren ausführbare Dateien Sie ändern können
- [ ] **Geändert** in den letzten Minuten
- [ ] **SQLite-Datenbankdateien**
- [ ] **Versteckte Dateien**
- [ ] **Skripte/Programme im PATH**
- [ ] **Webdateien** (Passwörter?)
- [ ] **Sicherungen**?
- [ ] **Bekannte Dateien, die Passwörter enthalten**: Verwenden Sie **Linpeas** und **LaZagne**
- [ ] **Allgemeine Suche**

### <span class="translation-source-anchor" id="writable-files"></span>[**Beschreibbare Dateien**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Python-Bibliothek ändern** , um beliebige Befehle auszuführen?
- [ ] Können Sie **Protokolldateien ändern**? **Logtotten** -Exploit
- [ ] Können Sie **/etc/sysconfig/network-scripts/ ändern**? CentOS-/Red-Hat-Exploit
- [ ] Können Sie in [**ini-, int.d-, systemd- oder rc.d-Dateien schreiben**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Weitere Tricks**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Können Sie [**NFS zur Rechteausweitung missbrauchen**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)?
- [ ] Müssen Sie aus einer [**restriktiven Shell ausbrechen**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)?



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Sudo-Hinweis: Beliebige Dateien mit sudoedit bearbeiten](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Oracle-Linux-Dokumentation: systemd-Drop-in-Konfiguration](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: Exploit-Anforderungen und Forschung zu CVE-2024-1086](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Qualys-Sicherheitshinweis: lokale Rechteausweitungen in needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
