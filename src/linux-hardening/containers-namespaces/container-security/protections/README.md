# <span class="translation-source-anchor" id="überblick-über-container-protections"></span><span class="translation-source-anchor" id="container-protections-overview"></span>Überblick über Container-Schutzmaßnahmen

{{#include ../../../../banners/hacktricks-training.md}}

Der wichtigste Gedanke bei der Härtung von Containern ist, dass es keine einzelne Maßnahme namens „Containersicherheit“ gibt. Was als Container-Isolation bezeichnet wird, ist in Wirklichkeit das Ergebnis mehrerer Linux-Sicherheits- und Ressourcenverwaltungsmechanismen, die zusammenwirken. Beschreibt die Dokumentation nur einen davon, neigen Leser dazu, seine Stärke zu überschätzen. Listet die Dokumentation alle auf, ohne zu erklären, wie sie zusammenwirken, erhalten Leser einen Katalog von Namen, aber kein wirkliches Modell. Dieser Abschnitt soll beide Fehler vermeiden.

Im Zentrum des Modells stehen **Namespaces**, die isolieren, was die Workload sehen kann. Sie geben dem Prozess eine private oder teilweise private Sicht auf Dateisystem-Mounts, PIDs, Netzwerke, IPC-Objekte, Hostnamen, Benutzer-/Gruppenzuordnungen, cgroup-Pfade und einige Uhren. Namespaces allein entscheiden jedoch nicht, was ein Prozess tun darf. Hier kommen die nächsten Schichten ins Spiel. <sup>[[1]](#references)</sup>

**cgroups** regeln die Ressourcennutzung. Sie sind nicht in erster Linie eine Isolationsgrenze im selben Sinne wie Mount- oder PID-Namespaces, sind aber für den Betrieb entscheidend, weil sie Speicher, CPU, PIDs, I/O und den Gerätezugriff beschränken. Sie sind auch sicherheitsrelevant, da historische Ausbruchstechniken beschreibbare cgroup-Funktionen missbrauchten, insbesondere in cgroup-v1-Umgebungen. <sup>[[2]](#references)</sup>

**Capabilities** teilen das alte, allmächtige Root-Modell in kleinere Berechtigungseinheiten auf. Das ist für Container grundlegend, da viele Workloads im Container weiterhin als UID 0 laufen. Die Frage lautet daher nicht einfach „Ist der Prozess root?“, sondern vielmehr „Welche Capabilities sind erhalten geblieben, in welchen Namespaces und unter welchen seccomp- und MAC-Einschränkungen?“ Deshalb kann ein Root-Prozess in einem Container relativ eingeschränkt sein, während ein Root-Prozess in einem anderen Container in der Praxis kaum von Root auf dem Host zu unterscheiden ist. <sup>[[3]](#references)</sup>

**seccomp** filtert Syscalls und reduziert die Kernel-Angriffsfläche, der die Workload ausgesetzt ist. Häufig blockiert dieser Mechanismus gefährliche Aufrufe wie `unshare`, `mount`, `keyctl` und andere Syscalls, die in Ausbruchsketten verwendet werden, wenn das aktive Profil sie verweigert. Selbst wenn ein Prozess über eine Capability verfügt, die einen Vorgang ansonsten erlauben würde, kann seccomp den Syscall-Pfad noch blockieren, bevor der Kernel ihn vollständig verarbeitet. <sup>[[4]](#references)</sup>

**AppArmor** und **SELinux** fügen zusätzlich zu den normalen Datei- und Berechtigungsprüfungen Mandatory Access Control hinzu. Diese sind besonders wichtig, weil sie weiterhin eine Rolle spielen, selbst wenn ein Container mehr Capabilities besitzt, als er besitzen sollte. Eine Workload kann theoretisch die Berechtigung haben, eine Aktion zu versuchen, aber dennoch daran gehindert werden, sie auszuführen, weil ihr Label oder Profil den Zugriff auf den betreffenden Pfad, das Objekt oder den Vorgang verbietet.

Schließlich gibt es zusätzliche Härtungsebenen, denen weniger Aufmerksamkeit geschenkt wird, die bei realen Angriffen aber regelmäßig eine Rolle spielen: `no_new_privs`, maskierte procfs-Pfade, schreibgeschützte Systempfade, schreibgeschützte Root-Dateisysteme und sorgfältig gewählte Laufzeit-Standardeinstellungen. Diese Mechanismen verhindern häufig den „letzten Schritt“ einer Kompromittierung, insbesondere wenn ein Angreifer versucht, Codeausführung in einen umfassenderen Berechtigungsgewinn umzuwandeln.

Im Rest dieses Ordners werden die einzelnen Mechanismen ausführlicher erläutert, einschließlich der tatsächlichen Funktion der jeweiligen Kernel-Primitive, ihrer lokalen Beobachtung, ihrer Verwendung durch gängige Runtimes und der Möglichkeiten, wie Betreiber sie versehentlich schwächen.

## <span class="translation-source-anchor" id="read-next"></span>Als Nächstes lesen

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

Viele reale Ausbrüche hängen auch davon ab, welche Inhalte des Hosts in die Workload eingebunden wurden. Daher empfiehlt es sich, nach dem Lesen der grundlegenden Schutzmaßnahmen hiermit fortzufahren:

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [namespaces(7) – Linux-Handbuchseite](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Kontrollgruppe v2 – Linux-Kernel-Dokumentation](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) – Linux-Handbuchseite](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF – Linux-Kernel-Dokumentation](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
