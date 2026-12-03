# <span class="translation-source-anchor" id="linux-ptrace-exit-race-pidfd_getfd-fd-theft"></span>Linux-ptrace-Exit-Race: FD-Diebstahl mit `pidfd_getfd()`

{{#include ../../../banners/hacktricks-training.md}}

Ein nützliches **Linux-Kernel-Privesc-Muster** besteht darin, einen **Fehler bei der ptrace-Autorisierung** in den **Diebstahl von Dateideskriptoren** aus einem privilegierten Prozess umzuwandeln.

In der Qualys-Fallstudie zu `__ptrace_may_access()` (CVE-2026-46333) nutzt der Angreifer eine Race Condition mit einem **privilegierten Prozess aus, der gerade beendet wird oder seine Anmeldedaten ablegt** , und verwendet `pidfd_getfd()`, um einen FD in den Angreiferprozess zu duplizieren.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="core-idea"></span>Grundidee

`pidfd_getfd()` dupliziert einen Dateideskriptor aus einem anderen Prozess, prüft jedoch vorher die Berechtigungen nach Art von ptrace gegenüber dem Ziel.<sup>[[3]](#references)</sup> Wird diese Autorisierung während eines **Abbauzeitraums** fälschlicherweise erteilt, kann ein nicht privilegierter Angreifer Folgendes kopieren:

- FDs für **vertrauliche Dateien** , die ein privilegierter Hilfsprozess bereits geöffnet hat
- FDs für **authentifizierte IPC-Kanäle** , die bereits als Root autorisiert wurden

So wird aus einem Autorisierungsfehler im Kernel ein sehr praktisches Userspace-Primitiv.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-the-primitive-is-dangerous"></span>Warum dieses Primitiv gefährlich ist

Der Angriff benötigt **keinen** Fehler im privilegierten Hilfsprozess selbst. Der Hilfsprozess muss lediglich vorübergehend etwas Wertvolles offen halten:

- `/etc/shadow`
- `/etc/ssh/*_key`
- eine privilegierte D-Bus-/systemd-Verbindung
- einen beliebigen anderen bereits geöffneten geheimen oder autorisierten Kanal

Sobald der Duplikat-FD in den Angreiferprozess kopiert wurde, verweist er auf dieselbe offene Dateibeschreibung. Nachfolgende Lesevorgänge oder IPC-Anfragen verwenden daher den bereits geöffneten FD, anstatt den ursprünglichen Pfad erneut zu öffnen oder einen neuen Authentifizierungsvorgang zu starten.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exploitation-pattern"></span>Ausnutzungsmuster

1. Finde eine **setuid-/setgid-Datei oder eine Datei mit Capabilities** oder einen **Root-Daemon** , der vertrauliche Dateien öffnet oder nützliche IPC-Verbindungen aufrechterhält.<sup>[[2]](#references)</sup>
2. Stelle eine Beziehung her, die die relevanten ptrace-Richtlinienprüfungen für den Zielpfad erfüllt (beispielsweise als **Elternprozess** eines gestarteten privilegierten Kindprozesses bei großzügigen YAMA-Einstellungen).<sup>[[2]](#references)[[4]](#references)</sup>
3. Nutze eine Race Condition mit dem Prozess aus, während er **beendet wird**, **Anmeldedaten ablegt** oder anderweitig in einen Zustand übergeht, in dem ptrace-Zugriff nicht mehr möglich sein sollte.<sup>[[2]](#references)</sup>
4. Verwende `pidfd_open()` + `pidfd_getfd()`, um den Ziel-FD während des kurzen Autorisierungsfensters zu duplizieren.<sup>[[2]](#references)[[3]](#references)[[5]](#references)</sup>
5. Verwende den gestohlenen FD aus dem nicht privilegierten Kontext erneut.<sup>[[2]](#references)</sup>
   - Geheimnisse mit `read()` aus einem privilegierten Dateideskriptor lesen
   - Anfragen über einen gestohlenen, authentifizierten IPC-Kanal senden, um **Aktionen auf Root-Seite** auszulösen

Minimale Form des Primitivs.<sup>[[1]](#references)[[3]](#references)[[5]](#references)</sup>

```c
int p = pidfd_open(victim_pid, 0);
int stolen = pidfd_getfd(p, victim_fd, 0);
/* use stolen with read()/write()/sendmsg()/ioctl() depending on target */
```

## <span class="translation-source-anchor" id="practical-targets-to-audit"></span>Praktische Ziele für ein Audit

Priorisiere Binärdateien und Daemons, die auch nur kurz eines der folgenden Dinge tun:<sup>[[1]](#references)[[2]](#references)</sup>

- rootbeschränkte Dateien öffnen, bevor Berechtigungsübergänge abgeschlossen sind
- mit dem **Systembus** verbinden und einen bereits autorisierten Kanal beibehalten
- privilegierte FDs über Helfergrenzen hinweg weitergeben
- sicherheitskritische Arbeiten während des an `do_exit()` angrenzenden Abbaus ausführen

Vielversprechende Kandidaten:<sup>[[1]](#references)</sup>

- Helfer zur Passwort- und Kontoverwaltung
- SSH-Helfer
- durch PolicyKit / D-Bus vermittelte Helfer
- root-Daemons für den Desktop, die D-Bus-Methoden bereitstellen

## <span class="translation-source-anchor" id="yama-as-an-exploit-gate"></span>YAMA als Exploit-Schranke

`kernel.yama.ptrace_scope` ist eine wichtige praktische Schranke für den Missbrauch der ptrace-Familie:<sup>[[3]](#references)[[4]](#references)</sup>

- `0`: klassisches ptrace-Verhalten bei gleicher UID
- `1`: ermöglicht typischerweise das Tracing vom Eltern- zum Kindprozess, wodurch einige öffentliche Exploit-Pfade erreichbar bleiben können
- `2`: erfordert `CAP_SYS_PTRACE` für zugriffsartige Attach-Vorgänge und verhindert in diesem Pfad den unprivilegierten Missbrauch von `pidfd_getfd()`
- `3`: deaktiviert ptrace-Attach vollständig bis zum Neustart

Bei dieser Technik ist `ptrace_scope=2` eine wirksame **temporäre Abwehrmaßnahme** , da sie den öffentlichen Exploit-Pfad über `pidfd_getfd()` für unprivilegierte Benutzer mit `-EPERM` unterbricht.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="detection--review-ideas"></span>Ideen zur Erkennung / Überprüfung

Achten Sie bei der Prüfung privilegierter Linux-Software auf folgende Kombinationen:

- **privilegierter Kindprozess** + **vom Angreifer kontrollierter Elternprozess**.<sup>[[2]](#references)[[4]](#references)</sup>
- vorübergehender Zugriff auf **wichtige geöffnete Dateien**
- vorübergehender Zugriff auf **authentifizierte D-Bus-/systemd-Kanäle**.<sup>[[2]](#references)</sup>
- Sicherheitsentscheidungen, die die **ptrace-artige Autorisierung** außerhalb des klassischen `ptrace(2)` wiederverwenden
- Kernel-APIs, die vorhandene privilegierte FDs **duplizieren, übernehmen oder erneut exportieren** können

Behandeln Sie bei der Kernel-Prüfung jeden Pfad, der während des **Task-Abbaus** eine **ptrace-äquivalente Autorisierung** durchführt, als hohes Risiko – insbesondere, wenn ein Erfolg direkten Zugriff auf `task->files` oder andere bereits autorisierte Prozessressourcen ermöglicht.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [CVE-2026-46333: Lokale Root-Rechteausweitung und Offenlegung von Zugangsdaten im ptrace-Pfad des Linux-Kernels (Qualys)](https://blog.qualys.com/vulnerabilities-threat-research/2026/05/20/cve-2026-46333-local-root-privilege-escalation-and-credential-disclosure-in-the-linux-kernel-ptrace-path)
- [2] [Qualys-Sicherheitshinweis (TXT)](https://cdn2.qualys.com/advisory/2026/05/20/cve-2026-46333-ptrace.txt)
- [3] [Handbuchseite zu pidfd_getfd(2)](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
- [4] [Dokumentation zu Yama im Linux-Kernel](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)
- [5] [Handbuchseite zu pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)

{{#include ../../../banners/hacktricks-training.md}}
