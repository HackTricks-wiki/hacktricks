# <span class="translation-source-anchor" id="linux-hardening"></span>Linux-Härtung

{{#include ../banners/hacktricks-training.md}}

Verwenden Sie diesen Abschnitt, um Linux-Hosts zu untersuchen, Privilegiengrenzen zu verstehen und die Kontrollen zu überprüfen, die den lokalen Zugriff einschränken. Beginnen Sie mit den [Linux-Grundlagen](linux-basics/README.md) und der [Checkliste zur Rechteausweitung](main-system-information/linux-privilege-escalation-checklist.md) für eine allgemeine Bewertung und fahren Sie dann mit dem relevanten Thema unten fort.

- [Linux-Grundlagen](linux-basics/README.md): Methodik zur Rechteausweitung, nützliche Befehle, Umgebungsvariablen und das Umgehen von Einschränkungen.
- [Wichtige Systeminformationen](main-system-information/README.md): Kernel, Module, sudo, Dateisystemverhalten, Jails und die Checkliste zur Rechteausweitung.
- [Benutzerinformationen](user-information/README.md): Linux-Identitäten, Gruppen, SSH-Agent-Weiterleitung und Active-Directory-Integration.
- [Interessante Dateien und Berechtigungen](interesting-files-permissions/README.md): beschreibbare Pfade, Capabilities, SUID-Verhalten, NFS, Platzhalterexpansion und SELinux.
- [Netzwerkinformationen](network-information/README.md): lokale Dienste, Sockets und Beispiele für netzwerkbezogene Exploits.
- [Softwareinformationen](software-information/README.md): Authentifizierungsmodule und anwendungsspezifische Angriffsflächen.
- [Prozesse, Crontab, systemd und D-Bus](processes-crontab-systemd-dbus/README.md): geplante Ausführung und Interprozesskommunikation.
- [Container und Namespaces](containers-namespaces/README.md): Laufzeitumgebungen, Isolationsgrenzen und Container-Härtung.
- [Missbrauch von AppArmor-Richtliniensteuerungsdateien](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): Prüfen Sie, ob ein privilegierter Hilfsprozess in eine von einem lokalen Benutzer geöffnete AppArmor-Steuerungsdatei schreiben kann.
- [Nach der Ausnutzung](post-exploitation/README.md): Auffinden von Zugangsdaten, Persistenz und weitere Techniken auf Host-Ebene.

Bei betroffenen Kerneln kann das Öffnen einer AppArmor-Richtliniensteuerungsdatei in securityfs durch einen unprivilegierten Benutzer erfolgreich sein, obwohl ein direktes Schreiben verweigert wird. Wenn ein privilegierter Hilfsprozess diese Datei als stdout erbt, kann sein Schreibzugriff die geladene Richtlinie ändern. Dies ist ein eigenständiger lokaler Angriffsweg und unterscheidet sich davon, lediglich ein schwaches Containerprofil zu finden. Prüfen Sie vor dem Testen die Korrekturen des Kernel-Anbieters und des Hilfsprogramms.<sup>[[1]](#references)[[2]](#references)</sup>



## Incident Response

Verwenden Sie für die Erfassung eines laufenden Hosts, Dateisystembelege und die Triage von Systemaufruf-Traces [Linux-Forensik](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). Der Abschnitt [eBPF-Telemetrie und Rootkit-Suche](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) behandelt BPF-Programme und -Maps. Verwenden Sie für Syslog, Journale, auditd, Befehlsverläufe und den Verlauf von USB-Ereignissen die [Linux-Protokollanalyse](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Technische Sicherheitswarnung von Qualys zu CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Ubuntu-Wissensdatenbank zur CrackArmor-Sicherheitslücke](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
