# `no_new_privs`

{{#include ../../../../banners/hacktricks-training.md}}

`no_new_privs` ist eine Kernel-Härtungsfunktion, die verhindert, dass ein Prozess über `execve()` zusätzliche Berechtigungen erlangt. In der Praxis bedeutet das: Sobald das Flag gesetzt ist, gewährt das Ausführen einer setuid-Binärdatei, einer setgid-Binärdatei oder einer Datei mit Linux-Dateifähigkeiten keine zusätzlichen Berechtigungen über die bereits vorhandenen hinaus. In containerisierten Umgebungen ist dies wichtig, da viele Rechteausweitungsketten darauf beruhen, in einem Image eine ausführbare Datei zu finden, die beim Start die Berechtigungen ändert.

Aus defensiver Sicht ist `no_new_privs` kein Ersatz für Namespaces, seccomp oder das Entfernen von Capabilities. Es handelt sich um eine zusätzliche Schutzschicht. Sie verhindert eine bestimmte Klasse nachgelagerter Rechteausweitungen, nachdem bereits Code ausgeführt werden konnte. Dadurch ist die Funktion besonders wertvoll in Umgebungen, in denen Images Hilfsprogramme, Artefakte von Paketmanagern oder veraltete Werkzeuge enthalten, die in Verbindung mit einer teilweisen Kompromittierung andernfalls gefährlich wären.

## <span class="translation-source-anchor" id="operation"></span>Funktionsweise

Das dieser Funktion zugrunde liegende Kernel-Flag heißt `PR_SET_NO_NEW_PRIVS`. Sobald es für einen Prozess gesetzt ist, können spätere Aufrufe von `execve()` keine zusätzlichen Berechtigungen bewirken. Wichtig ist, dass der Prozess weiterhin Binärdateien ausführen kann; er kann diese lediglich nicht dazu nutzen, eine Berechtigungsgrenze zu überschreiten, die der Kernel andernfalls durchsetzen würde.<sup>[[1]](#references)</sup>

Das Kernel-Verhalten ist außerdem **vererbbar und unumkehrbar**: Sobald ein Task `no_new_privs` setzt, wird das Bit über `fork()`, `clone()` und `execve()` vererbt, und kann später nicht wieder aufgehoben werden.<sup>[[1]](#references)</sup> Bei Sicherheitsprüfungen bedeutet ein einzelnes `NoNewPrivs: 1` für den Containerprozess normalerweise, dass auch seine Nachkommen in diesem Modus bleiben sollten – es sei denn, Sie betrachten einen völlig anderen Prozessbaum.

In Kubernetes-orientierten Umgebungen setzt `allowPrivilegeEscalation: false` dieses Verhalten für den Containerprozess um.<sup>[[2]](#references)</sup> Bei Docker- und Podman-ähnlichen Laufzeitumgebungen wird das Äquivalent üblicherweise explizit über eine Sicherheitsoption aktiviert. Auf OCI-Ebene findet sich dasselbe Konzept unter `process.noNewPrivileges`.

## <span class="translation-source-anchor" id="important-nuances"></span>Wichtige Feinheiten

`no_new_privs` verhindert einen Berechtigungsgewinn **beim Ausführen** , nicht aber jede Änderung von Berechtigungen.<sup>[[1]](#references)</sup> Insbesondere gilt:

- setuid- und setgid-Übergänge funktionieren über `execve()` nicht mehr
- Datei-Capabilities erweitern bei `execve()` nicht mehr die erlaubte Menge
- LSMs wie AppArmor oder SELinux lockern nach `execve()` keine Einschränkungen
- bereits vorhandene Berechtigungen bleiben weiterhin bestehen

Der letzte Punkt ist im Betrieb wichtig. Wenn der Prozess bereits als root läuft, schon über eine gefährliche Capability verfügt oder bereits Zugriff auf eine leistungsfähige Laufzeit-API oder einen beschreibbaren Host-Mount hat, neutralisiert das Setzen von `no_new_privs` diese Risiken nicht. Es verhindert lediglich einen häufigen **nächsten Schritt** in einer Rechteausweitungskette.

Beachten Sie außerdem, dass das Flag keine Berechtigungsänderungen verhindert, die nicht von `execve()` abhängen.<sup>[[1]](#references)</sup> Beispielsweise kann ein Task, der bereits über ausreichende Berechtigungen verfügt, weiterhin direkt `setuid(2)` aufrufen oder über einen Unix-Socket einen privilegierten Dateideskriptor erhalten. Deshalb sollte `no_new_privs` gemeinsam mit [seccomp](seccomp.md), Capability-Sätzen und der Namespace-Angriffsfläche betrachtet werden und nicht als alleinige Lösung.

## <span class="translation-source-anchor" id="lab"></span>Labor

Aktuellen Prozessstatus prüfen:

```bash
grep NoNewPrivs /proc/self/status
```

Vergleiche das mit einem Container, in dem die Laufzeitumgebung das Flag aktiviert:

```bash
docker run --rm --security-opt no-new-privileges:true debian:stable-slim sh -c 'grep NoNewPrivs /proc/self/status'
```

Bei einem gehärteten Workload sollte das Ergebnis `NoNewPrivs: 1` anzeigen.

Du kannst die tatsächliche Wirkung auch an einer setuid-Binärdatei demonstrieren:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y passwd >/dev/null 2>&1 && grep NoNewPrivs /proc/self/status && /bin/su -c id 2>/dev/null'
docker run --rm --security-opt no-new-privileges:true debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y passwd >/dev/null 2>&1 && grep NoNewPrivs /proc/self/status && /bin/su -c id 2>/dev/null'
```

Bei dem Vergleich geht es nicht darum, dass `su` grundsätzlich ausnutzbar wäre. Es geht darum, dass sich dasselbe Image ganz unterschiedlich verhalten kann, je nachdem, ob `execve()` noch eine Privilegiengrenze überschreiten darf.

## <span class="translation-source-anchor" id="security-impact"></span>Sicherheitsauswirkungen

Fehlt `no_new_privs`, kann ein Angreifer, der sich Zugang zum Container verschafft hat, seine Privilegien möglicherweise weiterhin über setuid-Hilfsprogramme oder Binärdateien mit Dateifähigkeiten erweitern. Ist es gesetzt, werden solche Privilegienänderungen nach einem exec-Aufruf verhindert. Besonders relevant ist dies bei umfangreichen Basis-Images, die viele Dienstprogramme enthalten, welche die Anwendung von vornherein gar nicht benötigt.

Es gibt außerdem eine wichtige Wechselwirkung mit seccomp. Nicht privilegierte Aufgaben müssen in der Regel `no_new_privs` setzen, bevor sie einen seccomp-Filter im Filtermodus installieren können.<sup>[[1]](#references)</sup> Dies ist ein Grund dafür, dass gehärtete Container sowohl `Seccomp` als auch `NoNewPrivs` oft gemeinsam aktiviert haben. Aus Sicht eines Angreifers deutet das Vorhandensein beider Einstellungen meist darauf hin, dass die Umgebung bewusst und nicht zufällig konfiguriert wurde.

## <span class="translation-source-anchor" id="misconfigurations"></span>Fehlkonfigurationen

Das häufigste Problem besteht schlicht darin, die Sicherheitsmaßnahme in Umgebungen nicht zu aktivieren, in denen sie problemlos eingesetzt werden könnte. In Kubernetes ist es oft ein typischer betrieblicher Fehler, `allowPrivilegeEscalation` aktiviert zu lassen. Bei Docker und Podman hat das Weglassen der entsprechenden Sicherheitsoption denselben Effekt. Ein weiterer wiederkehrender Fehler ist die Annahme, dass Privilegienübergänge beim Ausführen von Programmen automatisch irrelevant seien, nur weil ein Container „nicht privilegiert“ ist.

Eine subtilere Kubernetes-Falle besteht darin, dass `allowPrivilegeEscalation: false` **nicht** so berücksichtigt wird, wie man es erwartet, wenn der Container `privileged` ist oder über `CAP_SYS_ADMIN` verfügt. Die Kubernetes-API dokumentiert, dass `allowPrivilegeEscalation` in diesen Fällen faktisch immer auf „true“ gesetzt ist.<sup>[[2]](#references)</sup> In der Praxis bedeutet das, dass dieses Feld als ein Indikator für den endgültigen Sicherheitsstatus betrachtet werden sollte, und nicht als Garantie dafür, dass die Laufzeitumgebung letztlich `NoNewPrivs: 1` gesetzt hat.

## <span class="translation-source-anchor" id="abuse"></span>Missbrauch

Ist `no_new_privs` nicht gesetzt, sollte zuerst geprüft werden, ob das Image Binärdateien enthält, die ihre Privilegien noch erhöhen können:

```bash
grep NoNewPrivs /proc/self/status
find / -perm -4000 -type f 2>/dev/null | head -n 50
getcap -r / 2>/dev/null | head -n 50
```

Interessante Ergebnisse sind unter anderem:

- `NoNewPrivs: 0`
- setuid-Hilfsprogramme wie `su`, `mount`, `passwd` oder distributionsspezifische Admin-Tools
- Binärdateien mit Dateicapabilities, die Netzwerk- oder Dateisystemrechte gewähren

Bei einer realen Sicherheitsüberprüfung beweisen diese Befunde für sich genommen keine funktionierende Rechteausweitung, zeigen aber genau die Binärdateien auf, die als Nächstes getestet werden sollten.

Prüfen Sie in Kubernetes außerdem, ob die YAML-Vorgaben mit der tatsächlichen Kernel-Konfiguration übereinstimmen:

```bash
NS=$(cat /var/run/secrets/kubernetes.io/serviceaccount/namespace 2>/dev/null)
kubectl get pod "$HOSTNAME" -n "$NS" -o jsonpath='{.spec.containers[*].securityContext.allowPrivilegeEscalation}{"\n"}{.spec.containers[*].securityContext.privileged}{"\n"}{.spec.containers[*].securityContext.capabilities.add}{"\n"}' 2>/dev/null
grep -E 'NoNewPrivs|Seccomp' /proc/self/status
capsh --print 2>/dev/null | grep cap_sys_admin
```

Interessante Kombinationen sind:

- `allowPrivilegeEscalation: false` in der Pod-Spezifikation, aber `NoNewPrivs: 0` im Container
- `cap_sys_admin` ist vorhanden, wodurch dem Kubernetes-Feld deutlich weniger zu trauen ist
- `Seccomp: 0` und `NoNewPrivs: 0`, was üblicherweise auf eine allgemein geschwächte Laufzeitkonfiguration und nicht auf einen einzelnen isolierten Fehler hindeutet

### <span class="translation-source-anchor" id="full-example-in-container-privilege-escalation-through-setuid"></span>Vollständiges Beispiel: Rechteausweitung im Container über setuid

Diese Einstellung verhindert normalerweise eine **Rechteausweitung innerhalb des Containers** , nicht unmittelbar einen Ausbruch aus dem Host. Wenn `NoNewPrivs` den Wert `0` hat und ein setuid-Hilfsprogramm vorhanden ist, testen Sie es ausdrücklich:

```bash
grep NoNewPrivs /proc/self/status
find / -perm -4000 -type f 2>/dev/null | head -n 20
/usr/bin/passwd -S root 2>/dev/null
```

Wenn eine bekannte setuid-Binärdatei vorhanden und funktionsfähig ist, versuchen Sie, sie so zu starten, dass der Privilegienwechsel erhalten bleibt:

```bash
/bin/su -c id 2>/dev/null
```

Dadurch gelingt zwar nicht unmittelbar ein Ausbruch aus dem Container, aber ein Zugriff mit geringen Berechtigungen innerhalb des Containers kann so zu Root-Rechten im Container führen. Dies ist oft die Voraussetzung für einen späteren Ausbruch aus dem Host über Mounts, Laufzeit-Sockets oder kernelnahe Schnittstellen.

## <span class="translation-source-anchor" id="checks"></span>Prüfungen

Mit diesen Prüfungen soll festgestellt werden, ob eine Rechteausweitung beim Ausführen von Programmen blockiert wird und ob das Image noch Hilfsprogramme enthält, die relevant wären, falls dies nicht der Fall ist.

```bash
grep NoNewPrivs /proc/self/status      # Whether exec-time privilege gain is blocked
grep -E 'Seccomp|NoNewPrivs' /proc/self/status   # Whether seccomp and no_new_privs are both active
setpriv --dump 2>/dev/null | grep -i no-new-privs   # util-linux view if available
find / -perm -4000 -type f 2>/dev/null | head -n 50   # setuid files
getcap -r / 2>/dev/null | head -n 50   # files with Linux capabilities
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt' 2>/dev/null   # Docker runtime options
kubectl get pod <pod> -n <ns> -o jsonpath='{.spec.containers[*].securityContext.allowPrivilegeEscalation}{"\n"}' 2>/dev/null
```

Interessant ist hier:

- `NoNewPrivs: 1` ist üblicherweise das sicherere Ergebnis.
- `NoNewPrivs: 0` bedeutet, dass setuid- und dateicapability-basierte Wege zur Rechteausweitung weiterhin relevant sind.
- `NoNewPrivs: 1` zusammen mit `Seccomp: 2` ist ein häufiges Anzeichen für eine gezieltere Härtung.
- Ein Kubernetes-Manifest mit `allowPrivilegeEscalation: false` ist hilfreich, maßgeblich ist jedoch der tatsächliche Kernel-Status.
- Ein minimales Image mit wenigen oder gar keinen setuid-/Dateicapability-Binärdateien bietet Angreifern weniger Möglichkeiten nach einem erfolgreichen Angriff, selbst wenn `no_new_privs` fehlt.

## <span class="translation-source-anchor" id="runtime-defaults"></span>Laufzeit-Standardeinstellungen

| Laufzeitumgebung / Plattform | Standardzustand | Standardverhalten | Häufige manuelle Abschwächungen |
| --- | --- | --- | --- |
| Docker Engine | Standardmäßig nicht aktiviert | Explizit aktiviert mit `--security-opt no-new-privileges=true`; ein daemonweiter Standardwert ist ebenfalls über `dockerd --no-new-privileges` verfügbar | Weglassen des Flags `--privileged` |
| Podman | Standardmäßig nicht aktiviert | Explizit aktiviert mit `--security-opt no-new-privileges` oder einer entsprechenden Sicherheitskonfiguration | Weglassen der Option `--privileged` |
| Kubernetes | Wird durch die Workload-Richtlinie gesteuert | `allowPrivilegeEscalation: false` fordert diesen Effekt an, aber `privileged: true` und `CAP_SYS_ADMIN` sorgen dafür, dass er effektiv aktiviert bleibt | `allowPrivilegeEscalation: true`, `privileged: true`, Hinzufügen von `CAP_SYS_ADMIN` |
| containerd / CRI-O unter Kubernetes | Folgt den Kubernetes-Workload-Einstellungen / OCI `process.noNewPrivileges` | Wird normalerweise vom Pod-Sicherheitskontext übernommen und in die OCI-Runtime-Konfiguration übersetzt | Wie in der Kubernetes-Zeile |

Dieser Schutz fehlt oft einfach deshalb, weil ihn niemand aktiviert hat, und nicht, weil die Runtime ihn nicht unterstützt.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Linux-Kernel-Dokumentation: No New Privileges Flag](https://docs.kernel.org/userspace-api/no_new_privs.html)
- [2] [Kubernetes: Sicherheitskontext für einen Pod oder Container konfigurieren](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)

{{#include ../../../../banners/hacktricks-training.md}}
