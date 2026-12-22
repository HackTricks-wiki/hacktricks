# cgroup-Namespace

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Überblick

Der cgroup-Namespace ersetzt keine cgroups und setzt selbst keine Ressourcenlimits durch. Stattdessen ändert er, **wie die cgroup-Hierarchie dargestellt wird** . Mit anderen Worten: Er virtualisiert die sichtbaren Informationen zum cgroup-Pfad, sodass die Workload eine auf den Container beschränkte Ansicht statt der vollständigen Host-Hierarchie erhält.

Dabei geht es hauptsächlich um Sichtbarkeit und die Verringerung der verfügbaren Informationen. Dadurch wirkt die Umgebung in sich abgeschlossen und gibt weniger über die cgroup-Struktur des Hosts preis. Das mag nach wenig klingen, ist aber trotzdem wichtig, denn unnötige Einblicke in die Host-Struktur können die Aufklärung erleichtern und von der Umgebung abhängige Exploit-Ketten vereinfachen.

## <span class="translation-source-anchor" id="operation"></span>Funktionsweise

Ohne einen privaten cgroup-Namespace sieht ein Prozess möglicherweise cgroup-Pfade relativ zum Host, die mehr von der Maschinenhierarchie preisgeben als nötig. Mit einem privaten cgroup-Namespace werden `/proc/self/cgroup` und ähnliche Informationen stärker auf die eigene Sicht des Containers beschränkt. Das ist besonders hilfreich bei modernen Runtime-Stacks, bei denen die Workload eine übersichtlichere Umgebung sehen soll, die weniger über den Host preisgibt.

Die Virtualisierung wirkt sich auch auf `/proc/<pid>/mountinfo` aus, nicht nur auf `/proc/<pid>/cgroup`. Liest man einen anderen Prozess aus der Perspektive eines anderen cgroup-Namespace, werden Pfade außerhalb der eigenen Namespace-Wurzel mit vorangestellten `../`-Komponenten angezeigt. Das ist ein nützlicher Hinweis darauf, dass man über den delegierten Teilbaum hinausblickt. Ein wichtiger Hinweis für Labs und Post-Exploitation: Bei einem neu erstellten cgroup-Namespace muss häufig zunächst **das cgroupfs-Dateisystem innerhalb dieses Namespace erneut eingehängt werden** , damit `mountinfo` die neue Wurzel korrekt widerspiegelt. Andernfalls wird möglicherweise weiterhin eine Mount-Wurzel wie `/..` angezeigt. Das bedeutet, dass der geerbte Mount noch immer eine Ansicht mit einer übergeordneten Wurzel offenlegt, obwohl sich der Namespace selbst bereits geändert hat.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Praktische Übung

So kannst du einen cgroup-Namespace untersuchen:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

Wenn `mountinfo` die neue cgroup-Namespace-Wurzel deutlicher anzeigen soll, hänge das cgroup-Dateisystem innerhalb des neuen Namespace erneut ein und vergleiche die Ausgabe anschließend:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Und vergleiche das Laufzeitverhalten mit:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

Bei der Änderung geht es hauptsächlich darum, was der Prozess sehen kann, nicht darum, ob eine cgroup-Erzwingung vorhanden ist.

## <span class="translation-source-anchor" id="security-impact"></span>Sicherheitsauswirkungen

Der cgroup-Namespace lässt sich am besten als **Härtungsschicht für die Sichtbarkeit** verstehen. Für sich genommen verhindert er keinen Ausbruch, wenn der Container beschreibbare cgroup-Mounts, weitreichende Capabilities oder eine unsichere cgroup-v1-Umgebung hat. Wird jedoch der cgroup-Namespace des Hosts gemeinsam genutzt, erfährt der Prozess mehr darüber, wie das System organisiert ist, und kann Host-relative cgroup-Pfade leichter mit anderen Beobachtungen in Verbindung bringen.

Bei **cgroup v2** gewinnt der Namespace etwas mehr an Bedeutung, weil die Delegierungsregeln strenger sind. Wenn die Hierarchie mit `nsdelegate` eingehängt ist, behandelt der Kernel Cgroup-Namespaces als Delegationsgrenzen: Steuerungsdateien von übergeordneten Cgroups sollen für den Delegationsempfänger nicht erreichbar sein, und Schreibzugriffe im Namespace-Stammverzeichnis sind auf delegationssichere Dateien wie `cgroup.procs`, `cgroup.threads` und `cgroup.subtree_control` beschränkt.<sup>[[2]](#references)</sup> Dadurch wird der Namespace allein zwar noch nicht zu einem Mittel zum Ausbrechen, aber es verändert, was eine kompromittierte Workload untersuchen kann und wo sie sicher untergeordnete Cgroups erstellen kann.

Auch wenn dieser Namespace bei Berichten über Container-Ausbrüche meist nicht im Mittelpunkt steht, trägt er dennoch zum übergeordneten Ziel bei, die Offenlegung von Host-Informationen zu minimieren und die Cgroup-Delegation einzuschränken.

## <span class="translation-source-anchor" id="abuse"></span>Missbrauch

Der unmittelbare Nutzen für einen Missbrauch liegt hauptsächlich in der Aufklärung. Wenn der Cgroup-Namespace des Hosts gemeinsam genutzt wird, vergleiche die sichtbaren Pfade und suche nach Hinweisen auf die Hierarchie des Hosts:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Wenn außerdem beschreibbare Cgroup-Pfade zugänglich sind, verbinde diese Einblicke mit einer Suche nach gefährlichen Legacy-Schnittstellen:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

Der Namespace selbst ermöglicht nur selten einen sofortigen Ausbruch, macht die Umgebung aber oft leichter zu erfassen, bevor Cgroup-basierte Missbrauchstechniken getestet werden.

Ein kurzer Abgleich mit der Laufzeitumgebung hilft ebenfalls dabei, den Angriffsweg zu priorisieren. Docker bietet `--cgroupns=host|private`, während Podman `host`, `private`, `container:<id>` und `ns:<path>` unterstützt. Bei Podman ist die Standardeinstellung normalerweise **`host` bei cgroup v1** und **`private` bei cgroup v2**. Anhand der Cgroup-Version lässt sich also bereits erkennen, welche Namespace-Konfiguration wahrscheinlicher ist, noch bevor du die vollständige OCI-Konfiguration untersuchst.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Aufklärung unter modernem v2: Handelt es sich um einen delegierten Teilbaum?

Auf modernen Hosts lautet die entscheidende Frage oft nicht `release_agent`, sondern ob sich der aktuelle Prozess in einem delegierten **Cgroup-v2** -Teilbaum befindet und über genügend Einblick oder Schreibrechte verfügt, um verschachtelte Gruppen anzulegen:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Nützliche Hinweise zur Interpretation:

- `cgroup2fs` bedeutet, dass du dich in der vereinheitlichten v2-Hierarchie befindest; klassische, ausschließlich für v1 geltende `release_agent`-Ketten sollten daher nicht deine erste Vermutung sein.
- `cgroup.controllers` zeigt, welche Controller vom übergeordneten Cgroup aus verfügbar sind und somit potenziell an untergeordnete Cgroups weitergegeben werden können.
- `cgroup.subtree_control` zeigt, welche Controller für untergeordnete Cgroups tatsächlich aktiviert sind.
- `cgroup.events` stellt `populated=0/1` bereit. Das ist nützlich, um zu beobachten, ob ein Teilbaum leer geworden ist, aber es ist **kein** Mittel zur Ausführung von Code auf dem Host wie v1 `release_agent`.

Wenn du bereits über ausreichende Berechtigungen verfügst, um den Namespace eines anderen Prozesses direkt zu untersuchen, vergleiche die Ansichten mit:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Übernommene Migrations-Dateideskriptoren unter Cgroup v2

Ein **beschreibbarer Dateideskriptor für `cgroup.procs`, der von einem stärker privilegierten Prozess geöffnet wurde** , kann seine Migrationsberechtigung auch nach einer Änderung der Anmeldedaten behalten; das Erstellen eines privaten Cgroup-Namespace entzieht diese Berechtigung nicht. Prüfe dies, wenn ein Administrator mit `nsenter --join-cgroup` einen angreiferkontrollierten Namespace betritt und dort ein Programm ausführt: Anders als `nsenter -C` verschiebt `--join-cgroup` den neuen Prozess auch in die Cgroup des Ziels. Bei ungepatchtem util-linux kann dieser mit erhöhten Rechten geöffnete Dateideskriptor auch nach dem Ablegen der Berechtigungen und dem Ausführen des Zielprogramms verfügbar bleiben. Der Kernel prüft die Migrationsberechtigung anhand der mit dem Dateideskriptor gespeicherten Anmeldeinformationen des öffnenden Prozesses und nicht einfach anhand der aktuellen UID des schreibenden Prozesses.<sup>[[3]](#references)[[4]](#references)</sup>

Suchen Sie im ausgeführten Programm zuerst nach einem geerbten Dateideskriptor und testen Sie dann mit einer **entbehrlichen PID, die im PID-Namensraum des schreibenden Prozesses sichtbar ist**. Schreiben Sie in den vorhandenen Dateideskriptor. Ein erneutes Öffnen von `/proc/self/fd/N` oder des cgroup-Pfads würde die aktuellen Anmeldedaten verwenden und kann fehlschlagen, obwohl der geerbte Dateideskriptor funktioniert.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Befindet sich das Ziel außerhalb des aktuellen PID-Namensraums, muss ein Prozess auf der Host-Seite den Dateideskriptor entgegennehmen (beispielsweise über `SCM_RIGHTS`) und eine auf dem Host sichtbare PID bereitstellen. Eine erfolgreiche Migration kann einen Host-Prozess den Ressourcen- oder Freezer-Steuerungen der Ziel-cgroup unterstellen; sie bedeutet **keine** Codeausführung auf dem Host und keine autonome Rechteausweitung. Dazu muss ein privilegierter Operator einen Hilfsprozess aufrufen, der den Dateideskriptor offenlegt.<sup>[[3]](#references)</sup>

Mit `nsdelegate` weist cgroup v2 Migrationen über die Grenze des cgroup-Namensraums von innerhalb dieses Namensraums aus zurück. Für den demonstrierten Effekt über die Grenze hinweg ist die Weiterleitung über die Host-Seite erforderlich.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Vollständiges Beispiel: gemeinsamer cgroup-Namensraum + beschreibbares cgroup v1

Der cgroup-Namensraum allein reicht in der Regel nicht für einen Ausbruch aus. Die praktische Rechteausweitung tritt ein, wenn hostoffenlegende cgroup-Pfade mit beschreibbaren cgroup-v1-Schnittstellen kombiniert werden:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Sind diese Dateien erreichbar und beschreibbar, wechseln Sie sofort zum vollständigen `release_agent`-Ausnutzungsablauf aus [cgroups.md](../cgroups.md). Die Auswirkung ist die Ausführung von Host-Code innerhalb des Containers.

Ohne beschreibbare cgroup-Schnittstellen beschränkt sich die Auswirkung in der Regel auf die Erkundung.

## <span class="translation-source-anchor" id="checks"></span>Prüfungen

Mit diesen Befehlen soll geprüft werden, ob der Prozess eine private Sicht auf den cgroup-Namensraum hat oder mehr über die Host-Hierarchie erfährt als unbedingt nötig.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Das ist hier interessant:

- Wenn die Kennung des Namensraums mit der eines für Sie relevanten Host-Prozesses übereinstimmt, wird der cgroup-Namensraum möglicherweise gemeinsam genutzt.
- Hostoffenlegende Pfade in `/proc/self/cgroup` oder auf Vorfahrenwurzeln verweisende Einträge in `mountinfo` sind auch dann nützliche Erkundungshinweise, wenn sie nicht direkt ausnutzbar sind.
- Wird `cgroup2fs` verwendet, sollten Sie sich auf Delegierung, sichtbare Controller und beschreibbare Teilbäume konzentrieren, statt davon auszugehen, dass die alten v1-Mechanismen weiterhin verfügbar sind.
- Sind auch cgroup-Einhängungen beschreibbar, gewinnt die Frage der Sichtbarkeit deutlich an Bedeutung.

Der cgroup-Namensraum sollte als Ebene zur Härtung der Sichtbarkeit betrachtet werden, nicht als primärer Mechanismus zur Verhinderung von Ausbrüchen. Eine unnötige Offenlegung der cgroup-Struktur des Hosts liefert Angreifern zusätzliche Erkundungsmöglichkeiten.



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [cgroup_namespaces(7) — Linux-Handbuchseite](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Control Group v2 — Dokumentation des Linux-Kernels](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup gibt die Berechtigung zur Migration in die Root-cgroup preis](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: cgroup.procs-Dateideskriptor nach dem Beitritt schließen, um das Preisgeben von Berechtigungen zu verhindern](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
