# <span class="translation-source-anchor" id="docker-forensics"></span>Docker-Forensik

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Änderungen an Containern

Für die kontinuierliche Überwachung statt eines Momentaufnahmevergleichs siehe [Dateiintegritätsüberwachung für beschreibbare Container-Ebenen und Bind-Mounts](file-integrity-monitoring.md#containers).

Es besteht der Verdacht, dass ein Docker-Container kompromittiert wurde:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Mit folgendem Befehl kannst du ganz einfach **Änderungen am Dateisystem dieses Containers seit seiner Erstellung finden** :<sup>[[1]](#references)</sup>

```bash
docker diff wordpress
C /var
C /var/lib
C /var/lib/mysql
A /var/lib/mysql/ib_logfile0
A /var/lib/mysql/ib_logfile1
A /var/lib/mysql/ibdata1
A /var/lib/mysql/mysql
A /var/lib/mysql/mysql/time_zone_leap_second.MYI
A /var/lib/mysql/mysql/general_log.CSV
...
```

Im vorherigen Befehl steht **C** für **Geändert** und **A** für **Hinzugefügt**.<sup>[[1]](#references)</sup>\
Wenn du feststellst, dass eine interessante Datei wie `/etc/shadow` geändert wurde, kannst du sie aus dem Container herunterladen, um sie auf schädliche Aktivitäten zu überprüfen:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

Du kannst sie auch **mit der Originaldatei vergleichen** , indem du einen neuen Container startest und die Datei daraus extrahierst:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

Wenn du feststellst, dass **eine verdächtige Datei hinzugefügt wurde** , kannst du auf den Container zugreifen und sie überprüfen:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>Änderungen an Images

Wenn du ein exportiertes Docker-Image erhältst (wahrscheinlich im Format `.tar`), kannst du [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) verwenden, um **eine Zusammenfassung der Änderungen zu extrahieren**:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Anschließend kannst du das Image **dekomprimieren** und auf die **Blobs zugreifen** , um nach verdächtigen Dateien zu suchen, die du möglicherweise im Änderungsverlauf gefunden hast:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Grundlegende Analyse

Du kannst **grundlegende Informationen** zum Image mit folgendem Befehl abrufen:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

Mit folgendem Befehl kannst du auch eine Zusammenfassung des **Änderungsverlaufs** abrufen:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

Mit folgendem Befehl kannst du auch aus einem Image eine **Dockerfile erstellen** :<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Eintauchen

Um hinzugefügte oder geänderte Dateien in Docker-Images zu finden, kannst du auch das Dienstprogramm [**dive**](https://github.com/wagoodman/dive) verwenden (herunterladen kannst du es unter [**Releases**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)):<sup>[[11]](#references)[[12]](#references)</sup>

Lade das gespeicherte Archiv in Docker, bevor du sein Image-Tag mit dive öffnest:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

Damit kannst du **durch die verschiedenen Blobs von Docker-Images navigieren** und prüfen, welche Dateien geändert, hinzugefügt oder entfernt wurden. Mit **Tab** wechselst du zur anderen Ansicht und mit der **Leertaste** kannst du Ordner einklappen oder öffnen.<sup>[[11]](#references)</sup>

Mit dive kannst du nicht auf den Inhalt der verschiedenen Image-Stufen zugreifen. Dazu musst du **jede Ebene dekomprimieren und darauf zugreifen**.\
Du kannst alle Ebenen eines Images in dem Verzeichnis dekomprimieren, in dem das Image entpackt wurde, indem du Folgendes ausführst:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Anmeldedaten aus dem Arbeitsspeicher

Unter Linux kann der PID-Namespace eines Vorfahren des Hosts Prozesse im untergeordneten PID-Namespace eines Containers sehen. Daher kann eine Prozessauflistung auf dem Host, etwa mit `ps -ef`, diese Prozesse anzeigen.<sup>[[14]](#references)</sup>

Wenn die Anmeldedaten, Fähigkeiten und die LSM-/ptrace-Richtlinien des Hosts dies zulassen, kann ein entsprechend privilegierter Ermittler auf dem Host **Prozessspeicher auslesen** und nach **Anmeldedaten** suchen, genau [**wie im folgenden Beispiel**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [Definitionen der container-diff-Analyzer](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [Dive v0.10.0 – README](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [Dive v0.10.0 – Release](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
