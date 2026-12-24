# <span class="translation-source-anchor" id="docker-forensics"></span>Analisi forense di Docker

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Modifiche al container

Per un monitoraggio continuo anziché un confronto tra snapshot, consulta [il monitoraggio dell’integrità dei file per i livelli scrivibili dei container e i bind mount](file-integrity-monitoring.md#containers).

Si sospetta che un container Docker sia stato compromesso:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Puoi facilmente **individuare le modifiche apportate al filesystem di questo container dalla sua creazione** con:<sup>[[1]](#references)</sup>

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

Nel comando precedente **C** significa **Modificato** e **A** significa **Aggiunto**.<sup>[[1]](#references)</sup>\
Se scopri che un file interessante, come `/etc/shadow`, è stato modificato, puoi scaricarlo dal container per verificare eventuali attività dannose con:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

Puoi anche **confrontarlo con quello originale** avviando un nuovo container ed estraendo il file da esso:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

Se scopri che **è stato aggiunto un file sospetto** , puoi accedere al container e controllarlo:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>Modifiche alle immagini

Quando ti viene fornita un'immagine Docker esportata (probabilmente in formato `.tar`), puoi usare [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) per **estrarre un riepilogo delle modifiche**:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Puoi quindi **decomprimere** l'immagine e **accedere ai blob** per cercare i file sospetti che potresti aver trovato nella cronologia delle modifiche:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Analisi di base

Puoi ottenere **informazioni di base** sull'immagine eseguendo:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

Puoi anche ottenere un riepilogo della **cronologia delle modifiche** con:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

Puoi anche generare un **Dockerfile da un'immagine** con:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Immergiti

Per trovare file aggiunti o modificati nelle immagini Docker, puoi anche usare l'utilità [**dive**](https://github.com/wagoodman/dive) (scaricala dalle [**release**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)):<sup>[[11]](#references)[[12]](#references)</sup>

Carica l'archivio salvato in Docker prima di aprire il tag dell'immagine con dive:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

Questo ti permette di **esplorare i diversi blob delle immagini Docker** e controllare quali file sono stati modificati, aggiunti o rimossi. Usa **tab** per passare all'altra visualizzazione e **spazio** per comprimere o espandere le cartelle.<sup>[[11]](#references)</sup>

Con dive non potrai accedere ai contenuti delle diverse fasi dell'immagine. Per farlo, dovrai **decomprimere ogni livello e accedervi**.\
Puoi decomprimere tutti i livelli di un'immagine dalla directory in cui è stata decompressa, eseguendo:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Credenziali dalla memoria

Su Linux, lo spazio dei nomi PID antenato dell'host può vedere i processi nello spazio dei nomi PID figlio di un container, quindi un elenco dei processi dell'host, come `ps -ef`, può mostrarli.<sup>[[14]](#references)</sup>

Quando le credenziali dell'host, le capability e i criteri LSM/ptrace lo consentono, un investigatore sull'host con privilegi adeguati può **scaricare la memoria del processo** e cercare **credenziali** , proprio [**come nell'esempio seguente**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [definizioni dell'analizzatore container-diff](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [ملف README لـ Dive v0.10.0](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [Versione 0.10.0 di Dive](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
