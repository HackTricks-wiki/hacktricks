# <span class="translation-source-anchor" id="docker-forensics"></span>Docker-forensika

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Wysiging van houers

Vir deurlopende monitering eerder as ’n momentopnamevergelyking, sien [lêerintegriteitsmonitering vir houers se skryfbare lae en bind-mounts](file-integrity-monitoring.md#containers).

Daar is vermoedens dat een of ander Docker-houer gekompromitteer is:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Jy kan maklik **veranderinge vind wat aan hierdie houer se lêerstelsel aangebring is sedert dit geskep is** met:<sup>[[1]](#references)</sup>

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

In die vorige opdrag beteken **C** **Verander** en beteken **A** **Bygevoeg**.<sup>[[1]](#references)</sup>\
As jy vind dat ’n interessante lêer soos `/etc/shadow` gewysig is, kan jy dit van die houer aflaai om vir kwaadwillige aktiwiteit te kontroleer met:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

Jy kan dit ook **met die oorspronklike vergelyk** deur ’n nuwe houer te laat loop en die lêer daaruit te onttrek:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

As jy vind dat **’n verdagte lêer bygevoeg is** , kan jy toegang tot die houer verkry en dit nagaan:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>Wysiging van beelde

Wanneer jy ’n uitgevoerde Docker-beeld ontvang (waarskynlik in `.tar`-formaat), kan jy [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) gebruik om **’n opsomming van die wysigings te onttrek**:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Dan kan jy die beeld **dekomprimeer** en toegang tot die **blobs verkry** om te soek na verdagte lêers wat jy moontlik in die veranderingsgeskiedenis gevind het:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Basiese ontleding

Jy kan **basiese inligting** oor die beeld kry deur die volgende uit te voer:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

Jy kan ook ’n opsomming van die **veranderingsgeskiedenis** kry met:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

Jy kan ook ’n **Dockerfile uit ’n beeld genereer** met:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Duik

Om bygevoegde of gewysigde lêers in Docker-beelde te vind, kan jy ook die nutsprogram [**dive**](https://github.com/wagoodman/dive) gebruik (laai dit af vanaf [**vrystellings**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)):<sup>[[11]](#references)[[12]](#references)</sup>

Laai die gestoorde argief in Docker voordat jy die beeldmerker met dive oopmaak:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

Hiermee kan jy **deur die verskillende blobs van Docker-beelde navigeer** en nagaan watter lêers gewysig, bygevoeg of verwyder is. Gebruik **tab** om na die ander aansig te beweeg en **spasie** om vouers in of uit te vou.<sup>[[11]](#references)</sup>

Met dive sal jy nie toegang tot die inhoud van die verskillende fases van die beeld kan kry nie. Om dit te doen, moet jy **elke laag dekomprimeer en toegang daartoe verkry**.\
Jy kan al die lae van ’n beeld dekomprimeer vanuit die gids waarin die beeld gedekomprimeer is deur die volgende uit te voer:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Geloofsbriewe uit geheue

Op Linux kan die gasheer se voorouer-PID-naamruimte prosesse in ’n houer se kind-PID-naamruimte sien; ’n proseslys op die gasheer, soos `ps -ef`, kan hulle dus vertoon.<sup>[[14]](#references)</sup>

Wanneer die gasheer se geloofsbriewe, vermoëns en LSM/ptrace-beleid dit toelaat, kan ’n gasheernavorser met die toepaslike voorregte **prosesgeheue dump** en na **geloofsbriewe** soek, net [**soos in die volgende voorbeeld**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [container-diff-ontlederdefinisies](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [Dive v0.10.0 LEESMY](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [Dive v0.10.0-vrystelling](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
