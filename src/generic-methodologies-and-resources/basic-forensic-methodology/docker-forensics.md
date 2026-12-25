# <span class="translation-source-anchor" id="docker-forensics"></span>Forenzika Dockera

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Izmene kontejnera

Za kontinuirano praćenje umesto poređenja snimaka pogledajte [praćenje integriteta datoteka za upisive slojeve kontejnera i bind montiranja](file-integrity-monitoring.md#containers).

Postoji sumnja da je neki Docker kontejner kompromitovan:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Možete lako **pronaći izmene napravljene u sistemu datoteka ovog kontejnera od njegovog kreiranja** pomoću:<sup>[[1]](#references)</sup>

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

U prethodnoj komandi **C** znači **Izmenjeno** , a **A** znači **Dodato**.<sup>[[1]](#references)</sup>\
Ako utvrdite da je neka zanimljiva datoteka, kao što je `/etc/shadow`, izmenjena, možete da je preuzmete iz kontejnera i proverite da li sadrži tragove zlonamerne aktivnosti pomoću:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

Možete i da je **uporedite sa originalnom datotekom** tako što ćete pokrenuti novi kontejner i iz njega izdvojiti datoteku:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

Ako utvrdite da je **dodata sumnjiva datoteka** , možete da pristupite kontejneru i proverite je:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>Izmene slika

Kada dobijete izvezenu Docker sliku (verovatno u formatu `.tar`), možete da upotrebite [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) da biste **izdvojili sažetak izmena**:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Zatim možete da **dekompresujete** sliku i **pristupite blobovima** da biste potražili sumnjive datoteke koje ste možda uočili u istoriji izmena:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Osnovna analiza

Možete da dobijete **osnovne informacije** o slici pomoću komande:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

Možete da dobijete i sažetak **istorije izmena** pomoću:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

Možete i da napravite **Dockerfile iz slike** pomoću:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Зароните

Da biste pronašli dodate/izmenjene datoteke u Docker slikama, možete da upotrebite i alatku [**dive**](https://github.com/wagoodman/dive) (preuzmite je sa stranice [**izdanja**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)):<sup>[[11]](#references)[[12]](#references)</sup>

Uvezite sačuvanu arhivu u Docker pre nego što pomoću alatke dive otvorite njenu oznaku slike:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

To vam omogućava da **pregledate različite blobove Docker slika** i proverite koje su datoteke izmenjene/dodate/uklonjene. Pritisnite **Tab** da biste prešli na drugi prikaz, a **razmaknicu** da biste skupili/otvorili fascikle.<sup>[[11]](#references)</sup>

Pomoću alatke dive nećete moći da pristupite sadržaju različitih faza slike. Da biste to uradili, moraćete da **dekompresujete svaki sloj i pristupite mu**.\
Sve slojeve slike možete da dekompresujete iz direktorijuma u koji je slika dekompresovana tako što ćete izvršiti:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Akreditivi iz memorije

Na Linuxu, nadređeni PID prostor imena hosta može da vidi procese u podređenom PID prostoru imena kontejnera, pa ih zato može prikazati i lista procesa na hostu, kao što je `ps -ef`.<sup>[[14]](#references)</sup>

Kada to dozvoljavaju akreditivi hosta, mogućnosti i LSM/ptrace pravila, istražitelj na hostu sa odgovarajućim privilegijama može da **izbaci sadržaj memorije procesa** i potraži **akreditive** , baš kao [**u sledećem primeru**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [дефиниције анализатора container-diff](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [README за Dive v0.10.0](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [издање Dive v0.10.0](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
