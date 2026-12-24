# <span class="translation-source-anchor" id="docker-forensics"></span>Analiza śledcza Dockera

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Modyfikacje kontenerów

W przypadku ciągłego monitorowania zamiast porównywania migawki zobacz [monitorowanie integralności plików w zapisywalnych warstwach kontenerów i punktach montowania bind](file-integrity-monitoring.md#containers).

Istnieje podejrzenie, że doszło do naruszenia bezpieczeństwa któregoś z kontenerów Dockera:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Możesz łatwo **znaleźć zmiany wprowadzone w systemie plików tego kontenera od momentu jego utworzenia** za pomocą:<sup>[[1]](#references)</sup>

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

W poprzednim poleceniu **C** oznacza **zmieniono** , a **A** oznacza **dodano**.<sup>[[1]](#references)</sup>\
Jeśli zauważysz, że zmodyfikowano jakiś interesujący plik, na przykład `/etc/shadow`, możesz pobrać go z kontenera, aby sprawdzić, czy nie doszło do złośliwej aktywności:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

Możesz również **porównać go z oryginałem** , uruchamiając nowy kontener i pobierając z niego plik:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

Jeśli zauważysz, że **dodano jakiś podejrzany plik** , możesz uzyskać dostęp do kontenera i go sprawdzić:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>Modyfikacje obrazów

Jeśli otrzymasz wyeksportowany obraz Dockera (prawdopodobnie w formacie `.tar`), możesz użyć narzędzia [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases), aby **uzyskać podsumowanie modyfikacji**:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Następnie możesz **rozpakować** obraz i **uzyskać dostęp do obiektów blob** , aby wyszukać podejrzane pliki, które mogłeś zauważyć w historii zmian:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Podstawowa analiza

Możesz uzyskać **podstawowe informacje** o obrazie, uruchamiając:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

Możesz również wyświetlić podsumowanie **historii zmian** za pomocą:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

Możesz także wygenerować **plik Dockerfile na podstawie obrazu** za pomocą:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Zanurz się

Aby znaleźć dodane lub zmodyfikowane pliki w obrazach Dockera, możesz również użyć narzędzia [**dive**](https://github.com/wagoodman/dive) (pobierz je ze strony [**wydań**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)):<sup>[[11]](#references)[[12]](#references)</sup>

Przed otwarciem znacznika obrazu w programie dive wczytaj zapisane archiwum do Dockera:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

Pozwala to **poruszać się po różnych obiektach blob obrazów Dockera** i sprawdzać, które pliki zostały zmodyfikowane, dodane lub usunięte. Użyj klawisza **Tab** , aby przejść do drugiego widoku, a klawisza **spacji** , aby zwinąć lub rozwinąć foldery.<sup>[[11]](#references)</sup>

Za pomocą dive nie uzyskasz dostępu do zawartości poszczególnych etapów obrazu. Aby to zrobić, musisz **rozpakować każdą warstwę i uzyskać do niej dostęp**.\
Możesz rozpakować wszystkie warstwy obrazu z katalogu, w którym rozpakowano obraz, uruchamiając:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Dane uwierzytelniające w pamięci

W systemie Linux nadrzędna przestrzeń nazw PID hosta może widzieć procesy w podrzędnej przestrzeni nazw PID kontenera, więc lista procesów hosta, taka jak `ps -ef`, może je wyświetlać.<sup>[[14]](#references)</sup>

Jeśli pozwalają na to dane uwierzytelniające hosta, uprawnienia i zasady LSM/ptrace, odpowiednio uprzywilejowany śledczy na hoście może **zrzucić pamięć procesu** i wyszukać **dane uwierzytelniające** , tak jak pokazano [**w poniższym przykładzie**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [definicje analizatorów container-diff](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [Plik README Dive v0.10.0](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [Wydanie Dive v0.10.0](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
