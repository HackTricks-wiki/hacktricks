# <span class="translation-source-anchor" id="docker-forensics"></span>Análisis forense de Docker

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Modificación de contenedores

Para la supervisión continua, en lugar de comparar instantáneas, consulta [la supervisión de la integridad de archivos en las capas escribibles de los contenedores y los montajes bind](file-integrity-monitoring.md#containers).

Hay sospechas de que algún contenedor de Docker se ha visto comprometido:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Puedes **encontrar fácilmente los cambios realizados en el sistema de archivos de este contenedor desde su creación** con:<sup>[[1]](#references)</sup>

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

En el comando anterior, **C** significa **modificado** y **A** significa **añadido**.<sup>[[1]](#references)</sup>\
Si encuentras que se modificó algún archivo interesante, como `/etc/shadow`, puedes descargarlo del contenedor para comprobar si hay actividad maliciosa con:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

También puedes **compararlo con el original** iniciando un contenedor nuevo y extrayendo el archivo de él:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

Si encuentras que **se añadió algún archivo sospechoso** , puedes acceder al contenedor y comprobarlo:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>Modificaciones de imágenes

Si te proporcionan una imagen de Docker exportada (probablemente en formato `.tar`), puedes usar [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) para **extraer un resumen de las modificaciones**:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Luego, puedes **descomprimir** la imagen y **acceder a los blobs** para buscar archivos sospechosos que hayas encontrado en el historial de cambios:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Análisis básico

Puedes obtener **información básica** de la imagen ejecutando:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

También puedes obtener un resumen del **historial de cambios** con:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

También puedes generar un **Dockerfile a partir de una imagen** con:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Sumérgete

Para encontrar archivos añadidos o modificados en imágenes de Docker, también puedes usar la utilidad [**dive**](https://github.com/wagoodman/dive) (descárgala de [**versiones**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)):<sup>[[11]](#references)[[12]](#references)</sup>

Carga el archivo guardado en Docker antes de abrir su etiqueta de imagen con dive:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

Esto te permite **navegar por los distintos blobs de las imágenes de Docker** y comprobar qué archivos se modificaron, añadieron o eliminaron. Usa **tab** para cambiar a la otra vista y **espacio** para contraer o expandir carpetas.<sup>[[11]](#references)</sup>

Con dive no podrás acceder al contenido de las distintas etapas de la imagen. Para hacerlo, tendrás que **descomprimir cada capa y acceder a ella**.\
Puedes descomprimir todas las capas de una imagen desde el directorio donde se descomprimió la imagen ejecutando:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Credenciales en memoria

En Linux, el espacio de nombres PID ancestral del host puede ver los procesos del espacio de nombres PID secundario de un contenedor, por lo que una lista de procesos del host, como `ps -ef`, puede mostrarlos.<sup>[[14]](#references)</sup>

Cuando las credenciales del host, las capacidades y las políticas de LSM/ptrace lo permitan, un investigador del host con los privilegios adecuados puede **volcar la memoria de los procesos** y buscar **credenciales** , igual que [**en el siguiente ejemplo**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [definiciones del analizador container-diff](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [README de Dive v0.10.0](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [versión de Dive v0.10.0](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
