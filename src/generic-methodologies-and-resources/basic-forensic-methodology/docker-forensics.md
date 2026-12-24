# <span class="translation-source-anchor" id="docker-forensics"></span>Криміналістичний аналіз Docker

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Зміни в контейнері

Для постійного моніторингу, а не порівняння знімків, див. [моніторинг цілісності файлів у доступних для запису шарах контейнерів і точках монтування bind](file-integrity-monitoring.md#containers).

Є підозри, що якийсь контейнер Docker було скомпрометовано:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Ви можете легко **знайти зміни у файловій системі цього контейнера, внесені з моменту його створення** за допомогою:<sup>[[1]](#references)</sup>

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

У попередній команді **C** означає **змінено** , а **A** — **додано**.<sup>[[1]](#references)</sup>\
Якщо ви виявите, що було змінено якийсь цікавий файл, наприклад `/etc/shadow`, його можна завантажити з контейнера, щоб перевірити на наявність зловмисної активності:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

Також можна **порівняти його з оригіналом** , запустивши новий контейнер і витягнувши з нього файл:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

Якщо ви виявите, що **додано підозрілий файл** , можете отримати доступ до контейнера й перевірити його:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>Зміни в образах

Якщо вам надали експортований образ Docker (імовірно, у форматі `.tar`), скористайтеся [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases), щоб **отримати зведення змін**:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Потім можна **розпакувати** образ і **отримати доступ до блобів** , щоб пошукати підозрілі файли, які ви могли виявити в історії змін:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Базовий аналіз

Ви можете отримати **основну інформацію** про образ за допомогою команди:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

Також можна отримати зведену **історію змін** за допомогою команди:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

Також можна **створити Dockerfile з образу** за допомогою команди:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Зануритися

Щоб знайти додані або змінені файли в образах Docker, можна скористатися утилітою [**dive**](https://github.com/wagoodman/dive) (завантажте її зі сторінки [**випусків**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)):<sup>[[11]](#references)[[12]](#references)</sup>

Перш ніж відкривати тег образу за допомогою dive, завантажте збережений архів у Docker:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

Це дає змогу **переглядати різні блоби образів Docker** і перевіряти, які файли було змінено, додано або видалено. Натисніть **tab** , щоб перейти до іншого подання, і **пробіл** , щоб згорнути або розгорнути папки.<sup>[[11]](#references)</sup>

За допомогою dive не вдасться отримати доступ до вмісту різних етапів образу. Для цього потрібно **розпакувати кожен шар і отримати до нього доступ**.\
Розпакувати всі шари образу можна з каталогу, до якого було розпаковано образ, виконавши:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Облікові дані в пам’яті

У Linux батьківський простір імен PID хоста може бачити процеси в дочірньому просторі імен PID контейнера, тому їх може показувати список процесів хоста, наприклад `ps -ef`.<sup>[[14]](#references)</sup>

Якщо це дозволяють облікові дані хоста, його можливості та політика LSM/ptrace, дослідник на хості з відповідними привілеями може **зняти дамп пам’яті процесу** та пошукати **облікові дані** — так само, [**як у наведеному прикладі**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [визначення аналізаторів container-diff](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [README Dive v0.10.0](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [реліз Dive v0.10.0](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
