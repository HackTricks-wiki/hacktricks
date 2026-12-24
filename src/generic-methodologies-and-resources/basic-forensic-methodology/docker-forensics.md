# <span class="translation-source-anchor" id="docker-forensics"></span>Docker Adli İncelemesi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Konteyner değişiklikleri

Anlık görüntü karşılaştırması yerine sürekli izleme için [konteynerlerin yazılabilir katmanları ve bağlama noktaları için dosya bütünlüğü izleme](file-integrity-monitoring.md#containers) bölümüne bakın.

Bazı Docker konteynerlerinin güvenliğinin ihlal edildiğine dair şüpheler var:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Bu konteynerin dosya sisteminde oluşturulduğundan bu yana yapılan **değişiklikleri kolayca bulabilirsiniz** :<sup>[[1]](#references)</sup>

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

Önceki komutta **C** , **Değiştirildi** anlamına gelir; **A** ise **Eklendi** anlamına gelir.<sup>[[1]](#references)</sup>\
`/etc/shadow` gibi ilginç bir dosyanın değiştirildiğini fark ederseniz, kötü amaçlı etkinlikleri kontrol etmek için dosyayı konteynerden şu komutla indirebilirsiniz:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

Ayrıca yeni bir konteyner çalıştırıp dosyayı buradan çıkararak **özgün dosyayla karşılaştırabilirsiniz** :<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

**Şüpheli bir dosyanın eklendiğini** fark ederseniz konteynere erişip dosyayı inceleyebilirsiniz:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>İmaj değişiklikleri

Dışa aktarılmış bir Docker imajı (muhtemelen `.tar` biçiminde) size verildiğinde, değişikliklerin **özetini çıkarmak** için [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) aracını kullanabilirsiniz:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Ardından imajı **açıp** değişiklik geçmişinde bulmuş olabileceğiniz şüpheli dosyaları aramak için **blob'lara erişebilirsiniz** :<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Temel Analiz

İmajdan **temel bilgileri** şu komutla alabilirsiniz:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

Ayrıca şu komutla **değişiklik geçmişinin** özetini alabilirsiniz:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

Ayrıca şu komutla **bir imajdan Dockerfile oluşturabilirsiniz** :<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Dalış

Docker imajlarına eklenen/değiştirilen dosyaları bulmak için [**dive**](https://github.com/wagoodman/dive) yardımcı programını da kullanabilirsiniz ([**sürümler**](https://github.com/wagoodman/dive/releases/tag/v0.10.0) bölümünden indirin):<sup>[[11]](#references)[[12]](#references)</sup>

Kaydedilmiş arşivi dive ile imaj etiketini açmadan önce Docker'a yükleyin:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

Bu sayede **Docker imajlarının farklı blob'ları arasında gezinebilir** ve hangi dosyaların değiştirildiğini/eklendiğini/kaldırıldığını kontrol edebilirsiniz. Diğer görünüme geçmek için **tab** , klasörleri daraltmak/genişletmek için **boşluk** tuşunu kullanın.<sup>[[11]](#references)</sup>

Dive ile imajın farklı aşamalarının içeriğine erişemezsiniz. Bunun için **her katmanı açıp erişmeniz** gerekir.\
Bir imajın tüm katmanlarını, imajın açıldığı dizinde şu komutu çalıştırarak açabilirsiniz:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Bellekteki kimlik bilgileri

Linux'ta ana makinenin üst PID ad alanı, konteynerin alt PID ad alanındaki işlemleri görebilir; bu nedenle `ps -ef` gibi bir ana makine işlem listesi bu işlemleri gösterebilir.<sup>[[14]](#references)</sup>

Ana makinenin kimlik bilgileri, yetenekleri ve LSM/ptrace politikası izin verdiğinde, gerekli ayrıcalıklara sahip bir ana makine araştırmacısı **işlem belleğini dökebilir** ve **kimlik bilgilerini** [**aşağıdaki örnekte olduğu gibi**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory) arayabilir.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [container-diff çözümleyici tanımları](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [Dive v0.10.0 Benioku dosyası](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [Dive v0.10.0 sürümü](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
