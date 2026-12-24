# <span class="translation-source-anchor" id="docker-forensics"></span>도커 포렌식

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>컨테이너 수정

스냅샷 비교가 아닌 지속적인 모니터링이 필요하다면 [컨테이너 쓰기 가능 계층 및 바인드 마운트의 파일 무결성 모니터링](file-integrity-monitoring.md#containers)을 참조하세요.

일부 도커 컨테이너가 침해되었을 가능성이 있습니다:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

다음 명령을 사용하면 **컨테이너가 생성된 이후 파일 시스템에 발생한 변경 사항을 쉽게 찾을 수 있습니다** :<sup>[[1]](#references)</sup>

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

이전 명령에서 **C**는 **변경됨**을, **A**는 **추가됨**을 의미합니다.<sup>[[1]](#references)</sup>\
`/etc/shadow` 같은 중요한 파일이 수정된 것을 발견하면, 다음 명령으로 컨테이너에서 파일을 다운로드해 악의적인 활동이 있었는지 확인할 수 있습니다:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

새 컨테이너를 실행해 파일을 추출하면 **원본 파일과 비교**할 수도 있습니다:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

**의심스러운 파일이 추가된 것**을 발견하면 컨테이너에 접속해 확인할 수 있습니다:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>이미지 수정

내보낸 도커 이미지(대개 `.tar` 형식)를 받았다면 [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases)를 사용해 **수정 사항의 요약을 추출**할 수 있습니다:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

그런 다음 이미지를 **압축 해제**하고 **블롭에 접근**해 변경 기록에서 발견한 의심스러운 파일을 검색할 수 있습니다:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>기본 분석

다음 명령을 실행하면 이미지의 **기본 정보**를 확인할 수 있습니다:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

다음 명령으로 **변경 기록** 요약도 확인할 수 있습니다:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

다음 명령으로 **이미지에서 도커파일을 생성**할 수도 있습니다:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>잠수

도커 이미지에 추가되거나 수정된 파일을 찾을 때는 [**dive**](https://github.com/wagoodman/dive) 유틸리티([**릴리스**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)에서 다운로드)를 사용할 수도 있습니다:<sup>[[11]](#references)[[12]](#references)</sup>

저장된 아카이브를 Docker에 불러온 다음 dive에서 해당 이미지 태그를 여세요:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

이 도구를 사용하면 **도커 이미지의 여러 블롭을 탐색**하여 어떤 파일이 수정, 추가 또는 삭제되었는지 확인할 수 있습니다. **tab** 키를 눌러 다른 보기로 전환하고 **space** 키를 눌러 폴더를 접거나 펼치세요.<sup>[[11]](#references)</sup>

dive에서는 이미지의 여러 단계에 있는 콘텐츠에 접근할 수 없습니다. 그러려면 **각 계층의 압축을 풀고 접근**해야 합니다.\
이미지가 압축 해제된 디렉터리에서 다음 명령을 실행하면 이미지의 모든 계층을 압축 해제할 수 있습니다:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>메모리에서 자격 증명 추출

Linux에서는 호스트의 상위 PID 네임스페이스에서 컨테이너의 하위 PID 네임스페이스에 있는 프로세스를 볼 수 있으므로, `ps -ef`와 같은 호스트 프로세스 목록에 해당 프로세스가 표시될 수 있습니다.<sup>[[14]](#references)</sup>

호스트의 자격 증명, 기능 및 LSM/ptrace 정책이 허용하는 경우, 적절한 권한을 가진 호스트 조사자는 프로세스 메모리를 **덤프**하고 **자격 증명**을 검색할 수 있습니다. [**다음 예제와 같은 방식으로**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory) 수행하면 됩니다.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [container-diff 분석기 정의](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [Dive v0.10.0 README](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [Dive v0.10.0 릴리스](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
