# <span class="translation-source-anchor" id="docker-forensics"></span>Docker 取证

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>容器修改

如需持续监控，而非对比快照，请参阅[容器可写层和绑定挂载的文件完整性监控](file-integrity-monitoring.md#containers)。

有人怀疑某个 Docker 容器已遭到入侵：

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

你可以轻松**找出自容器创建以来其文件系统发生的更改**：<sup>[[1]](#references)</sup>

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

在上一条命令中，**C** 表示**已更改**，**A** 表示**已添加**。<sup>[[1]](#references)</sup>\
如果发现 `/etc/shadow` 之类的重要文件被修改，可以将其从容器中下载下来，以检查是否存在恶意活动：<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

你也可以启动一个新容器并从中提取文件，**将其与原始文件进行比较**：<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

如果发现**添加了可疑文件**，可以访问容器并检查该文件：<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>镜像修改

如果收到导出的 Docker 镜像（可能是 `.tar` 格式），可以使用 [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) **提取修改摘要**：<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

然后，你可以**解压**镜像并**访问各个数据块**，以查找可能在更改历史记录中发现的可疑文件：<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>基本分析

运行以下命令即可获取镜像的**基本信息**：<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

你也可以使用以下命令获取**更改历史摘要**：<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

你也可以使用以下命令从镜像**生成 Dockerfile**：<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>潜入

要查找 Docker 镜像中添加或修改的文件，也可以使用 [**dive**](https://github.com/wagoodman/dive) 实用工具（从 [**发布页面**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)下载）：<sup>[[11]](#references)[[12]](#references)</sup>

使用 dive 打开镜像标签之前，先将保存的归档文件加载到 Docker 中：<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

这样，你就可以**浏览 Docker 镜像中的不同数据块**，并检查哪些文件被修改、添加或删除。使用 **tab** 切换到另一个视图，使用 **space** 折叠或展开文件夹。<sup>[[11]](#references)</sup>

使用 dive 无法访问镜像不同阶段的内容。要查看这些内容，你需要**解压每一层并访问它**。\
你可以在镜像解压目录中运行以下命令，解压镜像的所有层：

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>内存中的凭据

在 Linux 上，宿主机的祖先 PID 命名空间可以查看容器子 PID 命名空间中的进程，因此，使用 `ps -ef` 等命令列出宿主机进程时，也可能会显示这些进程。<sup>[[14]](#references)</sup>

在宿主机凭据、能力以及 LSM/ptrace 策略允许的情况下， 权限适当的宿主机调查人员可以**转储进程内存**并搜索**凭据**，[**就像以下示例中那样**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory)。<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [container-diff 分析器定义](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [Dive v0.10.0 README](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [Dive v0.10.0 发布说明](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
