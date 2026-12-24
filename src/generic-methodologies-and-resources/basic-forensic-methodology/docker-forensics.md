# <span class="translation-source-anchor" id="docker-forensics"></span>Perícia em Docker

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Modificação de contêineres

Para monitoramento contínuo, em vez de uma comparação de instantâneos, consulte [monitoramento da integridade de arquivos nas camadas graváveis de contêineres e em montagens bind](file-integrity-monitoring.md#containers).

Há suspeitas de que algum contêiner Docker tenha sido comprometido:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Você pode **encontrar facilmente as alterações feitas no sistema de arquivos deste contêiner desde que foi criado** com:<sup>[[1]](#references)</sup>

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

No comando anterior, **C** significa **Alterado** e **A** significa **Adicionado**.<sup>[[1]](#references)</sup>\
Se você descobrir que algum arquivo interessante, como `/etc/shadow`, foi modificado, poderá baixá-lo do contêiner para verificar se há atividade maliciosa com:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

Você também pode **compará-lo com o original** , executando um novo contêiner e extraindo o arquivo dele:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

Se você descobrir que **algum arquivo suspeito foi adicionado** , poderá acessar o contêiner e verificá-lo:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>Modificações em imagens

Ao receber uma imagem Docker exportada (provavelmente no formato `.tar`), você pode usar [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) para **extrair um resumo das modificações**:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Em seguida, você pode **descompactar** a imagem e **acessar os blobs** para procurar arquivos suspeitos que talvez tenha encontrado no histórico de alterações:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Análise básica

Você pode obter **informações básicas** da imagem executando:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

Você também pode obter um resumo do **histórico de alterações** com:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

Você também pode gerar um **Dockerfile a partir de uma imagem** com:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Mergulhar

Para encontrar arquivos adicionados ou modificados em imagens Docker, você também pode usar o utilitário [**dive**](https://github.com/wagoodman/dive) (baixe-o em [**releases**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)):<sup>[[11]](#references)[[12]](#references)</sup>

Carregue o arquivo salvo no Docker antes de abrir a tag da imagem com o dive:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

Isso permite **navegar pelos diferentes blobs das imagens Docker** e verificar quais arquivos foram modificados, adicionados ou removidos. Use **tab** para alternar para outra visualização e **espaço** para recolher ou expandir pastas.<sup>[[11]](#references)</sup>

Com o dive, você não poderá acessar o conteúdo das diferentes etapas da imagem. Para isso, será necessário **descompactar cada camada e acessá-la**.\
Você pode descompactar todas as camadas de uma imagem a partir do diretório onde ela foi descompactada, executando:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Credenciais na memória

No Linux, o namespace PID ancestral do host pode ver processos no namespace PID filho de um contêiner, portanto, uma listagem de processos do host, como `ps -ef`, pode mostrá-los.<sup>[[14]](#references)</sup>

Quando as credenciais do host, os recursos e a política de LSM/ptrace permitem, um investigador do host com privilégios adequados pode **despejar a memória do processo** e procurar **credenciais** , exatamente [**como no exemplo a seguir**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [definições dos analisadores do container-diff](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [README do Dive v0.10.0](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [lançamento do Dive v0.10.0](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
