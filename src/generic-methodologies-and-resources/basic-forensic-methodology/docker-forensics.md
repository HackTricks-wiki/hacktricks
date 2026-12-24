# <span class="translation-source-anchor" id="docker-forensics"></span>Dockerフォレンジック

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>コンテナの改変

スナップショットの比較ではなく継続的なモニタリングを行う場合は、[コンテナの書き込み可能レイヤーとバインドマウントのファイル整合性モニタリング](file-integrity-monitoring.md#containers)を参照してください。

Dockerコンテナが侵害された疑いがあります。

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

次のコマンドを使うと、**コンテナの作成後にファイルシステムに加えられた変更を簡単に確認できます**。<sup>[[1]](#references)</sup>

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

前のコマンドでは、**C**は**変更**、**A**は**追加**を意味します。<sup>[[1]](#references)</sup>\
`/etc/shadow`のような注目すべきファイルが変更されている場合は、次のコマンドでコンテナからダウンロードし、悪意のある動作がないか確認できます。<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

新しいコンテナを実行してそのファイルを取り出し、**元のファイルと比較する**こともできます。<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

**不審なファイルが追加されている**場合は、コンテナにアクセスして確認できます。<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>イメージの改変

エクスポートされたDockerイメージ（おそらく`.tar`形式）を受け取った場合は、[**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases)を使って**変更内容の概要を抽出**できます。<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

次に、イメージを**展開**して**blobにアクセス**し、変更履歴から見つかった不審なファイルを検索できます。<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>基本的な分析

次を実行すると、イメージの**基本情報**を取得できます。<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

次のコマンドで、変更の**履歴の概要**も取得できます。<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

次のコマンドで、**イメージからDockerfileを生成**することもできます。<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>飛び込む

Dockerイメージ内で追加・変更されたファイルを探すには、[**dive**](https://github.com/wagoodman/dive)（[**リリース**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)からダウンロード）ユーティリティも使えます。<sup>[[11]](#references)[[12]](#references)</sup>

保存したアーカイブをDockerに読み込ませてから、イメージタグをdiveで開きます。<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

これにより、**Dockerイメージのさまざまなblobを移動しながら**、どのファイルが変更・追加・削除されたかを確認できます。**Tab**で別のビューに切り替え、**スペース**でフォルダーを折りたたんだり展開したりします。<sup>[[11]](#references)</sup>

diveでは、イメージの各ステージの内容にアクセスできません。アクセスするには、**各レイヤーを展開して中を確認する**必要があります。\
イメージを展開したディレクトリで、次のコマンドを実行すると、イメージのすべてのレイヤーを展開できます。

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>メモリ内の認証情報

Linuxでは、ホストの祖先PID名前空間からコンテナの子PID名前空間内のプロセスを参照できるため、`ps -ef`などでホスト上のプロセス一覧を表示すると、それらのプロセスも確認できます。<sup>[[14]](#references)</sup>

ホストの認証情報、ケイパビリティ、およびLSM/ptraceポリシーが許可する場合、適切な権限を持つホスト側の調査担当者は、**プロセスメモリをダンプ**して**認証情報**を検索できます。詳しくは[**次の例**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory)を参照してください。<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [container-diff アナライザー定義](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [Dive v0.10.0 README](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [Dive v0.10.0 リリース](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
