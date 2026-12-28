# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>セルフホストLLM推論の強化

{{#include ../banners/hacktricks-training.md}}

機密データを扱うローカルLLMサーバーの運用では、クラウドホスト型APIとは異なる攻撃対象領域が生まれます。推論・デバッグ用エンドポイントからプロンプトが漏えいする可能性があり、サービングスタックでは通常リバースプロキシが公開され、GPUデバイスノードからは広範な`ioctl()`インターフェースにアクセスできます。オンプレミスの推論サービスを評価または導入する場合は、少なくとも次の点を確認してください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>デバッグおよび監視用エンドポイントを介したプロンプト漏えい

推論APIは**複数ユーザーが利用する機密性の高いサービス**として扱ってください。デバッグ用または監視用のルートから、プロンプトの内容、スロットの状態、モデルのメタデータ、内部キューの情報が漏れる可能性があります。`llama.cpp`では、`/slots`エンドポイントはスロットごとの状態を公開し、スロットの確認・管理のみを目的としているため、特に機密性が高いものです。<sup>[[1]](#references)</sup>

公開されているモデルランナーや関連AIサービスのブラックボックスフィンガープリントとテストについては、[公開状態のセルフホストAIサービス](AI-Exposed-Self-Hosted-AI-Services.md)を確認してください。

- 推論サーバーの前段にリバースプロキシを置き、**デフォルトで拒否**するようにしてください。
- クライアント/UIで必要となるHTTPメソッドとパスの組み合わせだけを、許可リストに登録してください。
- 可能な場合は、バックエンド自体でイントロスペクション用エンドポイントを無効にしてください。たとえば、`llama-server --no-slots`を指定します。<sup>[[2]](#references)</sup>
- リバースプロキシは`127.0.0.1`にバインドし、LAN上で公開するのではなく、SSHのローカルポートフォワーディングなど、認証済みのトランスポート経由で公開してください。

nginxでの許可リストの例：

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>ネットワークなしのrootlessコンテナとUNIXソケット

推論デーモンがUNIXソケットでのリッスンに対応している場合は、TCPよりもUNIXソケットを優先し、コンテナは**ネットワークスタックなし**で実行してください。<sup>[[1]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none`を指定すると、TCP/IPの受信・送信への露出をなくし、rootlessコンテナで通常必要となるユーザーモードのヘルパーも不要になります。
- UNIXソケットを使うと、ソケットパスに対するPOSIXパーミッション/ACLを、最初のアクセス制御レイヤーとして利用できます。
- `--userns=keep-id`とrootless Podmanを使うと、コンテナ内のrootがホストのrootではないため、コンテナ脱出による影響を軽減できます。
- 読み取り専用のモデルマウントにより、コンテナ内部からモデルが改ざんされる可能性を減らせます。

永続的なデプロイでは、同じ制限をPodman Quadletユニットとして設定できます。Container Device Interface経由でGPUアクセスを委譲する場合は、すべてのアクセラレータノードを公開するのではなく、CDIデバイス仕様を可能な限り限定してください。<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>GPUデバイスノードの最小化

GPUを利用する推論では、`/dev/nvidia*`ファイルは価値の高いローカル攻撃対象領域です。広範なドライバーの`ioctl()`ハンドラーや、共有GPUメモリ管理経路にアクセスできる可能性があるためです。<sup>[[1]](#references)</sup>

- `/dev/nvidia*`を誰でも書き込み可能な状態にしないでください。
- `nvidia`、`nvidiactl`、`nvidia-uvm`へのアクセスは、`NVreg_DeviceFileUID/GID/Mode`、udevルール、ACLを使って制限し、マッピングされたコンテナUIDのみがデバイスを開けるようにしてください。
- ヘッドレス推論ホストでは、`nvidia_drm`、`nvidia_modeset`、`nvidia_peermem`など、不要なモジュールをブラックリストに登録します。
- 推論の起動時にランタイムが必要に応じて`modprobe`を実行するのではなく、起動時に必要なモジュールだけを事前に読み込みます。

Example:

```bash
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

重要な確認項目の一つは **`/dev/nvidia-uvm`** です。ワークロードが`cudaMallocManaged()`を明示的に使用しない場合でも、最近のCUDAランタイムでは`nvidia-uvm`が必要になることがあります。このデバイスは共有され、GPU仮想メモリ管理を担うため、テナント間のデータ漏えいにつながる攻撃面として扱ってください。推論バックエンドが対応しているなら、Vulkanバックエンドは興味深いトレードオフとなる可能性があります。コンテナに`nvidia-uvm`を一切公開せずに済む場合があるためです。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>推論ワーカーのLSMによる隔離

推論プロセスを多層防御で保護するため、AppArmor／SELinux／seccompを使用します。<sup>[[1]](#references)</sup>

- 実際に必要な共有ライブラリ、モデルのパス、ソケットディレクトリ、GPUデバイスノードだけを許可します。
- `sys_admin`、`sys_module`、`sys_rawio`、`sys_ptrace`など、リスクの高いケイパビリティを明示的に拒否します。
- モデルディレクトリは読み取り専用にし、書き込み可能なパスはランタイムのソケット／キャッシュディレクトリのみに限定します。
- 拒否ログを監視してください。モデルサーバーや侵害後のペイロードが想定された動作範囲から逸脱しようとした際に、検知に役立つテレメトリが得られます。

GPUを使用するワーカー向けのAppArmorルールの例：

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Synacktiv - オンプレミスの低権限LLMサーバー導入を深掘り](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [llama.cpp サーバーのREADME](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Podman Quadlet: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [CNCF コンテナデバイスインターフェース（CDI）仕様](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)

{{#include ../banners/hacktricks-training.md}}
