# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>セルフホスト型LLM推論のセキュリティ強化

{{#include ../banners/hacktricks-training.md}}

機密データを扱うローカルLLMサーバーの運用では、クラウドホスト型APIとは異なる攻撃対象領域が生まれます。推論・デバッグ用エンドポイントからプロンプトが漏えいする可能性があり、サービングスタックでは通常リバースプロキシが公開され、GPUデバイスノードからは広範な`ioctl()`インターフェースにアクセスできます。オンプレミスの推論サービスを評価または導入する場合は、少なくとも次の点を確認してください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>デバッグおよび監視用エンドポイントを介したプロンプト漏えい

推論 API は**複数ユーザーが利用する機密性の高いサービス**として扱ってください。デバッグ用または監視用のルートから、プロンプトの内容、スロットの状態、モデルのメタデータ、内部キューの情報が漏れる可能性があります。<sup>[[1]](#references)</sup>

現在の`llama.cpp`では、`GET /slots`はデフォルトで有効ですが、通常は処理メトリクスとサンプリング設定を返すだけで、プロンプト全体は返しません。<sup>[[2]](#references)[[5]](#references)</sup>`LLAMA_SERVER_SLOTS_DEBUG`をゼロ以外の値に設定すると、スロットの応答にプロンプトと生成テキストが再び含まれるようになります。<sup>[[6]](#references)</sup>共有環境では未設定またはゼロのままにしてください。`/slots`にアクセスできるというだけでは、プロンプトが漏えいした証拠にはなりません。<sup>[[6]](#references)[[1]](#references)</sup>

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

推論デーモンが UNIX ソケットでの待ち受けに対応している場合は、TCP よりもそちらを優先し、コンテナを**ネットワーク接続のない隔離されたネットワーク名前空間**で実行してください。<sup>[[9]](#references)</sup>

CUDA の例では、NVIDIA CDI 仕様を生成し、マッピング先のコンテナユーザーにホストデバイスへのアクセス権を付与する必要があります。すべての GPU を委ねるのではなく、GPU を 1 つ明示的に選択してください。<sup>[[7]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --device nvidia.com/gpu=0 \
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
- `NVreg_DeviceFileUID/GID/Mode`とマップされたユーザーのACLを`/dev/nvidia[0-9]*`および`/dev/nvidiactl`に使用します。ただし、`/dev/nvidia-uvm`および`/dev/nvidia-uvm-tools`には個別に権限を適用してください。これらのノードは`nvidia-modprobe`によって作成され、その作成処理ではこれらのモジュールパラメーターが読み取られないためです。<sup>[[8]](#references)[[1]](#references)</sup>
- ヘッドレス推論ホストでは、`nvidia_drm`、`nvidia_modeset`、`nvidia_peermem`など、不要なモジュールをブラックリストに登録します。
- 推論の起動時にランタイムが必要に応じて`modprobe`を実行するのではなく、起動時に必要なモジュールだけを事前に読み込みます。

主要な NVIDIA デバイスノード用の`/etc/modprobe.d/nvidia-devices.conf`の例：<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

上記のモジュール設定によってUVMノードも保護されるとは限りません。デバイス作成ルールまたはサービスを通じて、ノードのモードとマップされたユーザーのACLを個別に適用し、ドライバーの再読み込み後および再起動後に有効な権限を確認してください。<sup>[[8]](#references)[[1]](#references)</sup>

重要な確認項目の一つは **`/dev/nvidia-uvm`** です。ワークロードが`cudaMallocManaged()`を明示的に使用しない場合でも、最近のCUDAランタイムでは`nvidia-uvm`が必要になることがあります。このデバイスは共有され、GPU仮想メモリ管理を担うため、テナント間のデータ漏えいにつながる攻撃面として扱ってください。推論バックエンドが対応しているなら、Vulkanバックエンドは興味深いトレードオフとなる可能性があります。コンテナに`nvidia-uvm`を一切公開せずに済む場合があるためです。<sup>[[1]](#references)</sup>

基盤となる名前空間とデバイスアクセスの境界については、[コンテナセキュリティ](../linux-hardening/containers-namespaces/container-security/)を参照してください。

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
- [5] [llama.cpp — スロット監視をデフォルトで有効化し、メトリクスのみを返す](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — スロットのシリアライズとデバッグモードの制御](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — CDIのサポート](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — デバイスノードの権限初期化とUVMの作成](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman run — ネットワーク名前空間とデバイスへのアクセス](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
