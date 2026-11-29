# <span class="translation-source-anchor" id="container-protections-overview"></span>コンテナ保護の概要

{{#include ../../../../banners/hacktricks-training.md}}

コンテナのハードニングで最も重要な考え方は、「コンテナセキュリティ」と呼ばれる単一の制御機能は存在しないということです。コンテナの分離と呼ばれるものは、実際には複数の Linux セキュリティ機構およびリソース管理機構が連携して実現しています。ドキュメントがそのうちの一つだけを説明していると、読者はその強度を過大評価しがちです。すべてを列挙するだけで相互の関係を説明しないと、読者には名称の一覧だけが残り、実質的なモデルが得られません。このセクションでは、どちらの誤りも避けることを目指します。

モデルの中心にあるのは **namespaces** で、ワークロードから見えるものを分離します。これにより、プロセスはファイルシステムのマウント、PID、ネットワーク、IPC オブジェクト、ホスト名、ユーザー／グループのマッピング、cgroup パス、一部のクロックについて、プライベートまたは部分的にプライベートなビューを持つことができます。しかし、namespaces だけでは、プロセスに何が許可されているかは決まりません。そこで次のレイヤーが加わります。 <sup>[[1]](#references)</sup>

**cgroups** はリソース使用量を管理します。マウントまたは PID namespace と同じ意味での分離境界が主な役割ではありませんが、メモリ、CPU、PID、I/O、デバイスへのアクセスを制限するため、運用上は非常に重要です。また、歴史的に、特に cgroup v1 環境において、書き込み可能な cgroup 機能を悪用したブレイクアウト手法があったため、セキュリティ上も重要です。 <sup>[[2]](#references)</sup>

**Capabilities** は、従来のすべての権限を持つ root モデルを、より小さな権限単位に分割します。多くのワークロードが依然としてコンテナ内で UID 0 として実行されるため、これはコンテナにとって基本的な要素です。したがって、問うべきなのは単に「そのプロセスは root か？」ではなく、「どの capabilities が、どの namespace 内で、どの seccomp および MAC 制限の下で残っているか？」です。そのため、あるコンテナ内の root プロセスは比較的制限されている一方、別のコンテナ内の root プロセスは、実際にはホストの root とほとんど見分けがつかないことがあります。 <sup>[[3]](#references)</sup>

**seccomp** はシステムコールをフィルタリングし、ワークロードにさらされるカーネルの攻撃対象領域を縮小します。これは、アクティブなプロファイルが拒否している場合に、ブレイクアウトの連鎖で使われる `unshare`、`mount`、`keyctl` などの危険な呼び出しをブロックする仕組みとしてよく使われます。プロセスが、通常ならある操作を許可する capability を持っていたとしても、カーネルがその操作を完全に処理する前に、seccomp がシステムコールの経路をブロックすることがあります。 <sup>[[4]](#references)</sup>

**AppArmor** と **SELinux** は、通常のファイルシステムおよび権限チェックに Mandatory Access Control を追加します。これらは、コンテナに本来あるべき以上の capabilities が付与されている場合でも引き続き重要であるため、特に重要です。ワークロードは、ある操作を試みる理論上の権限を持っていても、そのラベルまたはプロファイルが関連するパス、オブジェクト、あるいは操作へのアクセスを禁止しているために、実行を妨げられることがあります。

最後に、あまり注目されないものの、実際の攻撃で定期的に重要になる追加のハードニングレイヤーがあります。`no_new_privs`、マスクされた procfs パス、読み取り専用のシステムパス、読み取り専用の root ファイルシステム、そして慎重に設定されたランタイムのデフォルト値です。これらの仕組みは、特に攻撃者がコード実行をより広範な権限獲得につなげようとする際、侵害の「最後の一歩」を阻止することがよくあります。

このフォルダーの残りの部分では、各機構についてさらに詳しく説明します。カーネルのプリミティブが実際に何をするのか、ローカルでどのように確認するのか、一般的なランタイムがどのように利用するのか、そして運用者がどのように誤って弱体化させてしまうのかを取り上げます。

## <span class="translation-source-anchor" id="read-next"></span>次に読む

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

実際のエスケープの多くは、ホスト上のどのコンテンツがワークロードにマウントされていたかにも左右されます。そのため、基本的な保護機構を読んだ後は、次の項目に進むとよいでしょう。

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [namespaces(7) - Linux マニュアルページ](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Control Group v2 - Linux カーネルドキュメント](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - Linux マニュアルページ](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - Linux カーネルドキュメント](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
