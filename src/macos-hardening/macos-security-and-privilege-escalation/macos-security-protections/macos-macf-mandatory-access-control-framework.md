# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

**MACF**は、オペレーティングシステムに組み込まれたセキュリティシステムである**Mandatory Access Control Framework（必須アクセス制御フレームワーク）** の略称で、コンピューターの保護に役立ちます。ファイル、アプリケーション、システムリソースなどに対し、**誰が、または何がアクセスできるかを厳格に定めたルール**を設定して機能します。これらのルールを自動的に適用することで、MACFは許可されたユーザーとプロセスだけが特定の操作を実行できるようにし、不正アクセスや悪意ある活動のリスクを軽減します。

MACF自体は実際には判断を下さず、アクションを**インターセプト**するだけです。判断は、MACFが呼び出す`AppleMobileFileIntegrity.kext`、`Quarantine.kext`、`Sandbox.kext`、`TMSafetyNet.kext`、`mcxalr.kext`などの**ポリシーモジュール**（カーネル拡張）に委ねられます。

- ポリシーは、強制適用を行う場合があります（特定の操作に対して0以外を返す）。
- ポリシーは、監視を行う場合があります（異議を唱えず、フックに便乗して何らかの処理を行うため、0を返す）。
- MACFの静的ポリシーは起動時にインストールされ、決して削除されません。
- MACFの動的ポリシーはKEXT（kextload）によってインストールされ、理論上はkextunloadでアンロードできます。
- iOSでは静的ポリシーのみが許可され、macOSでは静的ポリシーと動的ポリシーの両方が許可されます。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>処理の流れ

1. プロセスがシステムコールまたはMachトラップを実行する
2. カーネル内で該当する関数が呼び出される
3. 関数がMACFを呼び出す
4. MACFが、その関数へのフックをポリシーで要求したポリシーモジュールを確認する
5. MACFが該当するポリシーを呼び出す
6. ポリシーが、そのアクションを許可するか拒否するかを示す

> [!CAUTION]
> MAC Framework KPIを使用できるのはAppleだけです。

通常、MACFを使って権限を確認する関数は、マクロ`MAC_CHECK`を呼び出します。たとえば、ソケットを作成するシステムコールの場合、関数`mac_socket_check_create`が呼び出され、さらに`MAC_CHECK(socket_check_create, cred, domain, type, protocol);`が呼び出されます。また、マクロ`MAC_CHECK`はsecurity/mac_internal.hで次のように定義されています。<sup>[[3]](#references)</sup>
```c
Resolver tambien MAC_POLICY_ITERATE, MAC_CHECK_CALL, MAC_CHECK_RSLT


#define MAC_CHECK(check, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {                   \
	            MAC_CHECK_CALL(check, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            MAC_CHECK_RSLT(check, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

`check`を`socket_check_create`に、`args...`を`(cred, domain, type, protocol)`に置き換えると、次のようになります。

```c
// Note the "##" just get the param name and append it to the prefix
#define MAC_CHECK(socket_check_create, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_socket_check_create != NULL) {                   \
	            MAC_CHECK_CALL(socket_check_create, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_socket_check_create (args); \
	            MAC_CHECK_RSLT(socket_check_create, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

ヘルパーマクロを展開すると、具体的な制御フローがわかります。

```c
do {                                                // MAC_CHECK
    error = 0;
    do {                                            // MAC_POLICY_ITERATE
        struct mac_policy_conf *mpc;
        u_int i;
        for (i = 0; i < mac_policy_list.staticmax; i++) {
            mpc = mac_policy_list.entries[i].mpc;
            if (mpc == NULL) {
                continue;
            }
            if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                DTRACE_MACF3(mac__call__socket_check_create,
                    void *, mpc, int, error, int, MAC_ITERATE_CHECK); // MAC_CHECK_CALL
                int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                DTRACE_MACF2(mac__rslt__socket_check_create,
                    void *, mpc, int, __step_err);                    // MAC_CHECK_RSLT
                error = mac_error_select(__step_err, error);
            }
        }
        if (mac_policy_list_conditional_busy() != 0) {
            for (; i <= mac_policy_list.maxindex; i++) {
                mpc = mac_policy_list.entries[i].mpc;
                if (mpc == NULL) {
                    continue;
                }
                if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                    DTRACE_MACF3(mac__call__socket_check_create,
                        void *, mpc, int, error, int, MAC_ITERATE_CHECK);
                    int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                    DTRACE_MACF2(mac__rslt__socket_check_create,
                        void *, mpc, int, __step_err);
                    error = mac_error_select(__step_err, error);
                }
            }
            mac_policy_list_unbusy();
        }
    } while (0);
} while (0);
```

つまり、`MAC_CHECK(socket_check_create, ...)`はまず静的ポリシーを走査し、必要に応じてロックを取得して動的ポリシーを反復処理し、各フックの前後でDTraceプローブを出力し、すべてのフックの戻り値コードを`error`という単一の結果に`mac_error_select()`を使って集約します。


### <span class="translation-source-anchor" id="labels"></span>ラベル

MACFでは**ラベル**が使われ、アクセスを許可するかどうかを判定するポリシーは、このラベルを参照します。ラベル構造体の宣言コードは[こちらにあります](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h)。これは **`struct ucred`** の中で使用され、[**こちら**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86)の **`cr_label`** 部分にあります。ラベルにはフラグと、**MACFポリシーがポインターを割り当てるため**に使用できる複数の**スロット**が含まれます。たとえば、Sanboxはコンテナプロファイルを指します。

## <span class="translation-source-anchor" id="macf-policies"></span>MACFポリシー

MACFポリシーは、特定のカーネル操作に適用される**ルールと条件を定義します**。

カーネル拡張機能は`mac_policy_conf`構造体を設定し、`mac_policy_register`を呼び出して登録できます。[こちら](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html)より：<sup>[[1]](#references)</sup>

```c
 #define mpc_t	struct mac_policy_conf *

/**
  @brief Mac policy configuration

  This structure specifies the configuration information for a
  MAC policy module.  A policy module developer must supply
  a short unique policy name, a more descriptive full name, a list of label
  namespaces and count, a pointer to the registered entry-point operations,
  any load time flags, and optionally, a pointer to a label slot identifier.

  The Framework will update the runtime flags (mpc_runtime_flags) to
  indicate that the module has been registered.

  If the label slot identifier (mpc_field_off) is NULL, the Framework
  will not provide label storage for the policy.  Otherwise, the
  Framework will store the label location (slot) in this field.

  The mpc_list field is used by the Framework and should not be
  modified by policies.
*/
/* XXX - reorder these for better alignment on 64bit platforms */
struct mac_policy_conf {
	const char		*mpc_name;		/** policy name */
	const char		*mpc_fullname;		/** full name */
	const char		**mpc_labelnames;	/** managed label namespaces */
	unsigned int		 mpc_labelname_count;	/** number of managed label namespaces */
	struct mac_policy_ops	*mpc_ops;		/** operation vector */
	int			 mpc_loadtime_flags;	/** load time flags */
	int			*mpc_field_off;		/** label slot */
	int			 mpc_runtime_flags;	/** run time flags */
	mpc_t			 mpc_list;		/** List reference */
	void			*mpc_data;		/** module data */
};
```

`mac_policy_register`の呼び出しを調べると、これらのポリシーを設定しているカーネル拡張機能を簡単に特定できます。さらに、拡張機能の逆アセンブルを調べれば、使用されている`mac_policy_conf`構造体も見つけられます。

MACFポリシーは**動的に**登録および登録解除することもできます。

`mac_policy_conf`の主なフィールドの1つが **`mpc_ops`** です。このフィールドは、ポリシーが対象とする操作を指定します。操作は数百種類あるため、すべてのエントリーをゼロにしてから、ポリシーに必要なものだけを選択できます。[こちら](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html)より：<sup>[[1]](#references)</sup>

```c
struct mac_policy_ops {
	mpo_audit_check_postselect_t		*mpo_audit_check_postselect;
	mpo_audit_check_preselect_t		*mpo_audit_check_preselect;
	mpo_bpfdesc_label_associate_t		*mpo_bpfdesc_label_associate;
	mpo_bpfdesc_label_destroy_t		*mpo_bpfdesc_label_destroy;
	mpo_bpfdesc_label_init_t		*mpo_bpfdesc_label_init;
	mpo_bpfdesc_check_receive_t		*mpo_bpfdesc_check_receive;
	mpo_cred_check_label_update_execve_t	*mpo_cred_check_label_update_execve;
	mpo_cred_check_label_update_t		*mpo_cred_check_label_update;
[...]
```

これらの操作のいずれかが捕捉されると、MACFによってほぼすべてのフックが呼び出されます。ただし、**`mpo_policy_*`** フックは例外です。`mpo_hook_policy_init()`は登録時（つまり`mac_policy_register()`の後）に呼び出されるコールバックで、`mpo_hook_policy_initbsd()`はBSDサブシステムの初期化が完了した後、登録の後半で呼び出されます。

さらに、**`mpo_policy_syscall`** フックは、任意のkextが独自の**ioctl**形式の呼び出し**インターフェース**を公開するために登録できます。すると、ユーザークライアントは`mac_syscall`（#381）を呼び出し、パラメーターとして**ポリシー名**、整数の**コード**、および省略可能な**引数**を指定できます。\
たとえば、**`Sandbox.kext`** はこれを頻繁に使用します。

kextの **`__DATA.__const*`** を調べると、ポリシーの登録時に使用される`mac_policy_ops`構造体を特定できます。ポインターが`mpo_policy_conf`内のオフセット位置にあること、またその領域に多数のNULLポインターが含まれることから、見つけることができます。

さらに、登録済みポリシーごとに更新される構造体 **`_mac_policy_list`** をメモリからダンプすれば、ポリシーを設定したkextの一覧も取得できます。

`xnoop`ツールを使って、システムに登録されているすべてのポリシーをダンプすることもできます：

```bash
xnoop offline .

Xn👀p> macp
mac_policy_list(@0xfffffff0447159b8): 3 Mac Policies@0xfffffff0447153f0
	0: 0xfffffff044886f18:
		mpc_name: AppleImage4
		mpc_fullName: AppleImage4 hooks
		mpc_ops: mac_policy_ops@0xfffffff044886f68
	1: 0xfffffff0448d7d40:
		mpc_name: AMFI
		mpc_fullName: Apple Mobile File Integrity
		mpc_ops: mac_policy_ops@0xfffffff0448d72c8
	2: 0xfffffff044b0b950:
		mpc_name: Sandbox
		mpc_fullName: Seatbelt sandbox policy
		mpc_ops: mac_policy_ops@0xfffffff044b0b9b0
Xn👀p> dump mac_policy_opns@0xfffffff0448d72c8
Type 'struct mac_policy_opns' is unrecognized - dumping as raw 64 bytes
Dumping 64 bytes from 0xfffffff0448d72c8 
```

続いて、次のコマンドでcheck policyのチェックをすべてダンプします：

```bash
Xn👀p> dump mac_policy_ops@0xfffffff044b0b9b0
Dumping 2696 bytes from 0xfffffff044b0b9b0 (as struct mac_policy_ops)

mpo_cred_check_label_update_execve(@0x30): 0xfffffff046d7fb54(PACed)
mpo_cred_check_label_update(@0x38): 0xfffffff046d7348c(PACed)
mpo_cred_label_associate(@0x58): 0xfffffff046d733f0(PACed)
mpo_cred_label_destroy(@0x68): 0xfffffff046d733e4(PACed)
mpo_cred_label_update_execve(@0x90): 0xfffffff046d7fb60(PACed)
mpo_cred_label_update(@0x98): 0xfffffff046d73370(PACed)
mpo_file_check_fcntl(@0xe8): 0xfffffff046d73164(PACed)
mpo_file_check_lock(@0x110): 0xfffffff046d7309c(PACed)
mpo_file_check_mmap(@0x120): 0xfffffff046d72fc4(PACed)
mpo_file_check_set(@0x130): 0xfffffff046d72f2c(PACed)
mpo_reserved08(@0x168): 0xfffffff046d72e3c(PACed)
mpo_reserved09(@0x170): 0xfffffff046d72e34(PACed)
mpo_necp_check_open(@0x1f0): 0xfffffff046d72d9c(PACed)
mpo_necp_check_client_action(@0x1f8): 0xfffffff046d72cf8(PACed)
mpo_vnode_notify_setextattr(@0x218): 0xfffffff046d72ca4(PACed)
mpo_vnode_notify_setflags(@0x220): 0xfffffff046d72c84(PACed)
mpo_proc_check_get_task_special_port(@0x250): 0xfffffff046d72b98(PACed)
mpo_proc_check_set_task_special_port(@0x258): 0xfffffff046d72ab4(PACed)
mpo_vnode_notify_unlink(@0x268): 0xfffffff046d72958(PACed)
mpo_vnode_check_copyfile(@0x290): 0xfffffff046d726c0(PACed)
mpo_mount_check_quotactl(@0x298): 0xfffffff046d725c4(PACed)
...
```

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>XNUにおけるMACFの初期化

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>初期ブートストラップとmac_policy_init()

- MACFは非常に早い段階で初期化されます。`bootstrap_thread`（XNUの起動コード内）で、`ipc_bootstrap`の後に、XNUは`mac_policy_init()`（`mac_base.c`内）を呼び出します。  
- `mac_policy_init()`はグローバルな`mac_policy_list`（ポリシースロットの配列またはリスト）を初期化し、XNU内でMAC（強制アクセス制御）を実現するための基盤を整えます。  
- その後、`mac_policy_initmach()`が呼び出され、組み込みまたはバンドルされたポリシーのカーネル側での登録を処理します。

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()`と「セキュリティ拡張機能」の読み込み

- `mac_policy_initmach()`は、事前に読み込まれた（または「ポリシー注入」リストに含まれる）カーネル拡張（kext）を調べ、そのInfo.plistにある`AppleSecurityExtension`キーを確認します。  
- Info.plistで`<key>AppleSecurityExtension</key>`（または`true`）を宣言しているkextは、「セキュリティ拡張機能」と見なされます。つまり、MACポリシーを実装する、またはMACF基盤にフックするものです。  
- このキーを持つApple製kextの例には、**ALF.kext**、**AppleMobileFileIntegrity.kext (AMFI)**、**Sandbox.kext**、**Quarantine.kext**、**TMSafetyNet.kext**、**CoreTrust.kext**、**AppleSystemPolicy.kext**などがあります（すでに挙げたとおりです）。  
- カーネルはこれらのkextが早期に読み込まれるようにし、起動中にその登録ルーチンを（`mac_policy_register`経由で）呼び出して、`mac_policy_list`に追加します。

  - 各ポリシーモジュール（kext）は`mac_policy_conf`構造体を提供します。この構造体には、さまざまなMAC操作（vnodeチェック、execチェック、ラベル更新など）用のフック（`mpc_ops`）が含まれます。  
  - 読み込み時のフラグには`MPC_LOADTIME_FLAG_NOTLATE`が含まれる場合があり、これは「早期に読み込まなければならない」ことを意味します（そのため、遅れて行われた登録の試みは拒否されます）。  
  - 登録されると、各モジュールにはハンドルが割り当てられ、`mac_policy_list`のスロットを占有します。  
  - 後でMACフックが呼び出されると（たとえばvnodeアクセスやexecなど）、MACFは登録済みのすべてのポリシーを順に処理し、総合的な判断を行います。

- 特に、**AMFI**（Apple Mobile File Integrity）はこのようなセキュリティ拡張機能です。そのInfo.plistには、セキュリティポリシーであることを示す`AppleSecurityExtension`が含まれています。 
- カーネルの起動処理の一環として、カーネルの読み込みロジックは、多くのサブシステムが依存する前に「セキュリティポリシー」（AMFIなど）がすでに有効になっているようにします。たとえば、カーネルは「AppleMobileFileIntegrity（AMFI）、Sandbox、Quarantineポリシーを含むセキュリティポリシーを読み込み、後続のタスクに備えます」。 

```bash
cd /System/Library/Extensions
find . -name Info.plist | xargs grep AppleSecurityExtension 2>/dev/null

./AppleImage4.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./ALF.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./CoreTrust.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleMobileFileIntegrity.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Quarantine.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Sandbox.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleSystemPolicy.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
```

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>MACポリシーkextにおけるKPI依存関係とcom.apple.kpi.dsep

MACフレームワークを使用するkext（つまり`mac_policy_register()`などを呼び出すkext）を作成する場合、kextリンカー（kxld）がシンボルを解決できるよう、KPI（Kernel Programming Interface）への依存関係を宣言する必要があります。そのため、`kext`がMACFに依存することを宣言するには、`Info.plist`で`com.apple.kpi.dsep`（`find . Info.plist | grep AppleSecurityExtension`）を指定する必要があります。すると、そのkextは`mac_policy_register`のようなシンボルを参照し、`mac_policy_unregister`やMACフック関数ポインターも参照します。これらを解決するには、依存関係として`com.apple.kpi.dsep`を指定する必要があります。

Info.plistの記述例（.kext内）：

```xml
<key>OSBundleLibraries</key>
<dict>
  <key>com.apple.kpi.dsep</key>
  <string>18.0</string>
  <key>com.apple.kpi.libkern</key>
  <string>18.0</string>
  <key>com.apple.kpi.bsd</key>
  <string>18.0</string>
  <key>com.apple.kpi.mach</key>
  <string>18.0</string>
  … (other kpi dependencies as needed)
</dict>
```



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>最新のmacOSリリースにおけるMACF

最新のmacOSでは、Appleのセキュリティポリシーを、単独の緩やかな`.kext`バンドルとして扱うのは一般的に適切ではありません。**macOS 11**以降、カーネル拡張は**カーネルコレクション**にリンクされます。**Apple Silicon**には独立した**SystemKC**はなく、サードパーティ製kextは**Auxiliary Kernel Collection (AuxKC)** に組み込んで再起動した後にのみ読み込み可能になります。MACFの調査では、**Sandbox**、**AMFI**、**AppleSystemPolicy**などの組み込みポリシーは、**CoreTrust**や**Quarantine**は、`kmutil`を使うほうが、`kextstat`のような非推奨ツールを使うよりも通常は列挙しやすい、ということを意味します。

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> Apple SiliconでセキュリティkextがBootKCに含まれていない場合は、次にAuxKCを確認してください。これは通常、`/System/Library/Extensions`の下にある単独のバンドルを探し回るよりも有用です。

## <span class="translation-source-anchor" id="macf-callouts"></span>MACFコールアウト

MACFへのコールアウトは、次のようなコード内にあることがよくあります。**`#if CONFIG_MAC`** 条件ブロックです。さらに、これらのブロック内には`mac_proc_check*`の呼び出しがあり、MACFを呼び出して特定の操作を実行するための**権限を確認**します。また、MACFコールアウトの形式は次のとおりです。**`mac_<object>_<opType>_opName`**。

オブジェクトは次のいずれかです。`bpfdesc`、`cred`、`file`、`proc`、`vnode`、`mount`、`devfs`、`ifnet`、`inpcb`、`mbuf`、`ipq`、`pipe`、 `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType`は通常checkで、アクションを許可するか拒否するかの判断に使われます。ただし、`notify`が見つかることもあり、その場合はkextが該当するアクションに反応できます。

次に例があります。[https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621):

<pre class="language-c"><code class="lang-c">int
mmap(proc_t p, struct mmap_args *uap, user_addr_t *retval)
{
[...]
#if CONFIG_MACF
<strong>			error = mac_file_check_mmap(vfs_context_ucred(ctx),
</strong>			    fp->fp_glob, prot, flags, file_pos + pageoff,
			    &maxprot);
			if (error) {
				(void)vnode_put(vp);
				goto bad;
			}
#endif /* MAC */
[...]
</code></pre>

次に、[https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174)で`mac_file_check_mmap`のコードを確認できます。

```c
mac_file_check_mmap(struct ucred *cred, struct fileglob *fg, int prot,
    int flags, uint64_t offset, int *maxprot)
{
	int error;
	int maxp;

	maxp = *maxprot;
	MAC_CHECK(file_check_mmap, cred, fg, NULL, prot, flags, offset, &maxp);
	if ((maxp | *maxprot) != *maxprot) {
		panic("file_check_mmap increased max protections");
	}
	*maxprot = maxp;
	return error;
}
```

これは`MAC_CHECK`マクロを呼び出しています。そのコードは [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

```c
/*
 * MAC_CHECK performs the designated check by walking the policy
 * module list and checking with each as to how it feels about the
 * request.  Note that it returns its value via 'error' in the scope
 * of the caller.
 */
#define MAC_CHECK(check, args...) do {                              \
    error = 0;                                                      \
    MAC_POLICY_ITERATE({                                            \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {              \
	            DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_CHECK); \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_err); \
	            error = mac_error_select(__step_err, error);         \
	    }                                                           \
    });                                                             \
} while (0)
```

登録されたポリシーを順に処理し、それぞれの結果を`mac_error_select()`で集約します。後続のチェックが0を返しても、それ以前の拒否を覆すことはできません。複数のポリシーが拒否した場合は、関数が優先順位に従ってエラーを選択します（たとえば、`EACCES`は`EPERM`より優先されます）。<sup>[[2]](#references)</sup>

> [!TIP]
> ただし、すべてのMACFコールアウトがアクションの拒否だけに使われるわけではないことに注意してください。たとえば、`mac_priv_grant`は[**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274)マクロを呼び出し、いずれかのポリシーが0を返した場合、要求された権限を付与します。
>
> ```c
> /*
> * MAC_GRANT performs the designated check by walking the policy
> * module list and checking with each as to how it feels about the
> * request.  Unlike MAC_CHECK, it grants if any policies return '0',
> * and otherwise returns EPERM.  Note that it returns its value via
> * 'error' in the scope of the caller.
> */
> #define MAC_GRANT(check, args...) do {                              \
>    error = EPERM;                                                  \
>    MAC_POLICY_ITERATE({                                            \
> 	if (mpc->mpc_ops->mpo_ ## check != NULL) {                  \
> 	        DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_GRANT); \
> 	        int __step_res = mpc->mpc_ops->mpo_ ## check (args); \
> 	        if (__step_res == 0) {                              \
> 	                error = 0;                                  \
> 	        }                                                   \
> 	        DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_res); \
> 	    }                                                           \
>    });                                                             \
> } while (0)
> ```

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_checkとpriv_grant

これらの呼び出しは、[**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h)で定義されている数十種類の**権限**を確認し、付与するためのものです。\
カーネルコードの一部は、プロセスのKAuth資格情報とともに、[**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c)の`priv_check_cred()`を呼び出します。また、権限コードのいずれかを指定すると`mac_priv_check`が呼び出され、ポリシーが権限の付与を**拒否**するかどうかを確認します。その後`mac_priv_grant`が呼び出され、ポリシーが`privilege`を付与するかどうかを確認します。<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

このフックを使うと、すべてのシステムコールをインターセプトできます。`bsd/dev/[i386|arm]/systemcalls.c`では、次のコードを含む[`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25)関数の宣言を確認できます。

```c
#if CONFIG_MACF
	if (__improbable(proc_syscall_filter_mask(proc) != NULL && !bitstr_test(proc_syscall_filter_mask(proc), syscode))) {
		error = mac_proc_check_syscall_unix(proc, syscode);
		if (error) {
			goto skip_syscall;
		}
	}
#endif /* CONFIG_MACF */
```

このコードは、呼び出し元プロセスの**ビットマスク**を調べ、現在のシステムコールで`mac_proc_check_syscall_unix`を呼び出すべきかどうかを確認します。システムコールは非常に頻繁に呼び出されるため、毎回`mac_proc_check_syscall_unix`を呼び出さないようにするのが望ましいからです。

プロセス内のシステムコールのビットマスクを設定する関数`proc_set_syscall_filter_mask()`は、Sandboxがサンドボックス化されたプロセスにマスクを設定するために呼び出す点に注意してください。

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>公開されているMACFシステムコール

[security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151)で定義されているいくつかのシステムコールを通じて、MACFとやり取りできます。

```c
/*
 * Extended non-POSIX.1e interfaces that offer additional services
 * available from the userland and kernel MAC frameworks.
 */
#ifdef __APPLE_API_PRIVATE
__BEGIN_DECLS
int      __mac_execve(char *fname, char **argv, char **envv, mac_t _label);
int      __mac_get_fd(int _fd, mac_t _label);
int      __mac_get_file(const char *_path, mac_t _label);
int      __mac_get_link(const char *_path, mac_t _label);
int      __mac_get_pid(pid_t _pid, mac_t _label);
int      __mac_get_proc(mac_t _label);
int      __mac_set_fd(int _fildes, const mac_t _label);
int      __mac_set_file(const char *_path, mac_t _label);
int      __mac_set_link(const char *_path, mac_t _label);
int      __mac_mount(const char *type, const char *path, int flags, void *data,
    struct mac *label);
int      __mac_get_mount(const char *path, struct mac *label);
int      __mac_set_proc(const mac_t _label);
int      __mac_syscall(const char *_policyname, int _call, void *_arg);
__END_DECLS
#endif /*__APPLE_API_PRIVATE*/
```

攻撃目的のリバースエンジニアリングでは、**`__mac_syscall`** は依然としてユーザーランドにおける最良の足掛かりの1つです。このシステムコールは、**ポリシー名**（たとえば`"Sandbox"`または`"AMFI"`）、**ポリシー固有のセレクター／コード**、および`mpo_policy_syscall`で処理される**不透明な引数データ**へのポインターを受け取ります。これは、まずユーザーランドから未文書化の操作をリバースエンジニアリングし、その後でカーネルの実装に切り替える際に非常に役立ちます。Sandboxは通常`__sandbox_ms`経由でこれを呼び出し、AMFIもdyldのポリシー判断に同じ仕組みを使用します。<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>攻撃的な調査に役立つ実践的なメモ

近年のmacOSの脆弱性は、MACFを直接「破る」ことはほとんどありません。むしろ、**MACF／Sandbox／TCCによる判断と、その後に実行される特権操作との間の不整合**を悪用するのが一般的です。

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>MACFへの入力となるポリシー固有のspawn属性

`posix_spawnattr_setmacpolicyinfo_np()`は、ポリシー名と不透明なバイト列を`posix_spawn()`リクエストに付加します。XNUは、登録済みの各ポリシーの`mpc_name`を使ってそのバイト列を検索し、ポリシーのexecラベルフックに渡します。また、起動制約フックも対応するバイト列を読み取ります。これは`__mac_syscall`とは別の、攻撃者が制御できるMACF入力経路です。ポリシーがそのバイト列を*追加の制限*として扱うのか、それとも親プロセスや実行ファイルに既に適用されているポリシーを置き換えられるのかを監査してください。<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

制御されたテストでは、まず制限された親プロセスから、ポリシー固有の属性を**付けずに**、次に**付けて**同じ子プロセスを起動します。親プロセスが利用できないリソースに対する子プロセスの実効アクセスを比較してください。起動に成功しただけでは、境界を越えた証拠にはなりません。<sup>[[12]](#references)[[13]](#references)</sup>

ポリシーをリバースエンジニアリングする際は、`mpo_cred_label_update_execve`と`mpo_proc_check_launch_constraints`を追跡し、その後、呼び出し元が属性を指定できるかどうかを確認します。<sup>[[10]](#references)[[11]](#references)</sup> AMFIは以前、組み込みの起動制約ではなく、指定された起動制約を受け入れていました。Sandboxは親の制限を維持する代わりに、名前付きの組み込みプロファイルを子プロセスに適用できました。<sup>[[13]](#references)[[12]](#references)</sup> どちらの動作も修正済みなので、現在のシステムでも同様だと決めつけないでください。<sup>[[13]](#references)[[12]](#references)</sup>

AMFIの事例については[起動制約の分析](macos-launch-environment-constraints.md)を、子プロセスの実効ポリシーのテストについては[Sandboxのデバッグ](macos-sandbox/macos-sandbox-debug-and-bypass/)を参照してください。

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>ブローカーのパス検査と実際の特権操作

よく見られるパターンとして、特権デーモンが、あるパスに対して`sandbox_check_by_audit_token()`などの**ユーザーランドでの事前チェック**を行い、その後、**異なるパス、または正規化されていない攻撃者制御のパス**を使って、実際の特権処理を実行するケースがあります。近年の`diskarbitrationd`／`storagekitd`の調査は好例です。**ディレクトリトラバーサル**と**シンボリックリンクの差し替え**によって、攻撃者はデーモンのサンドボックス検証を通過し、`~/Library/Application Support/com.apple.TCC`などの機密性の高い場所にマウントできます。その結果、選択したマウントポイントに応じて、**サンドボックスの脱出**、**ローカル権限昇格**、または**TCCの回避**につながります。<sup>[[6]](#references)</sup>

サンドボックスからアクセス可能なrootブローカーを監査する場合は、まず次の文字列をgrepしてください。

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`、`CFURL*`、パスの正規化ヘルパー
- `mount`、`rename`、`copyfile`、ヘルパーツールのXPCメソッドなどの特権シンク、または後に攻撃者が制御するパスをroot権限で扱うもの

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>プライベートなエンタイトルメントを持つ信頼された代理プロセス

もう1つの実践的な手法は、MACFフックを直接攻撃するのではなく、境界を越えるために必要な権限をすでに持つ**信頼されたプロセス**を悪用することです。近年のSafari/TCCに関する調査は、その好例です。注目すべきプリミティブは「カーネルでTCCを無効化する」ことではなく、Apple署名済みプロセスが、あなたに代わって機密性の高い操作を実行するよう、ローカルのポリシーや設定を変更することでした。そのプロセスは **`com.apple.private.tcc.allow`** を持っています。<sup>[[8]](#references)</sup>実際には、監査価値の高い対象は、次の要素を組み合わせたAppleのデーモンやアプリです。

- **プライベートなエンタイトルメント**、またはFDAに類するアクセス範囲
- 書き込み可能な設定ファイル、データベース、マウントポイント、ポリシーファイル
- **Sandbox**、**AMFI**、**TCC**、または別のMACFポリシーによって仲介される、その後の機密性の高い操作

製品固有のリバースエンジニアリングをさらに深く行う場合は、[macOS Sandbox](macos-sandbox/README.md)と[macOS TCC](macos-tcc/README.md)の専用ページをご覧ください。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [XNU — `security/mac_policy.h`（MACFポリシー操作ベクターの全体）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c`（`mac_policy_register`、`__mac_syscall`）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h`（`MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE`マクロ）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h`（`priv_check`/`priv_grant`で使用される特権コード）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [AMFIシステムコール（Offensive Security）](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Appleの脆弱性を解明する：diskarbitrationdとstoragekitdの監査 パート2](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — XNUクロスリファレンスツール](https://newosxbook.com/xxr/index.php)
- [8] [macOSの新たな脆弱性「HM Surf」により、不正なデータアクセスが可能になるおそれ（Microsoft Security Blog）](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — posix_spawnポリシー属性セッター](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — ポリシー固有のexecラベル属性ディスパッチ](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — 起動制約のポリシーディスパッチ](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [実行ファイルを起動してApple Sandboxを回避する](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [macOSの起動制約を回避する](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
