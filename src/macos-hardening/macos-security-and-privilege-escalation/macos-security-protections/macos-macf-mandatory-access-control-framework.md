# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

**MACF** signifie **Mandatory Access Control Framework** (cadre de contrôle d’accès obligatoire), un système de sécurité intégré au système d’exploitation qui contribue à protéger votre ordinateur. Il fonctionne en définissant des **règles strictes sur les personnes ou les éléments pouvant accéder à certaines parties du système**, comme les fichiers, les applications et les ressources système. En appliquant automatiquement ces règles, MACF veille à ce que seuls les utilisateurs et les processus autorisés puissent effectuer certaines actions, réduisant ainsi le risque d’accès non autorisé ou d’activités malveillantes.

Notez que MACF ne prend pas vraiment de décisions : il se contente d’**intercepter** les actions et laisse les décisions aux **modules de politique** (extensions du noyau) qu’il appelle, comme `AppleMobileFileIntegrity.kext`, `Quarantine.kext`, `Sandbox.kext`, `TMSafetyNet.kext` et `mcxalr.kext`.

- Une politique peut appliquer des restrictions (renvoyer une valeur non nulle pour certaines opérations).
- Une politique peut effectuer une surveillance (renvoyer 0 afin de ne pas s’opposer à l’action, tout en profitant du hook pour effectuer une opération).
- Une politique MACF statique est installée au démarrage et ne sera JAMAIS supprimée.
- Une politique MACF dynamique est installée par une extension du noyau (kextload) et pourrait théoriquement être déchargée avec kextunload.
- Sous iOS, seules les politiques statiques sont autorisées, tandis que macOS autorise les politiques statiques et dynamiques.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>Flux d’exécution

1. Le processus effectue un appel système ou un piège Mach.
2. La fonction correspondante est appelée dans le noyau.
3. La fonction appelle MACF.
4. MACF vérifie les modules de politique qui ont demandé à intercepter cette fonction dans leur politique.
5. MACF appelle les politiques concernées.
6. Les politiques indiquent si elles autorisent ou refusent l’action.

> [!CAUTION]
> Apple est le seul à pouvoir utiliser la KPI du framework MAC.

En général, les fonctions qui vérifient les autorisations à l’aide de MACF appellent la macro `MAC_CHECK`. Par exemple, lors de l’appel système de création d’un socket, la fonction appelée est `mac_socket_check_create`, qui appelle `MAC_CHECK(socket_check_create, cred, domain, type, protocol);`. De plus, la macro `MAC_CHECK` est définie dans security/mac_internal.h comme suit :<sup>[[3]](#references)</sup>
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

En remplaçant `check` par `socket_check_create` et `args...` par `(cred, domain, type, protocol)`, on obtient :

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

Le développement des macros auxiliaires montre le déroulement concret du contrôle :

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

Autrement dit, `MAC_CHECK(socket_check_create, ...)` parcourt d’abord les politiques statiques, verrouille et parcourt les politiques dynamiques si nécessaire, émet les sondes DTrace autour de chaque hook et regroupe le code de retour de chaque hook dans le résultat unique `error` via `mac_error_select()`.


### <span class="translation-source-anchor" id="labels"></span>Étiquettes

MACF utilise des **étiquettes** que les politiques utilisent ensuite pour déterminer si elles doivent accorder ou non un accès. Le code de la déclaration de la structure des étiquettes peut être [consulté ici](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h), qui est ensuite utilisé dans **`struct ucred`** , [**ici**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86), dans la partie **`cr_label`** . L’étiquette contient des indicateurs et un nombre s de **slots** que les **politiques MACF peuvent utiliser pour allouer des pointeurs**. Par exemple, Sandbox pointe vers le profil du conteneur

## <span class="translation-source-anchor" id="macf-policies"></span>Politiques MACF

Une politique MACF définit une **règle et les conditions à appliquer lors de certaines opérations du noyau**.

Une extension du noyau peut configurer une structure `mac_policy_conf`, puis l’enregistrer en appelant `mac_policy_register`. À partir de [ici](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html) :<sup>[[1]](#references)</sup>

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

Il est facile d’identifier les extensions du noyau qui configurent ces politiques en recherchant les appels à `mac_policy_register`. De plus, l’examen du désassemblage de l’extension permet également de trouver la structure `mac_policy_conf` utilisée.

Notez que les politiques MACF peuvent également être enregistrées et désenregistrées **dynamiquement**.

L’un des principaux champs de `mac_policy_conf` est **`mpc_ops`**. Ce champ indique les opérations qui intéressent la politique. Il y en a des centaines ; il est donc possible de mettre toutes les entrées à zéro, puis de sélectionner uniquement celles dont la politique a besoin. À partir d’[ici](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html) :<sup>[[1]](#references)</sup>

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

MACF rappelle presque tous les hooks lorsqu’une de ces opérations est interceptée. Toutefois, les hooks **`mpo_policy_*`** font exception, car `mpo_hook_policy_init()` est un callback appelé lors de l’enregistrement (donc après `mac_policy_register()`) et `mpo_hook_policy_initbsd()` est appelé lors de l’enregistrement tardif, une fois le sous-système BSD correctement initialisé.

De plus, le hook **`mpo_policy_syscall`** peut être enregistré par n’importe quel kext pour exposer une **interface** d’appel de type **ioctl** privée. Un client en espace utilisateur pourra alors appeler `mac_syscall` (#381) en indiquant comme paramètres le **nom de la politique** , un **code** entier et des **arguments** facultatifs.\
Par exemple, **`Sandbox.kext`** utilise beaucoup cette fonction.

En examinant le **`__DATA.__const*`** du kext, il est possible d’identifier la structure `mac_policy_ops` utilisée lors de l’enregistrement de la politique. On peut la trouver, car son pointeur se situe à un décalage donné dans `mpo_policy_conf`, et aussi grâce au nombre de pointeurs NULL présents dans cette zone.

De plus, il est également possible d’obtenir la liste des kexts ayant configuré une politique en vidant depuis la mémoire la structure **`_mac_policy_list`** , qui est mise à jour à chaque enregistrement d’une politique.

Vous pouvez aussi utiliser l’outil `xnoop` pour afficher toutes les politiques enregistrées dans le système :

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

Puis afficher toutes les vérifications de la politique avec :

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

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>Initialisation de MACF dans XNU

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>Démarrage initial et mac_policy_init()

- MACF est initialisé très tôt. Dans `bootstrap_thread` (dans le code de démarrage de XNU), après `ipc_bootstrap`, XNU appelle `mac_policy_init()` (dans `mac_base.c`).  
- `mac_policy_init()` initialise la variable globale `mac_policy_list` (un tableau ou une liste d’emplacements de stratégie) et met en place l’infrastructure de MAC (Mandatory Access Control, contrôle d’accès obligatoire) dans XNU.  
- Plus tard, `mac_policy_initmach()` est appelée pour gérer l’enregistrement des stratégies côté noyau pour les stratégies intégrées ou fournies avec le système.

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()` et le chargement des « extensions de sécurité »

- `mac_policy_initmach()` examine les extensions du noyau (kexts) préchargées (ou figurant dans une liste d’« injection de stratégies ») et inspecte leur fichier Info.plist pour y rechercher la clé `AppleSecurityExtension`.  
- Les kexts qui déclarent `<key>AppleSecurityExtension</key>` (ou `true`) dans leur fichier Info.plist sont considérées comme des « extensions de sécurité », c’est-à-dire qu’elles implémentent une stratégie MAC ou s’intègrent à l’infrastructure MACF.  
- Parmi les kexts Apple dotés de cette clé, on trouve **ALF.kext**, **AppleMobileFileIntegrity.kext (AMFI)**, **Sandbox.kext**, **Quarantine.kext**, **TMSafetyNet.kext**, **CoreTrust.kext**, **AppleSystemPolicy.kext**, entre autres (comme vous l’avez déjà indiqué).  
- Le noyau veille à ce que ces kexts soient chargées tôt, puis appelle leurs routines d’enregistrement (via `mac_policy_register`) pendant le démarrage, en les ajoutant à `mac_policy_list`.

  - Chaque module de stratégie (kext) fournit une structure `mac_policy_conf`, avec des hooks (`mpc_ops`) pour diverses opérations MAC (vérifications vnode, vérifications d’exécution, mises à jour d’étiquettes, etc.).  
  - Les indicateurs de chargement peuvent inclure `MPC_LOADTIME_FLAG_NOTLATE`, qui signifie « doit être chargé tôt » (les tentatives d’enregistrement tardives sont donc rejetées).  
  - Une fois enregistré, chaque module reçoit un identifiant et occupe un emplacement dans `mac_policy_list`.  
  - Lorsqu’un hook MAC est appelé ultérieurement (par exemple, pour l’accès à un vnode, l’exécution, etc.), MACF parcourt toutes les stratégies enregistrées afin de prendre des décisions collectives.

- En particulier, **AMFI** (Apple Mobile File Integrity) est une telle extension de sécurité. Son fichier Info.plist contient `AppleSecurityExtension`, qui l’identifie comme une stratégie de sécurité. 
- Au démarrage du noyau, la logique de chargement de celui-ci veille à ce que la « stratégie de sécurité » (AMFI, etc.) soit déjà active avant que de nombreux sous-systèmes n’en dépendent. Par exemple, le noyau « se prépare aux tâches à venir en chargeant… la stratégie de sécurité, notamment AppleMobileFileIntegrity (AMFI), Sandbox et la stratégie Quarantine ». 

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

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>Dépendances KPI et com.apple.kpi.dsep dans les kexts de stratégie MAC

Lors de l’écriture d’un kext qui utilise le framework MAC (c’est-à-dire qui appelle `mac_policy_register()`, etc.), vous devez déclarer des dépendances aux KPI (Kernel Programming Interfaces, interfaces de programmation du noyau) afin que l’éditeur de liens des kexts (kxld) puisse résoudre ces symboles. DONC, pour déclarer qu’un `kext` dépend de MACF, vous devez l’indiquer dans le `Info.plist` avec `com.apple.kpi.dsep` (`find . Info.plist | grep AppleSecurityExtension`) ; le kext fera alors référence à des symboles tels que `mac_policy_register`, `mac_policy_unregister` et des pointeurs de fonction vers les hooks MAC. Pour résoudre ces symboles, vous devez répertorier `com.apple.kpi.dsep` comme dépendance.

Exemple d’extrait de Info.plist (dans votre .kext) :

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



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>MACF dans les versions récentes de macOS

Sur les versions modernes de macOS, les politiques de sécurité d’Apple ne sont généralement pas mieux abordées comme de simples bundles `.kext` indépendants. Depuis **macOS 11**, les extensions du noyau sont liées dans des **collections de noyau** ; sur **Apple Silicon** , il n’existe pas de **SystemKC** distincte, et les kexts tiers ne peuvent être chargés qu’après avoir été intégrés à l’**Auxiliary Kernel Collection (AuxKC)** et après un redémarrage. Pour la recherche sur MACF, cela signifie que les politiques intégrées telles que **Sandbox**, **AMFI**, **AppleSystemPolicy**, **CoreTrust** ou **Quarantine** sont généralement plus faciles à répertorier avec `kmutil` qu’avec des outils obsolètes tels que `kextstat`.

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> Sur Apple Silicon, si une kext de sécurité ne figure pas dans le BootKC, vérifiez ensuite l’AuxKC. Cela est généralement plus utile que de rechercher un bundle indépendant dans `/System/Library/Extensions`.

## <span class="translation-source-anchor" id="macf-callouts"></span>Points d’appel MACF

Il est courant de trouver des appels à MACF dans du code tel que des blocs conditionnels **`#if CONFIG_MAC`** . De plus, dans ces blocs, on peut trouver des appels à `mac_proc_check*`, qui invoquent MACF pour **vérifier les autorisations** nécessaires à certaines actions. De plus, le format des points d’appel MACF est le suivant : **`mac_<object>_<opType>_opName`**.

L’objet est l’un des suivants : `bpfdesc`, `cred`, `file`, `proc`, `vnode`, `mount`, `devfs`, `ifnet`, `inpcb`, `mbuf`, `ipq`, `pipe`, `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType` est généralement check et sert à autoriser ou à refuser l’action. Cependant, on peut également trouver `notify`, qui permet à la kext de réagir à l’action concernée.

Vous trouverez un exemple dans [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621) :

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

Il est ensuite possible de trouver le code de `mac_file_check_mmap` dans [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174)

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

Ce code appelle la macro `MAC_CHECK`, dont le code se trouve dans [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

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

Cette fonction parcourt les politiques enregistrées et combine leurs résultats avec `mac_error_select()`. Une valeur de retour nulle lors d’une vérification ultérieure ne peut pas annuler un refus antérieur ; si plusieurs politiques refusent, la fonction choisit l’erreur selon un ordre de priorité (par exemple, `EACCES` avant `EPERM`).<sup>[[2]](#references)</sup>

> [!TIP]
> Cependant, n’oubliez pas que les points d’appel MACF ne servent pas tous uniquement à refuser des actions. Par exemple, `mac_priv_grant` appelle la macro [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274), qui accorde le privilège demandé si une politique quelconque renvoie 0 :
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

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_check et priv_grant

Ces appels servent à vérifier et à fournir des dizaines de **privilèges** définis dans [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h).\
Certains codes du noyau appellent `priv_check_cred()` depuis [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c) avec les identifiants KAuth du processus et l’un des codes de privilège ; ils appellent alors `mac_priv_check` pour vérifier si une politique quelconque **refuse** l’octroi du privilège, puis appellent `mac_priv_grant` pour vérifier si une politique quelconque accorde le `privilege`.<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

Ce hook permet d’intercepter tous les appels système. Dans `bsd/dev/[i386|arm]/systemcalls.c`, on peut voir la fonction déclarée [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25), qui contient ce code :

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

Ce code vérifie dans le **masque de bits** du processus appelant si l’appel système actuel doit appeler `mac_proc_check_syscall_unix`. En effet, les appels système sont si fréquents qu’il est préférable d’éviter d’appeler `mac_proc_check_syscall_unix` à chaque fois.

Notez que la fonction `proc_set_syscall_filter_mask()`, qui définit le masque de bits des appels système d’un processus, est appelée par Sandbox pour définir les masques des processus sandboxés.

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>Appels système MACF exposés

Il est possible d’interagir avec MACF au moyen de certains appels système définis dans [security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151) :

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

Pour l’analyse offensive, **`__mac_syscall`** reste l’un des meilleurs points de contrôle côté espace utilisateur. Il transmet un **nom de politique** (par exemple `"Sandbox"` ou `"AMFI"`), un **sélecteur/code propre à la politique** et un pointeur vers le **bloc d’arguments opaque** qui sera traité par `mpo_policy_syscall`. C’est très utile pour analyser d’abord des opérations non documentées depuis l’espace utilisateur, puis basculer vers leur implémentation dans le noyau. Sandbox y accède généralement via `__sandbox_ms`, et AMFI utilise le même mécanisme pour les décisions de politique dyld.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>Notes pratiques de recherche offensive

Les bogues récents de macOS « ne cassent » que rarement MACF directement. Ils exploitent plutôt une **désynchronisation entre une décision MACF / Sandbox / TCC et l’action privilégiée qui intervient ensuite**.

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>Attributs de création propres à une politique en tant qu’entrée MACF

`posix_spawnattr_setmacpolicyinfo_np()` associe un nom de politique et des octets opaques à une requête `posix_spawn()`. XNU recherche ces octets à partir du `mpc_name` de chaque politique enregistrée et les transmet au hook d’étiquette d’exécution de cette politique ; le hook de contraintes de lancement lit également les octets correspondants. Il s’agit d’un chemin d’entrée MACF distinct, contrôlé par l’attaquant, de `__mac_syscall`. Vérifiez si la politique traite ces octets comme une *restriction supplémentaire* ou les laisse remplacer la politique existante du parent ou de l’exécutable.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Pour un test contrôlé, partez d’un processus parent soumis à des restrictions et lancez le même processus enfant **sans** puis **avec** un attribut propre à une politique. Comparez les accès effectifs de l’enfant à une ressource que le parent ne peut pas utiliser ; le fait que le lancement réussisse ne prouve pas à lui seul qu’une limite a été franchie.<sup>[[12]](#references)[[13]](#references)</sup>

Lors de l’analyse de la politique, suivez `mpo_cred_label_update_execve` et `mpo_proc_check_launch_constraints`, puis vérifiez si l’appelant peut fournir l’attribut.<sup>[[10]](#references)[[11]](#references)</sup> Historiquement, AMFI acceptait les contraintes de lancement fournies plutôt que celles intégrées ; Sandbox pouvait appliquer à un processus enfant un profil intégré nommé au lieu de préserver les restrictions du parent.<sup>[[13]](#references)[[12]](#references)</sup> Ces deux comportements ont été corrigés ; ne supposez donc pas qu’ils existent encore sur les systèmes actuels.<sup>[[13]](#references)[[12]](#references)</sup>

Consultez l’[analyse des contraintes de lancement](macos-launch-environment-constraints.md) pour le cas d’AMFI et le [débogage de Sandbox](macos-sandbox/macos-sandbox-debug-and-bypass/) pour tester la politique effective de l’enfant.

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>Vérifications des chemins par les courtiers et véritable action privilégiée

Un schéma récurrent consiste en un service privilégié qui effectue une **vérification préalable en espace utilisateur** (par exemple `sandbox_check_by_audit_token()`) sur une version d’un chemin, puis exécute ultérieurement la véritable opération privilégiée avec un **chemin différent ou non canonique contrôlé par l’attaquant**. Les recherches récentes sur `diskarbitrationd` / `storagekitd` en sont un bon exemple : **la traversée de répertoires** combinée à des **échanges de liens symboliques** permet à l’attaquant de passer la validation du bac à sable du service, puis de monter un volume sur des emplacements sensibles tels que `~/Library/Application Support/com.apple.TCC`, transformant le bogue en **évasion du bac à sable**, en **élévation locale de privilèges** ou en **contournement de TCC** , selon le point de montage choisi.<sup>[[6]](#references)</sup>

Lors de l’audit des courtiers root accessibles depuis le bac à sable, recherchez d’abord :

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`, `CFURL*`, aides à la canonicalisation des chemins
- des points d’accès privilégiés tels que `mount`, `rename`, `copyfile`, les méthodes XPC des outils auxiliaires, ou tout élément qui accède ensuite à des chemins contrôlés par un attaquant avec les privilèges root

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>Délégués de confiance disposant d’autorisations privées

Une autre approche pratique consiste à éviter d’attaquer directement les hooks MACF et à exploiter plutôt un **processus de confiance** qui possède déjà les droits nécessaires pour franchir la limite. Les recherches récentes sur Safari/TCC en sont un bon exemple : la primitive intéressante ne consistait pas à « désactiver TCC dans le noyau », mais à modifier une politique ou une configuration locale afin qu’un processus signé par Apple et doté de **`com.apple.private.tcc.allow`** effectue l’action sensible à votre place.<sup>[[8]](#references)</sup> En pratique, les cibles d’audit les plus intéressantes sont les démons et applications Apple qui combinent :

- **des autorisations privées** ou un accès comparable à l’accès complet au disque (FDA)
- un fichier de configuration, une base de données, un point de montage ou un fichier de stratégie modifiable
- une opération sensible ultérieure régie par **Sandbox**, **AMFI**, **TCC** ou une autre politique MACF

Pour approfondir la rétro-ingénierie propre à chaque produit, consultez les pages dédiées au [bac à sable de macOS](macos-sandbox/README.md) et à [TCC de macOS](macos-tcc/README.md).



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [XNU — `security/mac_policy.h` (le vecteur complet des opérations de politique MACF)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`mac_policy_register`, `__mac_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h` (macros `MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h` (codes de privilège utilisés par `priv_check`/`priv_grant`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [Appel système AMFI (Offensive Security)](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Découverte de vulnérabilités Apple : audit de diskarbitrationd et storagekitd, partie 2](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — outil de référence croisée pour XNU](https://newosxbook.com/xxr/index.php)
- [8] [Une nouvelle vulnérabilité de macOS, « HM Surf », pourrait permettre un accès non autorisé aux données (blog sur la sécurité de Microsoft)](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — fonction de définition des attributs de stratégie de posix_spawn](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — distribution des attributs d’étiquette d’exécution propres aux stratégies](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — distribution des stratégies de contraintes de lancement](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [Échapper au bac à sable d’Apple en lançant un exécutable](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [Contourner les contraintes de lancement sur macOS](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
