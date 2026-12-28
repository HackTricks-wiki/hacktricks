# <span class="translation-source-anchor" id="macos-users--external-accounts"></span>Utenti macOS e account esterni

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="common-users"></span>Utenti comuni

- **Account daemon**: riservati ai daemon di sistema. I loro nomi brevi iniziano comunemente con un carattere di sottolineatura (`_`):

  ```bash
  _amavisd, _analyticsd, _appinstalld, _appleevents, _applepay, _appowner, _appserver, _appstore, _ard, _assetcache, _astris, _atsserver, _avbdeviced, _calendar, _captiveagent, _ces, _clamav, _cmiodalassistants, _coreaudiod, _coremediaiod, _coreml, _ctkd, _cvmsroot, _cvs, _cyrus, _datadetectors, _demod, _devdocs, _devicemgr, _diskimagesiod, _displaypolicyd, _distnote, _dovecot, _dovenull, _dpaudio, _driverkit, _eppc, _findmydevice, _fpsd, _ftp, _fud, _gamecontrollerd, _geod, _hidd, _iconservices, _installassistant, _installcoordinationd, _installer, _jabber, _kadmin_admin, _kadmin_changepw, _knowledgegraphd, _krb_anonymous, _krb_changepw, _krb_kadmin, _krb_kerberos, _krb_krbtgt, _krbfast, _krbtgt, _launchservicesd, _lda, _locationd, _logd, _lp, _mailman, _mbsetupuser, _mcxalr, _mdnsresponder, _mobileasset, _mysql, _nearbyd, _netbios, _netstatistics, _networkd, _nsurlsessiond, _nsurlstoraged, _oahd, _ondemand, _postfix, _postgres, _qtss, _reportmemoryexception, _rmd, _sandbox, _screensaver, _scsd, _securityagent, _softwareupdate, _spotlight, _sshd, _svn, _taskgated, _teamsserver, _timed, _timezone, _tokend, _trustd, _trustevaluationagent, _unknown, _update_sharing, _usbmuxd, _uucp, _warmd, _webauthserver, _windowserver, _www, _wwwproxy, _xserverdocs
  ```

- **Ospite**: un account temporaneo con restrizioni, la cui disponibilità può essere gestita localmente o tramite un payload Account MDM.<sup>[[1]](#references)</sup>

```bash
state=("automaticTime" "afpGuestAccess" "filesystem" "guestAccount" "smbGuestAccess")
for i in "${state[@]}"; do sysadminctl -"${i}" status; done;
```

- **Nobody**: un'identità intenzionalmente priva di privilegi, usata dai servizi che richiedono autorizzazioni minime sul filesystem.
- **Root**: il superutente. Per impostazione predefinita, l'accesso interattivo come root è disabilitato, anche se gli amministratori possono eseguire operazioni con privilegi tramite autorizzazione e `sudo`.<sup>[[2]](#references)</sup>

Il materiale di verifica delle password degli account locali e la procedura per estrarlo sono trattati in [Password shadow](macos-files-folders-and-binaries/macos-sensitive-locations.md#shadow-passwords).

## <span class="translation-source-anchor" id="user-privileges"></span>Privilegi utente

- **Utente standard:** il normale tipo di account non amministrativo. Per apportare modifiche amministrative è necessaria l'autorizzazione di un amministratore.
- **Utente amministratore**: membro del gruppo locale `admin`. Gli utenti amministratori eseguono comunque i normali processi con la propria identità utente, ma possono autorizzare operazioni con privilegi. Non dare per scontato che la sola appartenenza al gruppo faccia eseguire ogni comando come root: si applicano comunque `sudo`, i servizi di autorizzazione, le policy e i controlli specifici delle applicazioni.<sup>[[2]](#references)</sup>
- **Root**: root è un utente autorizzato a eseguire quasi qualsiasi azione (con alcune limitazioni imposte da protezioni come System Integrity Protection).
  - Ad esempio, System Integrity Protection e il volume di sistema firmato impediscono anche a root di modificare in modo persistente i contenuti protetti di `/System` durante il normale funzionamento.

## <span class="translation-source-anchor" id="external-accounts"></span>Account esterni

macOS supporta anche gli account delle app forniti da provider esterni. Il daemon `accountsd` (`/System/Library/Frameworks/Accounts.framework/Versions/A/Support/accountsd`) gestisce i dati del framework Accounts; i plug-in di autenticazione si trovano in `/System/Library/Accounts/Authentication/`. Si tratta di account di app o servizi, non necessariamente di identità che possono accedere dalla finestra di login di macOS. `accountsd` legge anche i tipi di account noti da `/Library/Preferences/SystemConfiguration/com.apple.accounts.exists.plist`.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Apple Developer — Payload di gestione dispositivo Account](https://developer.apple.com/documentation/devicemanagement/accounts)
- [2] [Apple — Permessi e proprietà BSD: account amministratore e root](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPFileSystem/Articles/BSDInfluences.html)

{{#include ../../banners/hacktricks-training.md}}
