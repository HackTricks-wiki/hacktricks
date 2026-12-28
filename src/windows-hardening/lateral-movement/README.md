# <span class="translation-source-anchor" id="lateral-movement"></span>Movimento laterale

{{#include ../../banners/hacktricks-training.md}}

Windows supporta diversi meccanismi che possono essere utilizzati per eseguire comandi su sistemi remoti. Le pagine seguenti illustrano le tecniche comuni di movimento laterale e i relativi prerequisiti:

- [**Esecuzione tramite PsExec / servizio SCM**](psexec-and-winexec.md#how-do-they-work)
- [**SmbExec**](psexec-and-winexec.md#impacket-smbexecpy-smbexec)
- [**WmiExec**](wmiexec.md)
- [**AtExec / SchtasksExec**](atexec.md)
- [**WinRM**](winrm.md)
- [**Esecuzione DCOM**](dcomexec.md)
- [**RDPexec: esecuzione di comandi tramite RDP autenticato**](../../network-services-pentesting/pentesting-rdp.md#remote-command-execution-with-an-authenticated-rdp-session)
- [**SCMExec con SharpMove**](psexec-and-winexec.md#scmexec-with-sharpmove)
- [**Esecuzione del client SCCM / MECM**](../active-directory-methodology/sccm-management-point-relay-sql-policy-secrets.md#7-sccm-client-execution-for-lateral-movement)
- **Passare il cookie** (cloud)<sup>[[1]](#references)</sup>
- **Passare il PRT** (cloud)<sup>[[2]](#references)</sup>
- **Passare il certificato Microsoft Entra ID** (cloud)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [HackTricks Cloud - Passare il cookie](https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/az-pass-the-cookie.html)
- [2] [HackTricks Cloud - Passare il PRT](https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/pass-the-prt.html)
- [3] [HackTricks Cloud - Passare il certificato](https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/az-pass-the-certificate.html)

{{#include ../../banners/hacktricks-training.md}}
