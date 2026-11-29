# Πλευρική μετακίνηση

{{#include ../../banners/hacktricks-training.md}}

Τα Windows υποστηρίζουν διάφορους μηχανισμούς για την εκτέλεση εντολών σε απομακρυσμένα συστήματα. Οι ακόλουθες σελίδες περιγράφουν συνήθεις τεχνικές πλευρικής μετακίνησης και τις προϋποθέσεις τους:

- [**PsExec / εκτέλεση υπηρεσίας SCM**](psexec-and-winexec.md#how-do-they-work)
- [**SmbExec**](psexec-and-winexec.md#impacket-smbexecpy-smbexec)
- [**WmiExec**](wmiexec.md)
- [**AtExec / SchtasksExec**](atexec.md)
- [**WinRM**](winrm.md)
- [**DCOM Exec**](dcomexec.md)
- [**RDPexec: εκτέλεση εντολών μέσω πιστοποιημένης συνεδρίας RDP**](../../network-services-pentesting/pentesting-rdp.md#remote-command-execution-with-an-authenticated-rdp-session)
- [**SCMExec με SharpMove**](psexec-and-winexec.md#scmexec-with-sharpmove)
- [**Εκτέλεση client SCCM / MECM**](../active-directory-methodology/sccm-management-point-relay-sql-policy-secrets.md#7-sccm-client-execution-for-lateral-movement)
- **Pass the cookie** (cloud)<sup>[[1]](#references)</sup>
- **Pass the PRT** (cloud)<sup>[[2]](#references)</sup>
- **Pass the Microsoft Entra ID certificate** (cloud)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [HackTricks Cloud - Pass the cookie](https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/az-pass-the-cookie.html)
- [2] [HackTricks Cloud - Pass the PRT](https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/pass-the-prt.html)
- [3] [HackTricks Cloud - Pass the certificate](https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/az-pass-the-certificate.html)

{{#include ../../banners/hacktricks-training.md}}
