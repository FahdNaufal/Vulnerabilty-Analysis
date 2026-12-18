# IKB21403_Chapter5_Enumeration_Report

# IKB21403 Vulnerability Analysis

## Chapter 5: Enumeration. Technical Report

| **Name** | Muhammad Fahd Naufal bin Mohd Rezuan |
| --- | --- |
| **Student ID** | 52215125561 |
| **Course** | IKB21403 Vulnerability Analysis |
| **Date** | 18 December 2026 |
| **Challenges completed** | 10 (2, 5, 7, 9, 10, 11, 13, 16, 19, 29) |

---

## 1. Lab Setup

### 1.1 Environment

| Role | Machine | IP address | Notes |
| --- | --- | --- | --- |
| Attacker | Windows 10 VM (VirtualBox) | 192.168.56.103 | Adapter 1: Host-Only. Adapter 2: NAT (10.0.3.15), internet only |
| Victim | Metasploitable 2 (Ubuntu 8.04, 32-bit) | 192.168.56.105 | MAC 08:00:27:d1:98:e4, Host-Only |
- **Tool:** Nmap 7.993 with Npcap 1.90 (also provides `ncat`), plus the built-in Windows `ftp` and `ping`.
- **Network:** both VMs are on an isolated VirtualBox Host-Only network (192.168.56.0/24). The victim is deliberately vulnerable and was never exposed to a real network.

![Nmap version]<img width="690" height="120" alt="image" src="https://github.com/user-attachments/assets/dddf0768-037f-4d7e-b1b9-bc7103400ffa" />

*Figure 1: Nmap installed on the attacker VM.*

![Attacker ipconfig]<img width="608" height="377" alt="image" src="https://github.com/user-attachments/assets/48bc8a85-45d4-4128-a5d4-0586cea5ed15" />


*Figure 2: Attacker network configuration (192.168.56.103 on Host-Only).*

![Victim ifconfig]<img width="715" height="327" alt="image" src="https://github.com/user-attachments/assets/6d5ee9ef-7613-4369-9eda-33b9395ff668" />


*Figure 3: Victim network configuration (192.168.56.105).*

### 1.2 Listening services on the victim (ground truth)

`netstat -tln` was run on Metasploitable to confirm which services were really listening, so the scan results could be checked against it.

![Victim netstat]<img width="707" height="400" alt="image" src="https://github.com/user-attachments/assets/3b687ba5-2f9d-4b68-a646-363abe6d3cdb" />

*Figure 4: Listening ports on the victim, including 21, 23, 25, 53, 80, 111, 445, 5432, 5900, 6000 and 8180.*

### 1.3 Lab limitations and adjustments

- **Windows Firewall was turned off** on the attacker VM (`netsh advfirewall set allprofiles state off`) during testing. It should be turned back on afterwards.
- **Default Nmap scans returned every port as “filtered”** even though the victim’s `netstat` showed services listening. Raw-packet scanning through Npcap on the VM did not work. A TCP connect scan (`-sT`) with host discovery disabled (`-Pn`) worked and showed ports 21, 22 and 80 as open (Figure 5), so **all Nmap scans below use `-sT -Pn`.**
- Earlier scan attempts that returned all-filtered results, or that contained typing mistakes, were discarded and are not used as evidence.
- `nmap -O` (OS detection) needs raw packets, so it was not completed and Challenge 17 is not part of this report. The OS was instead identified through TTL (Challenge 5) and SMB OS discovery (Challenge 11).
- Linux-only tools (`enum4linux`, `showmount`, `rpcinfo`) do not run on Windows. Equivalent Nmap NSE scripts (`rpcinfo`, `nfs-showmount`) were used.

![Connect scan test]<img width="533" height="183" alt="image" src="https://github.com/user-attachments/assets/ae899f1c-16b9-43b9-b829-b314b67d14bf" />


*Figure 5: `-sT -Pn` shows ports 21, 22 and 80 open, confirming that the connect scan works.*

---

## 2. Challenge Results

### Challenge 2: Fast Nmap Scan

**Objective:** Identify open ports on the 100 most common ports.

**Command:**

```
nmap -sT -Pn -F 192.168.56.105
```

Fast scan

![Fast scan]<img width="552" height="422" alt="image" src="https://github.com/user-attachments/assets/16f77a6b-0384-4004-9648-32bd8177de45" />


Fast scan

**Findings:** 18 open ports (82 closed). Scan completed in 0.75 seconds.

| Port | Service | Port | Service |
| --- | --- | --- | --- |
| 21 | ftp | 513 | login |
| 22 | ssh | 514 | shell |
| 23 | telnet | 2049 | nfs |
| 25 | smtp | 2121 | ccproxy-ftp |
| 53 | domain | 3306 | mysql |
| 80 | http | 5432 | postgresql |
| 111 | rpcbind | 5900 | vnc |
| 139 | netbios-ssn | 6000 | X11 |
| 445 | microsoft-ds | 8009 | ajp13 |

**Interpretation and risk:** The host exposes a large attack surface. Telnet, FTP and the r-services (513/514) send data in plain text, and services such as MySQL, PostgreSQL and VNC should not be reachable from untrusted networks.

---

### Challenge 5: TTL OS Fingerprinting

**Objective:** Guess the operating system family from the TTL of ICMP replies.

**Command:**

```
ping 192.168.56.105
```

TTL ping

![TTL ping]<img width="462" height="208" alt="image" src="https://github.com/user-attachments/assets/e3302c8a-a0ee-4bfe-9cc5-e129f13c2bd7" />


TTL ping

**Findings:** 4 of 4 replies received, each with **TTL=64**, response time under 2 ms.

**Interpretation:** TTL 64 corresponds to Linux/Unix, which matches the victim (Ubuntu-based Metasploitable 2). A TTL of 128 would indicate Windows.

---

### Challenge 7: SMTP VRFY

**Objective:** Check whether the mail server confirms the existence of user accounts.

**Commands:**

```
ncat 192.168.56.105 25
VRFY root
VRFY msfadmin
VRFY fakeuser123
```

SMTP VRFY

![SMTP VRFY]<img width="717" height="136" alt="image" src="https://github.com/user-attachments/assets/7601b9cf-7ac6-4c2a-8137-198974f45d90" />


SMTP VRFY

**Findings:**

| Input | Response | Meaning |
| --- | --- | --- |
| (banner) | `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)` | Leaks hostname, software and OS |
| `VRFY root` | `252 2.0.0 root` | Accepted (user exists) |
| `VRFY msfadmin` | `252 2.0.0 msfadmin` | Accepted (user exists) |
| `VRFY fakeuser123` | `550 5.1.1 ... User unknown in local recipient table` | Rejected (user does not exist) |

**Interpretation and risk:** The server answers differently for real and fake users, so VRFY works as a username enumeration oracle. The confirmed names (`root`, `msfadmin`) can be used for password guessing against SSH, Telnet and FTP. **Mitigation:** set `disable_vrfy_command = yes` in Postfix.

---

### Challenge 9: FTP Banner

**Objective:** Identify the FTP server software and version.

**Command:**

```
ncat 192.168.56.105 21
```

FTP banner

![FTP banner]<img width="398" height="53" alt="image" src="https://github.com/user-attachments/assets/b2dcc9c6-6919-4ce5-b6d9-ba9b9111690d" />


FTP banner

**Findings:** `220 (vsFTPd 2.3.4)`. **Version noted: vsFTPd 2.3.4.**

**Interpretation and risk:** This exact version shipped with a malicious backdoor in July 2011 (CVE-2011-2523), triggered by a username ending in `:)`, which opens a shell on port 6200. The banner alone identifies a vulnerable version. **Mitigation:** upgrade vsFTPd and hide version banners. No exploitation was performed.

---

### Challenge 10: Anonymous FTP Login

**Objective:** Test whether the FTP server allows anonymous access.

**Commands:**

```
ftp 192.168.56.105
User: anonymous
Password: (blank)
ls
```

Anonymous FTP

![Anonymous FTP]<img width="402" height="215" alt="image" src="https://github.com/user-attachments/assets/3a5d0a00-c8e9-44fc-a484-b6b5e7b1ddbb" />


Anonymous FTP

**Findings:** `331 Please specify the password`, then `230 Login successful`. The `ls` command returned `150 Here comes the directory listing` and `226 Directory send OK` with **no files listed** (empty directory).

**Interpretation and risk:** Anonymous login is enabled, so anyone on the network can access the FTP service without credentials. Even with an empty directory, an attacker can confirm the service and probe for writable locations. **Mitigation:** set `anonymous_enable=NO` unless required.

---

### Challenge 11: SMB NSE Enumeration

**Objective:** Enumerate OS, workgroup and shares over SMB.

**Command:**

```
nmap -sT -Pn --script smb-os-discovery,smb-enum-shares,smb-enum-users -p445 192.168.56.105
```

![SMB NSE part 1]<img width="712" height="692" alt="image" src="https://github.com/user-attachments/assets/b36816b6-99d8-4086-abb2-26b02a8d385b" />


![SMB NSE part 2]<img width="623" height="218" alt="image" src="https://github.com/user-attachments/assets/b6d2a3b9-471d-41f2-8fc0-aaa6d56cba63" />

**Findings:**

| Field | Value |
| --- | --- |
| OS | Unix (Samba 3.0.20-Debian) |
| Computer name | metasploitable |
| Domain | localdomain |
| FQDN | metasploitable.localdomain |

| Share | Type | Anonymous access |
| --- | --- | --- |
| ADMIN$ | IPC | none |
| IPC$ | IPC | **READ/WRITE** |
| opt | Disk | none |
| print$ | Disk (printer drivers) | none |
| tmp | Disk (“oh noes!”) | **READ/WRITE** |

`smb-enum-users` returned no user list in this environment, so none is claimed. The `C:\tmp` style paths are how Nmap displays Samba paths; the real path on the victim is `/tmp`.

**Interpretation and risk:** Samba 3.0.20 is vulnerable to the “username map script” remote command execution flaw (CVE-2007-2447). Anonymous READ/WRITE on `tmp` lets anyone upload or modify files without credentials. **Mitigation:** upgrade Samba, disable guest access and restrict shares.

---

### Challenge 13: NFS Exports

**Objective:** Find directories exported over NFS (the Windows-friendly equivalent of `showmount -e`).

**Command:**

```
nmap -sT -Pn -sV -p111,2049 --script rpcinfo,nfs-showmount 192.168.56.105
```

RPC and NFS

![RPC and NFS]<img width="711" height="442" alt="image" src="https://github.com/user-attachments/assets/9ada0047-7d24-4d06-b1e5-69c01294b6ce" />

RPC and NFS

**Findings:** `nfs-showmount` returned `/ *`.

**Interpretation and risk:** The **entire root filesystem (`/`) is exported to any host (`*`)**. This is critical: anyone who can reach port 2049 could mount the filesystem, read sensitive files such as `/etc/shadow`, or plant an SSH key for persistent access. **Mitigation:** export only specific directories to specific trusted hosts and use `root_squash`.

---

### Challenge 16: Version Detection

**Objective:** Identify service versions on open ports.

**Command:**

```
nmap -sT -Pn -sV 192.168.56.105
```

Version detection

![Version detection]<img width="717" height="572" alt="image" src="https://github.com/user-attachments/assets/8a487bed-3868-4803-9254-62bd4fcf552f" />


Version detection

**Findings:** 23 services detected. Key results:

| Port | Service | Version |
| --- | --- | --- |
| 21 | FTP | vsFTPd 2.3.4 |
| 22 | SSH | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| 23 | Telnet | Linux telnetd |
| 25 | SMTP | Postfix smtpd |
| 53 | DNS | ISC BIND 9.4.2 |
| 80 | HTTP | Apache httpd 2.2.8 ((Ubuntu) DAV/2) |
| 111 | RPC | rpcbind 2 |
| 139/445 | SMB | Samba smbd 3.X - 4.X (workgroup: WORKGROUP) |
| 512/513/514 | r-services | netkit-rsh rexecd, login, Netkit rshd |
| 1099 | Java RMI | GNU Classpath grmiregistry |
| 1524 | bindshell | Metasploitable root shell |
| 2049 | NFS | 2-4 (RPC #100003) |
| 2121 | FTP | ProFTPD 1.3.1 |
| 3306 | MySQL | 5.0.51a-3ubuntu5 |
| 5432 | PostgreSQL | 8.3.0 - 8.3.7 |
| 5900 | VNC | protocol 3.3 |
| 6000 | X11 | access denied |
| 6667 | IRC | UnrealIRCd |
| 8009 | AJP | Apache Jserv (protocol v1.3) |
| 8180 | HTTP | Apache Tomcat/Coyote JSP engine 1.1 |

Service info: host `metasploitable.localdomain`, OS Unix/Linux.

**Interpretation and risk:** Nearly every service is outdated, and several are known to be exploitable: vsFTPd 2.3.4 (backdoor), UnrealIRCd (backdoor in specific builds), old Samba, and an open root shell on port 1524. Plain-text protocols (FTP, Telnet, rsh) expose credentials.

---

### Challenge 19: RPC Info

**Objective:** List RPC services registered with the portmapper.

**Command:**

```
nmap -sT -Pn -sV -p111,2049 --script rpcinfo,nfs-showmount 192.168.56.105
```

RPC and NFS

![RPC and NFS]<img width="711" height="442" alt="image" src="https://github.com/user-attachments/assets/30d6f927-0b0d-430d-90f4-256c482c5d24" />


RPC and NFS

**Findings:**

| Program | Service | Port |
| --- | --- | --- |
| 100000 | rpcbind (portmapper) | 111 tcp/udp |
| 100003 | nfs (v2, 3, 4) | 2049 tcp/udp |
| 100005 | mountd (v1, 2, 3) | 37181 tcp, 47956 udp |
| 100021 | nlockmgr (v1, 3, 4) | 38098 tcp, 52202 udp |
| 100024 | status | 33699 tcp, 60645 udp |

**Interpretation and risk:** The output matches the expected portmapper, mountd, nfs and status services. It also reveals the dynamic ports used by mountd, nlockmgr and status, which an attacker would otherwise have to discover. **Mitigation:** firewall port 111 and the RPC ports from untrusted hosts.

---

### Challenge 29: SMTP Enumeration via Nmap

**Objective:** Enumerate SMTP users and test for open relay using NSE.

**Command:**

```
nmap -sT -Pn -p25 --script smtp-enum-users,smtp-open-relay 192.168.56.105
```

SMTP NSE

![SMTP NSE]<img width="712" height="216" alt="image" src="https://github.com/user-attachments/assets/b5d2bb9d-720c-482d-959b-7d2a1ff94ce9" />


SMTP NSE

**Findings:**

| Script | Result |
| --- | --- |
| smtp-enum-users | `Method RCPT returned a unhandled status code`. No users enumerated by this script |
| smtp-open-relay | `Server doesn't seem to be an open relay, all tests failed` |

**Interpretation and risk:** The server is not an open relay, which is a good configuration. The user-enumeration script failed because of how the server answers RCPT commands, but username enumeration was still demonstrated manually with VRFY in Challenge 7.

---

## 3. Summary of Findings

| # | Challenge | Key finding | Severity |
| --- | --- | --- | --- |
| 2 | Fast scan | 18 open ports, many plain-text services | Medium |
| 5 | TTL fingerprint | TTL=64, so Linux/Unix | Info |
| 7 | SMTP VRFY | Valid users `root`, `msfadmin` confirmed | Medium |
| 9 | FTP banner | vsFTPd 2.3.4 (known backdoor version) | High |
| 10 | Anonymous FTP | Anonymous login allowed, directory empty | Medium |
| 11 | SMB NSE | Samba 3.0.20, anonymous READ/WRITE on `tmp` and `IPC$` | High |
| 13 | NFS exports | `/` exported to `*` | Critical |
| 16 | Version detection | Outdated services across the host, root shell on 1524 | High |
| 19 | RPC info | rpcbind exposes nfs, mountd, nlockmgr, status and their ports | Medium |
| 29 | SMTP via Nmap | Not an open relay, RCPT enumeration unhandled | Low |

## 4. Recommended Mitigations

1. Upgrade or remove outdated software (vsFTPd, Samba, UnrealIRCd, OpenSSH, BIND, Apache).
2. Disable anonymous FTP and SMB guest access, and restrict writable shares.
3. Restrict NFS exports to specific directories and trusted IPs, with `root_squash`.
4. Disable the SMTP VRFY command and hide service banners.
5. Replace Telnet, FTP and the r-services with SSH and SFTP.
6. Firewall rpcbind and unneeded services, and close the root shell on port 1524.
7. Place such systems on isolated networks and monitor for scanning activity.

## 5. Conclusion

Enumeration of the Metasploitable 2 host with Nmap and simple network clients exposed its operating system, exact service versions, valid usernames, SMB shares and NFS exports without any authentication. The most serious findings were the world-exported NFS root filesystem, the anonymous writable Samba shares and the backdoored vsFTPd 2.3.4 service. The results show how much information an attacker can gather before any exploitation takes place, and why services should be patched, minimised and restricted.

> All testing was performed in an isolated, self-owned lab environment.
>
