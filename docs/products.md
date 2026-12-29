# Products

This page is written by a program from `checks/` and `sets/`. Do not edit it. After a change there: `python3 scripts/products.py > docs/products.md`.

**Real** means: the answers came from the real product, in the release that is named, on practice systems of this project. Such a check can say "pass", except for programs of others: they only ever say "to confirm".
**Example** means: only an example from the maker's documents was used. Such a check says "to confirm" when it finds a fault, and "not proved" when it finds none.

`usvaf admin questions NAME` shows every line that is asked of a product.

## Always on: 33 products, 437 checks

| Product | Name | Asked by | Class of the target | Checks | Real | Example |
|---|---|---|---|---|---|---|
| [Active Directory](#active_directory) | `active_directory` | LDAP | `active_directory`, `ad` | 28 | 22 | 6 |
| [Apache CloudStack](#cloudstack) | `cloudstack` | HTTPS | `cloudstack` | 14 | 0 | 14 |
| [Arista EOS](#arista_eos) | `arista_eos` | a file that you collect | `arista-eos` | 10 | 0 | 10 |
| [AWS account](#aws) | `aws` | HTTPS (AWS) | `aws-account` | 28 | 0 | 28 |
| [Cisco IOS and IOS XE](#cisco_ios) | `cisco_ios` | a file that you collect | `cisco-ios`, `cisco-ios-xe` | 19 | 0 | 19 |
| [Cisco NX-OS](#cisco_nxos) | `cisco_nxos` | a file that you collect | `cisco-nxos` | 10 | 0 | 10 |
| [First passwords that makers published](#passwords) | `passwords` | a sign-in with a published password | every target | 1 | 1 | 0 |
| [Fortinet FortiGate](#fortios) | `fortios` | a file that you collect | `fortigate`, `fortios` | 13 | 0 | 13 |
| [IBM Spectrum LSF](#lsf) | `lsf` | SSH | `ibm-lsf`, `lsf` | 13 | 0 | 13 |
| [Installed packages](#packages) | `packages` | SSH | `linux`, `rhel`, `sles`, `ubuntu`, `debian` | 7 | 5 | 2 |
| [Juniper Junos](#junos) | `junos` | a file that you collect | `junos`, `juniper` | 11 | 0 | 11 |
| [Kubernetes](#kubernetes) | `kubernetes` | HTTPS | `kubernetes`, `k8s`, `k3s`, `rke2`, `rancher`, `openshift`, `okd`, `eks`, `aks`, `gke` | 17 | 17 | 0 |
| [KVM with libvirt](#libvirt) | `libvirt` | SSH | `libvirt`, `kvm` | 5 | 5 | 0 |
| [LDAP directory](#ldap) | `ldap` | LDAP | `ldap`, `openldap`, `389ds`, `oud`, `freeipa` | 10 | 10 | 0 |
| [Linux](#linux) | `linux` | SSH | `linux`, `rhel`, `sles`, `ubuntu`, `debian` | 14 | 14 | 0 |
| [Management controller (Redfish)](#redfish) | `redfish` | HTTPS | `redfish`, `bmc`, `idrac`, `ilo`, `openbmc` | 13 | 0 | 13 |
| [MySQL and MariaDB](#mysql) | `mysql` | SSH | `mysql`, `mariadb` | 13 | 13 | 0 |
| [NetApp ONTAP](#ontap) | `ontap` | HTTPS | `ontap`, `netapp-ontap`, `fsx-ontap` | 9 | 0 | 9 |
| [Nmap on open ports](#nmap) | `nmap` | a program of others, on open ports | every target | 2 | 1 | 1 |
| [Open ports, asked without a login](#services) | `services` | open ports, no login | every target | 58 | 32 | 26 |
| [Open shares, folders, buckets and databases, looked into](#places) | `places` | open places, no login | every target | 2 | 2 | 0 |
| [Palo Alto Networks PAN-OS](#panos) | `panos` | a file that you collect | `panos`, `palo-alto` | 11 | 0 | 11 |
| [PostgreSQL](#postgresql) | `postgresql` | SSH | `postgresql` | 14 | 14 | 0 |
| [Proxmox Backup Server](#proxmox_backup) | `proxmox_backup` | HTTPS | `proxmox-backup`, `pbs` | 14 | 0 | 14 |
| [Proxmox VE](#proxmox) | `proxmox` | HTTPS | `proxmox`, `proxmox-ve`, `pve` | 9 | 0 | 9 |
| [Pure Storage FlashArray](#flasharray) | `flasharray` | HTTPS | `flasharray`, `pure-flasharray` | 11 | 0 | 11 |
| [Pure Storage FlashBlade](#flashblade) | `flashblade` | HTTPS | `flashblade`, `pure-flashblade` | 12 | 0 | 12 |
| [Slurm](#slurm) | `slurm` | SSH | `slurm` | 12 | 12 | 0 |
| [ssh-audit on SSH ports](#sshaudit) | `sshaudit` | a program of others, on open ports | every target | 1 | 1 | 0 |
| [testssl.sh on ports with TLS](#testssl) | `testssl` | a program of others, on open ports | every target | 5 | 5 | 0 |
| [Veeam Backup & Replication](#veeam) | `veeam` | HTTPS | `veeam`, `veeam-backup` | 12 | 0 | 12 |
| [VMware vCenter](#vcenter) | `vcenter` | HTTPS | `vcenter`, `vsphere` | 8 | 0 | 8 |
| [Windows](#windows) | `windows` | a file that you collect | `windows` | 31 | 0 | 31 |

## Set `chipdesign`: Shared engineering computers

Folders that a project shares, the umask of everybody, and servers for Subversion, Git and Perforce P4. See README.md in this folder for process kits. Off until you switch it on: `usvaf admin sets --on chipdesign`.

| Product | Name | Asked by | Class of the target | Checks | Real | Example |
|---|---|---|---|---|---|---|
| [Git server without accounts (git daemon)](#gitdaemon) | `gitdaemon` | SSH | `git-server` | 3 | 3 | 0 |
| [Perforce P4 server](#perforce) | `perforce` | SSH | `p4-server` | 4 | 0 | 4 |
| [Shared project folders](#projects) | `projects` | SSH | `engineering` | 5 | 5 | 0 |
| [Subversion server (svnserve)](#subversion) | `subversion` | SSH | `subversion-server` | 3 | 3 | 0 |

## Set `licenses`: Licence servers (FlexNet and RLM)

What the start line, the licence file and the options file show over SSH. Nothing is ever sent to a licence port. Off until you switch it on: `usvaf admin sets --on licenses`.

| Product | Name | Asked by | Class of the target | Checks | Real | Example |
|---|---|---|---|---|---|---|
| [FlexNet licence server](#flexnet) | `flexnet` | SSH | `license-server` | 8 | 0 | 8 |
| [RLM licence server](#rlm) | `rlm` | SSH | `license-server` | 6 | 0 | 6 |

## Accounts and limits

### active_directory

Active Directory.

- Account: An ordinary user of the domain, in no group but Domain Users. Give its name as NAME@DOMAIN. It needs no other right.
- Real: Samba 4.19.5 as domain controller
- Example: Samba 4.19.5 as domain controller without the schema of LAPS; Samba 4.19.5 as domain controller with a trust put in by hand; Samba 4.19.5 as domain controller with certificate templates put in by hand
- Limits and hints: One domain controller answers for one domain. Ask one of each domain in the forest. What LDAP does not show, and what is therefore not judged here: settings in the registry of a certificate authority (EDITF_ATTRIBUTESUBJECTALTNAME2) and its web pages for requests, local groups of computers, files in SYSVOL, password rules for single groups (only administrators see them), the audit list of an entry, who may read the password of a group managed service account today (who may change that list is judged). A refusal for a group is not subtracted from a permission for another one, so the list of who may change something is rather too long.

### arista_eos

Arista EOS.

- Account: none: this program does not sign in there
- Example: configurations in the form of the public samples of Batfish and netutils
- Limits and hints: Save the configuration with `terminal length 0` and `show running-config` in a session that is logged to a file. Everything from the first line down to `end` has to be there.

### aws

AWS account.

- Account: Make an IAM user or a role for the scan with this policy and nothing else. It lists, and it reads settings. It opens no object, no parameter, no secret and no user data. Give the key to `usvaf credential add` and delete it after the scan. { "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Resource": "*", "Action": [ "backup:ListBackupVaults", "backup:ListProtectedResources", "cloudtrail:DescribeTrails", "cloudtrail:GetEventSelectors", "cloudtrail:GetTrailStatus", "ec2:DescribeImages", "ec2:DescribeInstances", "ec2:DescribeManagedPrefixLists", "ec2:DescribeNetworkInterfaces", "ec2:DescribeRegions", "ec2:DescribeSecurityGroups", "ec2:DescribeSnapshots", "ec2:GetEbsEncryptionByDefault", "ec2:GetManagedPrefixListEntries", "ec2:GetSnapshotBlockPublicAccessState", "eks:DescribeCluster", "eks:ListClusters", "elasticfilesystem:DescribeFileSystemPolicy", "elasticfilesystem:DescribeFileSystems", "elasticfilesystem:DescribeMountTargets", "fsx:DescribeFileSystems", "fsx:DescribeStorageVirtualMachines", "fsx:DescribeVolumes", "guardduty:GetDetector", "guardduty:ListDetectors", "iam:GetAccessKeyLastUsed", "iam:GetAccountAuthorizationDetails", "iam:GetAccountSummary", "iam:GetLoginProfile", "iam:ListAccessKeys", "iam:ListMFADevices", "iam:ListUsers", "kms:GetKeyPolicy", "kms:ListKeys", "lambda:ListFunctionUrlConfigs", "logs:DescribeLogGroups", "rds:DescribeDBClusterSnapshotAttributes", "rds:DescribeDBClusterSnapshots", "rds:DescribeDBInstances", "rds:DescribeDBSnapshotAttributes", "rds:DescribeDBSnapshots", "s3:GetAccountPublicAccessBlock", "s3:GetBucketAcl", "s3:GetBucketPolicy", "s3:GetBucketPolicyStatus", "s3:GetBucketPublicAccessBlock", "s3:GetEncryptionConfiguration", "s3:ListAllMyBuckets", "sts:GetCallerIdentity" ] }] }
- Example: the maker's service description (botocore 1.45.8) and the simulator moto 5.2.7
- Limits and hints: One target is one account: `classes: [aws-account]`, `at: iam.amazonaws.com`. A question is `service@region Operation {parameters}`. All regions that are switched on come from `regions`, and every regional list is asked once for each. A region that refuses is a gap: a fault found elsewhere still counts, but nothing passes. A service that the maker does not offer in a region counts as empty there. Three things are left out on purpose, because the answer would show secrets: the list of Lambda functions (it holds their environment variables), user data of instances, and parameters.

### cisco_ios

Cisco IOS and IOS XE.

- Account: none: this program does not sign in there
- Example: configurations in the form of the public samples of Batfish and netutils
- Limits and hints: Save the configuration with `terminal length 0` and `show running-config` in a session that is logged to a file, from an account with privilege 15. Everything from the first line down to `end` has to be there. Copies that a tool such as Oxidized or RANCID keeps are fine when nothing was taken out of them.

### cisco_nxos

Cisco NX-OS.

- Account: none: this program does not sign in there
- Example: configurations in the form of the public samples of Batfish and netutils
- Limits and hints: Save the configuration with `terminal length 0` and `show running-config` in a session that is logged to a file. Every line has to be there.

### cloudstack

Apache CloudStack.

- Account: a user in an account of its own in the domain ROOT, with a role that you make for it: type Admin, first a rule that allows list*, last a rule that denies *. The built-in role Read-Only Admin also allows get*, and with it getUserKeys, so do not take that one. Then make API keys for the user, and store them as access_key and secret_key. The clocks of this computer and of the management server may differ by less than ten minutes, because every request is good for ten minutes only.
- Example: the source of CloudStack 4.22.2
- Limits and hints: none are written down. That does not mean that there are none

### flasharray

Pure Storage FlashArray.

- Account: An API token of a user with the role `readonly`.
- Example: the maker's API description 2.60
- Limits and hints: none are written down. That does not mean that there are none

### flashblade

Pure Storage FlashBlade.

- Account: An API token of a user whose only right is to read (role `readonly`, or the access policy that only views).
- Example: the maker's API description 2.31
- Limits and hints: none are written down. That does not mean that there are none

### fortios

Fortinet FortiGate.

- Account: none: this program does not sign in there
- Example: configurations in the form of the public samples of Batfish and netutils
- Limits and hints: Save the configuration with Backup, scope Global, without a password for the file, from an account with the profile super_admin. Everything from the first line `#config-version=` on has to be there.

### junos

Juniper Junos.

- Account: none: this program does not sign in there
- Example: configurations in the form of the public samples of Batfish, netutils and ciscoconfparse2
- Limits and hints: Save the configuration with `show configuration \| no-more`, or `show configuration \| display set \| no-more`, from an account of the class super-user. Other classes see the secrets hidden, and sometimes less than everything.

### kubernetes

Kubernetes.

- Account: A service account with the role below. It can read neither Secrets nor ConfigMaps, and it can change nothing. Do not use the role `view` or `cluster-reader` instead: they show less of what is needed and more of what is not. Apply this once as an administrator: apiVersion: v1 kind: Namespace metadata: {name: usvaf, labels: {pod-security.kubernetes.io/enforce: restricted}} --- apiVersion: v1 kind: ServiceAccount metadata: {name: usvaf, namespace: usvaf} automountServiceAccountToken: false --- apiVersion: rbac.authorization.k8s.io/v1 kind: ClusterRole metadata: {name: usvaf-read} rules: - {apiGroups: [""], resources: [nodes, namespaces, pods, persistentvolumes, serviceaccounts, services], verbs: [list]} - {apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles, clusterrolebindings, roles, rolebindings], verbs: [list]} - {apiGroups: [networking.k8s.io], resources: [networkpolicies], verbs: [list]} - {apiGroups: [admissionregistration.k8s.io], resources: [validatingwebhookconfigurations, mutatingwebhookconfigurations], verbs: [list]} --- apiVersion: rbac.authorization.k8s.io/v1 kind: ClusterRoleBinding metadata: {name: usvaf-read} roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: usvaf-read} subjects: [{kind: ServiceAccount, name: usvaf, namespace: usvaf}] Then make a token for one day: kubectl create token usvaf -n usvaf --duration=24h The list of pods holds the plain settings of the programs in it. Passwords that somebody wrote there pass through the memory of this program. They are dropped by the reader and never written down.
- Real: Kubernetes 1.38.0
- Limits and hints: none are written down. That does not mean that there are none

### ldap

LDAP directory.

- Account: An ordinary account of the directory that may read entries. It needs no other right, and none to read userPassword.
- Real: OpenLDAP 2.6.10
- Limits and hints: none are written down. That does not mean that there are none

### libvirt

KVM with libvirt.

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else
- Real: libvirt 10.0.0 on Ubuntu 24.04; libvirt 10.0.0 on Ubuntu 24.04, where the answer was none and dac
- Limits and hints: none are written down. That does not mean that there are none

### linux

Linux.

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else
- Real: Ubuntu 24.04; OpenSSH 9.6; sudo 1.9.15; nfs-utils 2.6.4
- Limits and hints: none are written down. That does not mean that there are none

### lsf

IBM Spectrum LSF.

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else. The commands lsid, badmin, bqueues, bhosts, bugroup and bmgroup have to be found in /usr/bin (links are enough) and lsf.conf in /etc, because the profile of LSF is not read
- Example: IBM's documents for LSF 10.1
- Limits and hints: none are written down. That does not mean that there are none

### mysql

MySQL and MariaDB.

- Account: a database account of the same name as the account on the server. It signs in through the socket without a password, reads settings and the lists of accounts, and nothing of your data. As root in the database, with your account's name in place of usvaf@localhost: In MySQL: INSTALL PLUGIN auth_socket SONAME 'auth_socket.so'; CREATE USER usvaf@localhost IDENTIFIED WITH auth_socket WITH MAX_USER_CONNECTIONS 3; CREATE DATABASE usvaf; CREATE VIEW usvaf.passwords AS SELECT User AS user, Host AS host, CASE WHEN plugin = 'auth_socket' THEN 'socket' WHEN plugin NOT IN ('caching_sha2_password', 'sha256_password', 'mysql_native_password') THEN 'elsewhere' WHEN COALESCE(authentication_string, '') = '' THEN 'none' ELSE 'set' END AS kind, account_locked AS locked FROM mysql.user; GRANT SELECT (User, Host, plugin, Select_priv, Insert_priv, Update_priv, File_priv, Super_priv, Create_user_priv) ON mysql.user TO usvaf@localhost; GRANT SELECT ON mysql.global_grants TO usvaf@localhost; GRANT SELECT ON mysql.role_edges TO usvaf@localhost; GRANT SELECT ON mysql.component TO usvaf@localhost; In MariaDB: CREATE USER usvaf@localhost IDENTIFIED VIA unix_socket WITH MAX_USER_CONNECTIONS 3; CREATE DATABASE usvaf; CREATE VIEW usvaf.passwords AS SELECT User AS user, Host AS host, CASE WHEN JSON_VALUE(Priv, '$.is_role') THEN 'role' WHEN JSON_VALUE(Priv, '$.plugin') = 'unix_socket' THEN 'socket' WHEN COALESCE(JSON_VALUE(Priv, '$.plugin'), '') NOT IN ('', 'mysql_native_password', 'mysql_old_password', 'ed25519', 'parsec') THEN 'elsewhere' WHEN COALESCE(JSON_VALUE(Priv, '$.authentication_string'), '') = '' THEN 'none' ELSE 'set' END AS kind, IF(JSON_VALUE(Priv, '$.account_locked'), 'Y', 'N') AS locked FROM mysql.global_priv; GRANT SELECT (User, Host, plugin, is_role, Select_priv, Insert_priv, Update_priv, File_priv, Super_priv, Create_user_priv) ON mysql.user TO usvaf@localhost; GRANT SELECT ON mysql.roles_mapping TO usvaf@localhost; In both: GRANT SELECT ON usvaf.passwords TO usvaf@localhost; GRANT SELECT ON mysql.db TO usvaf@localhost; The view says how a password is stored, never the password or its hash. The database keeps the name usvaf whatever the account is called. No sudo rule is needed. Where MariaDB brings only the program mariadb, install the package with the old names (mariadb-client-compat).
- Real: MySQL 8.4 and 9.7, MariaDB 10.11
- Limits and hints: Rights on single tables and columns are not read. A second server on the same computer, with a socket of its own, is not seen. A password is told apart from none only for the plug-ins named in the view.

### nmap

Nmap on open ports.

- Account: none
- Real: Nmap 7.94 and OpenSSL 3.0
- Example: Nmap 7.94 and the example in its manual
- Limits and hints: none are written down. That does not mean that there are none

### ontap

NetApp ONTAP.

- Account: An account of the cluster with the built-in role `readonly` for the application http, best with a certificate. On FSx, fsxadmin-readonly.
- Example: the maker's API description 9.19.1
- Limits and hints: none are written down. That does not mean that there are none

### packages

Installed packages.

- Account: an ordinary account, nothing here needs more
- Real: Trivy 0.77.0 with real package lists of Ubuntu 24.04, Debian 12, Rocky 9, AlmaLinux 9 and openSUSE Leap 15.5; Ubuntu 24.04; Trivy 0.77.0 with Ubuntu 18.04 and 24.04
- Example: package lists of Ubuntu 24.04 and Rocky 9 with added kernels; the files of Rocky 9 and openSUSE Leap 15.6
- Limits and hints: none are written down. That does not mean that there are none

### panos

Palo Alto Networks PAN-OS.

- Account: none: this program does not sign in there
- Example: a configuration in the form of the public samples of the maker (iron-skillet)
- Limits and hints: Export it with Device, Setup, Operations, `Export named configuration snapshot`, running-config.xml. For a firewall that Panorama leads, `show config merged` in the XML form holds the settings of both.

### passwords

First passwords that makers published.

- Account: none
- Real: OpenSSH 9.6 (as a stand-in for devices), Net-SNMP 5.9.4, MinIO 2025-10-15, Tomcat 10.1.63, RabbitMQ 3.12.1
- Limits and hints: It tries 2 passwords for an account and 5 for a system in 24 hours at most, and one account name 2 times in an hour on all systems together. The list is in usvaf/passwords/published.yaml, each entry with the page of its maker. A product that is not in it is left out, and that is no pass.

### places

Open shares, folders, buckets and databases, looked into.

- Account: none
- Real: Python's web server 3.13, vsftpd 3.0.5, NFS-Ganesha 4.3, Samba 4.19, rsync 3.2, MinIO, OpenSearch 3.10, MongoDB 9.0, Redis 7, etcd 3.7, a Docker registry 2.8; vsftpd 3.0.5, NFS-Ganesha 4.3, Samba 4.19, rsync 3.2, MinIO, MongoDB 9.0
- Limits and hints: none are written down. That does not mean that there are none

### postgresql

PostgreSQL.

- Account: a database role of the same name as the account on the server, which may read settings and nothing of your data. As the user postgres, in the database postgres of every server (psql -p PORT), with your account's name in place of usvaf: CREATE ROLE usvaf LOGIN CONNECTION LIMIT 3; ALTER ROLE usvaf SET default_transaction_read_only = on; GRANT pg_read_all_settings TO usvaf; GRANT SELECT ON pg_hba_file_rules TO usvaf; GRANT EXECUTE ON FUNCTION pg_hba_file_rules() TO usvaf; CREATE SCHEMA usvaf; CREATE VIEW usvaf.passwords AS SELECT rolname AS name, CASE WHEN rolpassword IS NULL THEN 'none' WHEN left(rolpassword, 3) = 'md5' THEN 'md5' WHEN left(rolpassword, 14) = 'SCRAM-SHA-256$' THEN 'scram-sha-256' ELSE 'other' END AS kind FROM pg_authid; GRANT USAGE ON SCHEMA usvaf TO usvaf; GRANT SELECT ON usvaf.passwords TO usvaf; Then this line at the top of pg_hba.conf, and a reload: local all usvaf peer The view says how a password is stored, never the password or its hash. The schema keeps the name usvaf whatever the account is called. No sudo rule is needed. Do not use pg_monitor in its place: it also shows the running statements of other people, and those can hold data.
- Real: PostgreSQL 14, 16 and 18
- Limits and hints: pg_hba_file_rules shows the file as it is now. A change that was not loaded yet looks as if it held already. A server whose socket lies in another folder than /var/run/postgresql is not seen.

### proxmox

Proxmox VE.

- Account: A user with the role PVEAuditor on the path / and an API token of this user with the same role. Store it as a header with the name Authorization and the value PVEAPIToken=USER@REALM!NAME=SECRET.
- Example: the maker's source of Proxmox VE 9.3; the maker's table of versions
- Limits and hints: none are written down. That does not mean that there are none

### proxmox_backup

Proxmox Backup Server.

- Account: A user with an API token. Both get the role Audit on /, RemoteAudit on /remote and TapeAudit on /tape. Store it as a header with the name Authorization and the value PBSAPIToken=USER@REALM!NAME:SECRET.
- Example: the maker's source of Proxmox Backup Server and its current handbook
- Limits and hints: none are written down. That does not mean that there are none

### redfish

Management controller (Redfish).

- Account: a local account of the controller with the role Read Only. Some makers show the list of accounts only to a role that may change users; then the report says so, and nothing is judged as fine. Basic sign-in has to be allowed, as the standard asks for.
- Example: DMTF's mock-up public-rackmount1 and the source of OpenBMC
- Limits and hints: none are written down. That does not mean that there are none

### services

Open ports, asked without a login.

- Account: none
- Real: Redis 7.0.15; PostgreSQL 16; MongoDB 9.0.9; Docker 29.10; etcd 3.7.5 and 3.4.30; docker-registry 2.8.2; Python 3.12 http.server, Java 21 jwebserver; PHP 8.3; Python 3.12 http.server; OpenLDAP 2.6; Samba 4.19.5; NFS-Ganesha 4.3; rsync 3.2.8; vsftpd 3.0.5; OpenSSH 9.6; TigerVNC 1.13; Xvfb 21.1; Node 22; OpenJDK 21; Net-SNMP 5.9.4; OpenSSL 3.0
- Example: a stand-in from the published protocol
- Limits and hints: none are written down. That does not mean that there are none

### slurm

Slurm.

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else. Where slurmdbd hides people from each other (PrivateData) it has to be an Operator of the accounting, or part of the answer stays open. scontrol and sacctmgr have to be found in /usr/bin; links are enough
- Real: Slurm 25.11.8; Slurm 25.11.8 and munge 0.5.15; Slurm 23.11.4
- Limits and hints: none are written down. That does not mean that there are none

### sshaudit

ssh-audit on SSH ports.

- Account: none
- Real: ssh-audit 3.9.0 and OpenSSH 9.6
- Limits and hints: none are written down. That does not mean that there are none

### testssl

testssl.sh on ports with TLS.

- Account: none
- Real: testssl.sh 3.2.5 and OpenSSL 3.0; testssl.sh 3.2.5 and OpenSSL 3.0 with a DH number of 1024 bits
- Limits and hints: none are written down. That does not mean that there are none

### vcenter

VMware vCenter.

- Account: An account with the role Read-only on the root folder, propagated to the children. For the checks of the appliance itself it also has to be in the group SystemConfiguration.ReadOnly.
- Example: the maker's API description 8.0.3 and types from govmomi 0.56; vcsim 0.56 of govmomi; the maker's API description 8.0.3; the maker's API description 8.0.3 and the dates on endoflife.date
- Limits and hints: none are written down. That does not mean that there are none

### veeam

Veeam Backup & Replication.

- Account: An account of the backup server with the role Backup Viewer, marked as service account because the interface cannot answer a second factor. When the server refuses it the list of users, those checks stay not proved.
- Example: the fields of the maker's API description as the package veeam-br 1.2.0 carries them
- Limits and hints: none are written down. That does not mean that there are none

### windows

Windows.

- Account: None. The administrator of the computer runs scripts/windows-evidence.ps1 and sends back the file.
- Example: a script run on Linux with stand-ins and Microsoft's documents
- Limits and hints: Important folders are named as SERVER:/D:/folder. They have to be given to the script too, after -Folder.

### gitdaemon

Git server without accounts (git daemon).

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else
- Real: git 2.43.0 on Ubuntu 24.04
- Limits and hints: none are written down. That does not mean that there are none

### perforce

Perforce P4 server.

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else
- Example: the maker's description of the release line; ls of Ubuntu 24.04; the maker's description of the start line
- Limits and hints: Who may read which depot stands in the protections of P4 itself and was not read. Ask its administrator for `p4 protects -a` and `p4 configure show`.

### projects

Shared project folders.

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else
- Real: Ubuntu 24.04; acl 2.3.2 on Ubuntu 24.04
- Limits and hints: none are written down. That does not mean that there are none

### subversion

Subversion server (svnserve).

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else
- Real: Subversion 1.14.3
- Limits and hints: none are written down. That does not mean that there are none

### flexnet

FlexNet licence server.

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else
- Example: the maker's description of the start line; ss of iproute2 6.1 and an invented lmadmin; ls of Ubuntu 24.04; the maker's description of both files; the maker's description of the licence file
- Limits and hints: none are written down. That does not mean that there are none

### rlm

RLM licence server.

- Account: an ordinary account whose key may run the lines marked `root` through sudo, and nothing else
- Example: the maker's description of the start line; ss of iproute2 6.1 and an invented rlm; ls of Ubuntu 24.04
- Limits and hints: Up to release 15 the file rlm.opt beside the program can take away the right to stop the server. It is not read here, so look there before you act.
