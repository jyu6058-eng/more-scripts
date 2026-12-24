# Problem categories on FreeBSD 14: a checklist for the second look

Use this after `ccp-freebsd.sh` and `playbook/freebsd.md`, line by line. **(S)** = the script looks for it, so check only that its finding was dealt with.
**(H)** = by hand: the script does not find it or cannot decide it. *Risk* says when the fix can cost a penalty.

Commands can be copied as they are; NAME, GROUP, FILE stand for the real thing. Work as root. Rule for every line: look first, compare with the README, copy the file, change it,
then **check the effect, not the file**. FreeBSD keeps the original `/etc` in `/var/db/etcupdate/current/etc`: comparing with it finds most planted changes.

## 1. Users and groups
- **(S) UID 0 for a second name**
  - find: `awk -F: '$3==0' /etc/passwd` (`root` and `toor` are normal, `toor` has no password)
  - fix: not in the README: `pw userdel NAME`; in the README: an ordinary number, `pw groupadd NAME; pw usermod NAME -u 1050 -g NAME -d /home/NAME -m`, admins then `pw groupmod wheel -m NAME`
  - check: `id NAME`
  - risk: an authorized person must keep the account
- **(S) Members of `wheel` and `operator`, also through the primary group**
  - find: `pw groupshow wheel`, `pw groupshow operator`, `awk -F: '$4==0 || $4==5' /etc/passwd`
  - fix: `pw groupmod wheel -d NAME`; as primary group: `pw groupadd NAME`, then `pw usermod NAME -g NAME`
  - check: `id NAME`
  - risk: an authorized admin must stay in `wheel`
- **(S) Accounts that should not exist, also with numbers below 1000**
  - find: `cut -d: -f1 /etc/passwd | sort > /tmp/now; cut -d: -f1 /var/db/etcupdate/current/etc/master.passwd | sort | comm -13 - /tmp/now`, then `pkg query -a '%U'` for the accounts of packages
  - fix: `pw userdel NAME` (without `-r`: the home may answer a forensics question)
  - check: `id NAME`
  - risk: an account that runs a program or a job (`ps -xU NAME`, `crontab -l -u NAME`, `/usr/local/etc/rc.d`)
- **(S) Authorized user cannot sign in: shell `nologin`, expired, locked, `/etc/login.access`**
  - find: `pw usershow NAME`, `grep -v '^#' /etc/login.access`
  - fix: `pw usermod NAME -s /bin/sh`, `pw usermod NAME -e 0`, `pw unlock NAME`, remove the line
  - check: `su -l NAME -c id`
  - risk: an account that only has mail or files
- **(S) Empty passwords and old password formats**
  - find: `awk -F: '$2=="" || $2 ~ /^\$1\$/ {print $1}' /etc/master.passwd`
  - fix: `passwd NAME`
  - check: same command
  - risk: tell the user the new password
- **(H) Groups the README asks for, with the right members**
  - find: README, `pw groupshow GROUP`
  - fix: `pw groupadd GROUP`, `pw groupmod GROUP -m NAME`
  - check: `pw groupshow GROUP`
  - risk: none
- **(H) People who changed jobs: the README takes a right away in one sentence**
  - find: README, every sentence with a name
  - fix: exactly what it says
  - check: `id NAME`
  - risk: more or less than it says

## 2. Passwords and sign-in
- **(S) Weak rules in the default login class: format, `passwordtime`, `umask`**
  - find: `sed -n '/^default:/,/[^\\]$/p' /etc/login.conf`
  - fix: `passwd_format=sha512`, `passwordtime=90d`, `umask=027`, then `cap_mkdb /etc/login.conf`
  - check: `su -l NAME -c umask`
  - risk: pages that a user or a job writes for the web server must stay readable
- **(H) Another login class with weak settings, given to a user**
  - find: `awk -F: '$5!="" {print $1, $5}' /etc/master.passwd`, `grep -nE '^[a-z]+:' /etc/login.conf`
  - fix: `pw usermod NAME -L default`, or correct the class and run `cap_mkdb /etc/login.conf`
  - check: `su -l NAME -c 'umask; echo $PATH'`
  - risk: `daemon` and `xuser` are normal
- **(S) Quality check of new passwords is off or too weak**
  - find: `grep passwdqc /etc/pam.d/passwd`
  - fix: `password requisite pam_passwdqc.so min=disabled,disabled,disabled,12,12 similar=deny retry=3 enforce=everyone` above `pam_unix`
  - check: `passwd` as a user refuses `abc123`
  - risk: none
- **(S) PAM lets somebody in: `pam_permit`, `pam_exec`, `sufficient`, `nullok`**
  - find: `diff -r /var/db/etcupdate/current/etc/pam.d /etc/pam.d`
  - fix: the original file back
  - check: a wrong password is refused, a right one works, in a second window
  - risk: never close the first window before the test
- **(H) A PAM module that does not belong to the system**
  - find: `ls -lt /usr/lib/pam_*.so* /usr/local/lib/pam_*.so* | head`, `pkg which FILE`, `freebsd-update IDS`
  - fix: take its line out of `/etc/pam.d` first, then remove the file
  - check: sign in
  - risk: modules of packages
- **(S) sudo and doas: `NOPASSWD`, `!authenticate`, `exempt_group`, `targetpw`, `nopass`**
  - find: `grep -rnE 'NOPASSWD|exempt_group|targetpw|authenticate' /usr/local/etc/sudoers /usr/local/etc/sudoers.d`, `cat /usr/local/etc/doas.conf`
  - fix: `visudo -f FILE`
  - check: `visudo -c`, `su -l NAME -c 'sudo -k; sudo -n id'` is refused
  - risk: a rule for one program that a job of the server runs
- **(S) Root through `mac_do` (command `mdo`)**
  - find: `sysctl security.mac.do.rules`, `kldstat | grep mac_do`
  - fix: take it out of `/etc/sysctl.conf`, `/boot/loader.conf` and `kld_list`, then reboot
  - check: `su -l NAME -c 'mdo id'` is refused
  - risk: none

## 3. System settings
- **(S) Kernel settings**
  - find: `cat /etc/sysctl.conf /etc/sysctl.conf.local`, `sysctl security.bsd`
  - fix: `sysctl NAME=VALUE` and the same line in `/etc/sysctl.conf`
  - check: `sysctl NAME`
  - risk: `net.inet.ip.forwarding=0` cuts off jails, a VPN or a router
- **(S) Single-user mode without a password, DTrace that may write**
  - find: `grep '^console' /etc/ttys`, `grep dtrace /boot/loader.conf`
  - fix: `insecure` in the line of `console`; `security.bsd.allow_destructive_dtrace="0"`
  - check: same command
  - risk: root needs a password that you know
- **(H) `kern_securelevel`**
  - find: `sysctl kern.securelevel`
  - fix: only if the README wants it: `sysrc kern_securelevel_enable=YES kern_securelevel=1`, as the very last step
  - check: after a reboot
  - risk: afterwards protected files and kernel modules cannot be changed
- **(S) Forwarding (`gateway_enable`)**
  - find: `sysctl net.inet.ip.forwarding`, `grep -rs gateway /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d /usr/local/etc/rc.conf.d`
  - fix: `sysrc gateway_enable=NO`, `sysctl net.inet.ip.forwarding=0`
  - check: `sysctl net.inet.ip.forwarding`
  - risk: router, VPN, jails behind NAT
- **(S) The clock**
  - find: `service ntpd status`, `grep -v '^#' /etc/ntp.conf`
  - fix: `sysrc ntpd_enable=YES ntpd_sync_on_start=YES`, `service ntpd start`; foreign servers out of `/etc/ntp.conf`
  - check: `ntpq -p`
  - risk: a time server that the README names

## 4. Network and firewall
- **(S) No firewall, or one that lets everything in**
  - find: `pfctl -s info | head -1`, `pfctl -s rules`, `ipfw list`
  - fix: the script's question, or `block in all`, `pass out all`, `pass in proto tcp to port PORT` for each critical service
  - check: `nc -zv ADDRESS PORT` from another computer or jail
  - risk: a needed port that is closed; `rdr` and `nat` lines for jails must stay
- **(S) pf reads another file, or is off after a reboot**
  - find: `sysrc pf_enable pf_rules`, `cat /etc/rc.conf.d/pf`
  - fix: `sysrc pf_enable=YES`, rules in the file that `pf_rules` names
  - check: reboot, `pfctl -s info`
  - risk: none
- **(S) Lines in `/etc/hosts`**
  - find: `diff /var/db/etcupdate/current/etc/hosts /etc/hosts`
  - fix: comment out what leads known names (updates, banks) somewhere else
  - check: `getent hosts NAME`
  - risk: names that a program of this server needs
- **(H) DNS servers and routes**
  - find: `cat /etc/resolv.conf`, `sysrc defaultrouter static_routes`, `grep -v '^#' /etc/resolvconf.conf`
  - fix: the servers the README names, otherwise those of the network
  - check: `host freebsd.org`
  - risk: no network, no updates
- **(S) Services that nobody needs**
  - find: `service -e`, `sockstat -46l`, `grep -v '^#' /etc/inetd.conf`
  - fix: `service NAME onestop`, `sysrc NAME_enable=NO`
  - check: `sockstat -46l`
  - risk: every critical service, and what it needs (a database behind a web site)
- **(H) `blacklistd` against guessing of passwords**
  - find: `service blacklistd enabled && echo on || echo off`
  - fix: `sysrc blacklistd_enable=YES`, `UseBlacklist yes` in `sshd_config`, `anchor "blacklistd/*" in` in the rules of pf
  - check: `blacklistctl dump -a` after wrong sign-ins
  - risk: you can lock yourself out

## 5. Critical services
See `services.md` too. On FreeBSD the settings are in `/usr/local/etc`, the logs in `/var/log`.
- **(S) SSH, also through `sshd_flags`**
  - find: `sshd -T`, `ps axww | grep '[s]shd'`, `grep -rs sshd_flags /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d /usr/local/etc/rc.conf.d`
  - fix: `PermitRootLogin no`, `PermitEmptyPasswords no`, `MaxAuthTries 4`; unsafe flags out
  - check: `sshd -T`, a new sign-in as an admin before the old window is closed
  - risk: `PasswordAuthentication no` when somebody has no key
- **(H) A second SSH server from a package**
  - find: `pkg info -x openssh`, `sockstat -46l | grep sshd`
  - fix: the same settings in `/usr/local/etc/ssh/sshd_config`, or remove it if nobody needs it
  - check: `sockstat -46l | grep sshd`
  - risk: it may be the critical one
- **(S) Apache and Nginx: folder lists, version, TRACE**
  - find: `apachectl -t -D DUMP_INCLUDES`, `nginx -T`, `printf 'HEAD / HTTP/1.0\r\n\r\n' | nc -w 3 localhost 80` (FreeBSD has no `curl` of its own)
  - fix: `Options -Indexes`, `ServerTokens Prod`, `TraceEnable Off`; `autoindex off`, `server_tokens off`
  - check: `printf 'HEAD / HTTP/1.0\r\n\r\n' | nc -w 3 localhost 80` (FreeBSD has no `curl` of its own), the page still works
  - risk: a listing that the README wants
- **(H) Web server and PHP: who may write, dangerous functions**
  - find: `find /usr/local/www -user www -type d | head`, `grep -n disable_functions /usr/local/etc/php.ini`
  - fix: files belong to root, only upload folders to `www`; `disable_functions = exec,system,shell_exec,passthru,popen,proc_open`
  - check: open the site, sign in, upload something
  - risk: applications that write settings or use these functions
- **(S) FTP: anonymous access**
  - find: `id ftp`, `grep -v '^#' /usr/local/etc/vsftpd.conf`
  - fix: `anonymous_enable=NO`, or `pw userdel ftp` for FreeBSD's own ftpd
  - check: `ftp -a localhost` is refused
  - risk: the README may want it
- **(S) Samba: guests and old protocols**
  - find: `testparm -s`
  - fix: `guest ok = no`, `server min protocol = SMB2`, `map to guest = never`
  - check: `smbclient -N -L localhost`
  - risk: a public share in the README
- **(H) MySQL, MariaDB, PostgreSQL: accounts without a password, open to the network**
  - find: `mysql -e "select user,host,authentication_string,plugin from mysql.user"`, `grep -vE '^#|^$' /var/db/postgres/data*/pg_hba.conf`
  - fix: a password, remove anonymous users, `bind-address = 127.0.0.1`; `scram-sha-256` instead of `trust`
  - check: the application still works
  - risk: programs that sign in with the old password
- **(H) Jails: weak users and services inside**
  - find: `jls`, `cat /etc/jail.conf`, `jexec NAME cat /etc/passwd`, `jexec NAME sockstat -4l`
  - fix: like the main system, with `jexec NAME COMMAND`
  - check: the service of the jail from another computer
  - risk: `service jail restart` stops all of them
- **(S) Shares: NFS and ZFS**
  - find: `cat /etc/exports`, `zfs get -s local sharenfs`, `showmount -e localhost`
  - fix: no `-maproot=root`, only the networks that need it
  - check: `showmount -e localhost`
  - risk: critical file server
- **(H) SNMP with the community `public`**
  - find: `grep -n community /etc/snmpd.config /usr/local/etc/snmp/snmpd.conf`
  - fix: another name, or switch the service off
  - check: `sockstat -4l | grep :161`
  - risk: monitoring that the README names

## 6. Malware and persistence
- **(S) Programs that listen and belong to no package**
  - find: `sockstat -46l`, `procstat -b PID`, `pkg which FILE`
  - fix: first what starts it (cron, `rc.d`), then the process, then a copy and the file
  - check: reboot, `sockstat -46l`
  - risk: programs of the server itself: look for the name in the README and in `/usr/local/etc/rc.d`
- **(H) Processes that do not listen**
  - find: `procstat -ab | awk '{print $4}' | sort -u`, `ps axwwd`
  - fix: as above
  - check: after a reboot
  - risk: as above
- **(S) Jobs: cron, at, periodic**
  - find: `cat /etc/crontab /etc/cron.d/* /var/cron/tabs/*`, `at -l`, `ls /etc/periodic/* /usr/local/etc/periodic/*`, `cat /etc/periodic.conf`
  - fix: comment out the line
  - check: `crontab -l -u NAME`
  - risk: jobs that the README names (backup, status page)
- **(S) Start scripts and `rc.conf` values that start something else**
  - find: `for f in /usr/local/etc/rc.d/*; do pkg which -q $f >/dev/null || echo $f; done`, `grep -rhsE '_(program|prepend|setup|env_file)=|local_startup' /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d /usr/local/etc/rc.conf.d`
  - fix: remove the line or the script
  - check: `service -r` shows no foreign path
  - risk: programs of the server itself
- **(S) Files added below `/etc` that run a command: `syslog.d`, `newsyslog.conf.d`, `devd`, `devfs.rules`, `mail/mailer.conf`**
  - find: `diff -rq /var/db/etcupdate/current/etc /etc`
  - fix: remove the file, or put the original back
  - check: the same command
  - risk: files of a service that the README wants
- **(S) Programs that run whenever `pkg` or Apache is used**
  - find: `for f in /usr/local/share/pkg/triggers/* /usr/local/etc/apache24/envvars.d/*; do [ -f "$f" ] || continue; pkg which -q $f >/dev/null || echo $f; done`
  - fix: remove the file
  - check: `pkg info`, `apachectl -t`
  - risk: none
- **(S) Libraries replaced: `/etc/libmap.conf`, `/usr/local/etc/libmap.d`**
  - find: `cat /etc/libmap.conf /usr/local/etc/libmap.d/*`
  - fix: remove the line
  - check: `ldd /usr/bin/su`
  - risk: files of graphics drivers (`pkg which`)
- **(S) Kernel modules and the boot loader**
  - find: `kldstat`, `grep -rs kld_list /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d /usr/local/etc/rc.conf.d`, `cat /boot/loader.conf`
  - fix: take it out of the settings, then reboot
  - check: `kldstat`
  - risk: modules of drivers and of packages (`pkg which`)
- **(S) SSH keys**
  - find: `cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys`, `sshd -T | grep -i authorizedkeys`
  - fix: only the foreign key
  - check: `ssh-keygen -lf FILE`
  - risk: the README may say that somebody signs in with a key
- **(S) SUID programs**
  - find: `find -x / -perm -4000 -type f`
  - fix: `chmod u-s FILE`
  - check: `ls -l FILE`
  - risk: `su`, `passwd`, `sudo` need it
- **(S) Protected files that cannot be changed**
  - find: `find -x / -flags +schg -o -flags +uchg -o -flags +sappnd -o -flags +uappnd` (about 17 in `/lib`, `/usr/bin`, `/sbin/init`, `/var/empty` are normal)
  - fix: `chflags noschg,nouchg,nosappnd,nouappnd FILE`
  - check: `ls -lo FILE`
  - risk: does not work with `kern.securelevel` above 0
- **(S) Access lists that `ls -l` shows only as a plus sign**
  - find: `find -x /etc /root /home -acl`, `getfacl FILE`
  - fix: `setfacl -b FILE`
  - check: `getfacl FILE`
  - risk: shared folders that need them
- **(H) Aliases and settings of the shell: `/root/.cshrc`, `/usr/share/skel`, `/etc/profile`**
  - find: `diff /var/db/etcupdate/current/root/.cshrc /root/.cshrc`, `freebsd-update IDS`
  - fix: remove the line
  - check: a new shell, `alias`
  - risk: none

## 7. Software, updates, files
- **(S) Programs that are not allowed: hacking tools, games, file sharing**
  - find: `pkg prime-list`, `pkg query -a '%n %o' | grep -E ' (games|net-p2p)/'`
  - fix: `pkg delete NAME` (read the list of what goes with it)
  - check: `pkg info NAME`
  - risk: README, "our network team uses …"
- **(H) Programs without a package: `/opt`, `/usr/local/share`, homes, Python and Node packages**
  - find: `ls /opt /home/*/bin`, `python3 -m pip list`, `find /home -perm +111 -type f`
  - fix: copy, then remove
  - check: `which NAME`
  - risk: programs of the server itself
- **(S) Updates of the system and of packages**
  - find: `freebsd-version -kru`, `pkg version -vRL=`, `pkg audit -F`
  - fix: `freebsd-update fetch install`, `pkg upgrade`
  - check: the same commands, after a reboot
  - risk: a version that the README fixes; the critical services afterwards
- **(S) Package server: foreign, without a signature, or switched off**
  - find: `pkg -vv | sed -n '/^Repositories/,$p'`
  - fix: remove the file in `/usr/local/etc/pkg/repos`
  - check: `pkg update -f`
  - risk: an own server in the README
- **(S) Locked packages**
  - find: `pkg lock -l`
  - fix: `pkg unlock NAME`
  - check: `pkg upgrade -n`
  - risk: README
- **(H) A foreign certificate authority**
  - find: `ls -l /usr/local/share/certs /usr/local/etc/ssl/certs`, `certctl list | tail`
  - fix: remove the file, `certctl rehash`
  - check: `certctl list | grep NAME`
  - risk: the company's own authority in the README
- **(S) Media and files with secrets**
  - find: `find / -xdev \( -iname '*.mp3' -o -iname '*.mp4' -o -iname '*passw*' \) -not -path '/usr/*'`
  - fix: copy, then remove
  - check: same command
  - risk: forensics questions first; music that a program plays

## 8. Logs and traces
- **(S) `syslogd` and `auditd` off, or open to the network**
  - find: `service syslogd status`, `service auditd status`, `sockstat -4l | grep :514`
  - fix: `sysrc auditd_enable=YES`, `service auditd start`; `sysrc syslogd_flags="-ss"`
  - check: `logger test; tail -1 /var/log/messages`
  - risk: a log server for others needs port 514
- **(S) Lines missing in `/etc/syslog.conf`**
  - find: `diff /var/db/etcupdate/current/etc/syslog.conf /etc/syslog.conf`
  - fix: put them back, `service syslogd reload`
  - check: `logger -p auth.info test; tail -1 /var/log/auth.log`
  - risk: none
- **(H) What `auditd` records**
  - find: `cat /etc/security/audit_control`
  - fix: `flags:lo,aa,ad`, `naflags:lo,aa`, then `audit -s`
  - check: `praudit /var/audit/current | tail`
  - risk: a small disk
- **(H) The daily security report**
  - find: `cat /etc/periodic.conf`, `grep ^root /etc/mail/aliases`
  - fix: remove lines that switch checks off, mail for root to an admin
  - check: `periodic security`
  - risk: none

## What costs penalties most often on FreeBSD
1. The home folder that holds the web site is closed, or a new page is written with `umask 027`.
2. pf is replaced, and the `rdr` lines of a jail or the port of an own program are gone.
3. The account of a program (`nologin`, but it runs something) is deleted.
4. `postgres` gets the shell `nologin`: the database does not start after the next reboot.
5. A job loses its `NOPASSWD`, so the backup stops without a message.
6. Forwarding is switched off on a router.
7. A second reboot is never tested: do one, then check every critical service again.
