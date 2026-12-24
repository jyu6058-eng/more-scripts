# Problem categories: a checklist for the second look

Use this after the scripts and after `playbook/linux.md`. Go through it line by line. **(S)** = `ccp-script.sh` looks for it, so check only that its finding was
dealt with. **(H)** = by hand: the script does not find it or cannot decide it. *Risk* says when the fix can cost a penalty.

Commands can be copied as they are; NAME, GROUP, ZONE stand for the real thing. Rule for every line: look first, compare with the README, copy, change, then **check the effect, not the file**.

## 1. Users and groups
- **(S) A second group with the number of `sudo`**
  - find: `cut -d: -f3 /etc/group | sort | uniq -d`
  - fix: give it a free number
  - check: `sudo -l -U NAME`
  - risk: none
- **(S) Admin rights through a primary group, an alias or a file in `/etc/sudoers.d`**
  - find: `for u in $(cut -d: -f1 /etc/passwd); do sudo -l -U $u; done`
  - fix: take the person out
  - check: same command
  - risk: an authorized admin must keep them
- **(S) UID 0 for a second name**
  - find: `awk -F: '$3==0' /etc/passwd`
  - fix: not in the README: delete; in the README: ordinary number
  - check: `id NAME`
  - risk: authorized person
- **(S) Group password (`newgrp sudo`)**
  - find: `awk -F: '$2 ~ /^[^!*]/' /etc/gshadow`
  - fix: `gpasswd -r GROUP`
  - check: command is empty
  - risk: none
- **(S) Authorized user cannot sign in: shell `nologin`, expired, locked, `DenyUsers`, `DenyGroups`, `/etc/hosts.deny`**
  - find: `passwd -S NAME`, `chage -l NAME`, `sshd -T`
  - fix: `chsh`, `chage -E -1`, `passwd -u`
  - check: `su - NAME`
  - risk: accounts only for files or mail
- **(H) "Dave moved to accounting": one sentence, three changes (group, admin rights, folder)**
  - find: read the README again
  - fix: do each part
  - check: `id dave`
- **(H) User names that look alike (`l`/`1`, `rn`/`m`), an extra dot**
  - find: compare the lists letter by letter
  - fix: delete the false one
  - risk: deleting the real one
- **(H) An unauthorized account runs a needed service**
  - find: `grep -r "^User=" /etc/systemd /usr/lib/systemd`, `ps -u NAME`
  - fix: ask, do not delete
  - check: service test
  - risk: service stops
- **(H) Personal passwords in the README (new user, first password)**
  - find: README
  - fix: set exactly that one
  - check: sign in

## 2. Passwords and sign-in
- **(S) Lockout is configured but never counts (`authfail` behind `pam_deny`)**
  - find: order of lines in `common-auth`
  - fix: move it in front
  - check: six wrong passwords, then the right one must fail; afterwards `faillock --user NAME --reset`
  - risk: locking yourself out: keep a root shell open
- **(S) A `sufficient` line that accepts everybody (`pam_localuser`, `pam_wheel trust`, a module without a package)**
  - find: `grep -rnE 'sufficient|done' /etc/pam.d`
  - fix: set its control field to `[default=ignore]`, do not delete the line: `success=1` counts lines
  - check: a wrong password must fail, the right one must work
  - risk: everybody locked out
- **(S) `minlen` on the PAM line is smaller than in `pwquality.conf`**
  - find: `grep minlen /etc/pam.d/common-password`
  - fix: change that number
  - check: as the user: `passwd` with a short one
- **(H) A weak password of an authorized user (name, "password", company)**
  - find: take the hash from `/etc/shadow` and compare: `perl -e 'print crypt($ARGV[0],$ARGV[1])' 'GUESS' 'HASH'` prints the same hash if the guess is right (also for `$y$`)
  - fix: set a new one, tell the user
  - risk: your own account; accounts that a device uses, such as a scanner
- **(H) A service has its own password file (web login, Samba, database, VNC)**
  - find: `find / -xdev -name '*.htpasswd' -o -name passdb.tdb`
  - fix: new password there and in the program that uses it
  - check: sign in
  - risk: the program that uses the old one

## 3. Local policy
- **(S) Kernel values in odd places: `/usr/local/lib/sysctl.d`, `/etc/ufw/sysctl.conf`, written with `/` or a leading `-`**
  - find: `grep -rn NAME /etc/sysctl* /usr/local/lib/sysctl.d /etc/ufw/sysctl.conf`
  - fix: right value in every file
  - check: after a restart: `sysctl NAME`
  - risk: router, VPN, containers need forwarding
- **(S) Start options `apparmor=0`, `mitigations=off`, `audit=0` in `/etc/default/grub.d`**
  - find: `cat /proc/cmdline`
  - fix: remove, `update-grub`
  - check: `grep` in `/boot/grub/grub.cfg`
- **(S) System files that an ordinary person owns**
  - find: `find /etc /usr -xdev -uid +999`
  - fix: `chown root:root`
  - check: same command
  - risk: a service that runs as the owner needs its file: `grep -r '^User=' /etc/systemd/system`
- **(H) A sudo rule for one command that opens everything (`vi`, `less`, `find`, `tar`, `awk`, `env`)**
  - find: `sudo -l -U NAME`
  - fix: narrow it or remove it
  - check: same command
  - risk: the README may want exactly this rule
- **(H) Folders of a department: wrong group, no setgid, readable for all**
  - find: `ls -ld` on every folder in the README
  - fix: `chgrp`, `chmod 2770`
  - check: as a member and as a stranger
  - risk: web server or share needs access

## 4. Network and firewall
- **(S) Rules that `ufw status` does not show**
  - find: `diff /etc/ufw/before.rules /usr/share/ufw/iptables/before.rules`
  - fix: comment out
  - check: `iptables -S`
  - risk: VPN
- **(S) Firewall is on now, but off after a restart**
  - find: `systemctl is-enabled ufw`
  - fix: `systemctl enable ufw`
  - check: same
- **(S) SSH options outside its file: `SSHD_OPTS`, a drop-in of the unit**
  - find: `systemctl cat ssh`, `ps -C sshd -o args`
  - fix: take out the weak ones; keep `Port` and `ListenAddress`, or nobody can connect
  - check: `ps` again after a restart
  - risk: locking yourself out
- **(S) SSH accepts foreign certificates or key files (`TrustedUserCAKeys`, `AuthorizedKeysFile`)**
  - find: `sshd -T | grep -iE 'trusted|authorizedkeys'`
  - fix: remove
  - check: the old key is refused
  - risk: keys that the README names
- **(H) nftables or iptables rules from another program**
  - find: `nft list ruleset`, `/etc/nftables.conf`, `/etc/iptables`
  - fix: remove, one firewall only
  - check: from another computer
  - risk: critical ports
- **(H) A tunnel or forward: `ssh -R`, `socat`, `stunnel`, `rinetd`, a WireGuard file**
  - find: `ss -tnp`, `ls /etc/wireguard /etc/rinetd.conf`
  - fix: stop, remove
  - check: `ss`
  - risk: README VPN

## 5. Critical services
- **(S) A second file wins over the one you corrected (Apache `conf-enabled`, Nginx sites, MariaDB `conf.d`, `postgresql.auto.conf`)**
  - find: `apache2ctl -t -D DUMP_INCLUDES`, `nginx -T`, `mariadbd --print-defaults`, `show listen_addresses`
  - fix: change it there
  - check: `curl -I`, `ss -tln`
- **(S) Critical service runs, but not after a restart**
  - find: `systemctl is-enabled NAME`
  - fix: enable
  - check: same
- **(S) Database accounts with host `%`, without a password or with all rights**
  - find: `select user,host from mysql.user`, `\du`
  - fix: restrict, not delete, if a program uses it
  - check: the program still works
  - risk: the program's own account
- **(S) Samba runs commands (`preexec`, `username map script`) or has shares in its registry**
  - find: `testparm -s`, `net conf list`
  - fix: remove
  - check: connect as guest and as user
  - risk: a share the README needs
- **(H) Web application: installer still there, debug mode, backup copies of its settings in the web folder, default admin password**
  - find: `find /var/www -name 'install*' -o -name '*.bak' -o -name '*.sql' -o -name '.git'`
  - fix: remove or protect
  - check: `curl` on that address
  - risk: the site itself
- **(H) Webshell**
  - find: `grep -RlE '(system|passthru|shell_exec|eval)\(.*\$_(GET|POST|REQUEST)' /var/www /srv /home/*/public_html` (`-R` follows linked site folders)
  - fix: copy, remove
  - check: `curl`
  - risk: files of the application
- **(H) DNS gives the whole zone to everybody, answers questions of the whole world**
  - find: `dig @127.0.0.1 axfr ZONE`, `allow-recursion`
  - fix: `allow-transfer { none; };`, recursion only for the own network
  - check: `dig` again
  - risk: a second name server
- **(H) PHP values from `conf.d/99-*.ini`, a pool file or `.user.ini`**
  - find: `php-fpm8.2 -i`, a test page
  - fix: change there
  - check: `curl -I`
  - risk: uploads that are needed
- **(H) Mail server relays for everybody**
  - find: `postconf mynetworks smtpd_relay_restrictions`
  - fix: own computer only
  - check: send from outside
  - risk: other computers that send through it

## 6. Malware and persistence
- **(S) Runs at every package installation**
  - find: `apt-config dump | grep -i invoke`, `/etc/dpkg/dpkg.cfg.d`
  - fix: comment out **before** the first `apt`
  - check: `apt-config dump`
- **(S) Started by an addition to a real service**
  - find: `systemctl cat ssh cron ...`, look for `ExecStartPost`, `LD_PRELOAD`
  - fix: remove the lines, `daemon-reload`
  - check: restart the service, `ss -tulpn`
  - risk: the service itself
- **(S) Unit linked from `/opt` or `/srv`, unit generators, user units**
  - find: `find /etc/systemd -type l -lname '/*' ! -lname '/usr/lib/*' ! -lname '/lib/*'`
  - fix: disable, copy, remove
  - check: after a restart
  - risk: README service
- **(S) A real program was moved away and replaced**
  - find: `dpkg-divert --list | grep local`, `dpkg -V`
  - fix: put the real one back
  - check: `file $(which NAME)`
- **(S) Cron job, network hook, logrotate, `.pth` file of Python**
  - find: files without a package in those folders
  - fix: copy, remove
  - check: wait one round
  - risk: a job the README names
- **(H) Changed program with the right name**
  - find: `dpkg -V`, `debsums -c`
  - fix: reinstall the package
  - check: `dpkg -V`
- **(H) Hidden process, deleted program, strange name in brackets**
  - find: `ls -l /proc/*/exe 2>/dev/null | grep -E 'deleted|/tmp|/dev/shm'`
  - fix: find its starter first, then stop it
  - check: after a restart
- **(H) SUID copy of a shell with another name, capabilities**
  - find: `find / -xdev -perm -4000`, `getcap -r /`, compare with `dpkg -S`
  - fix: `chmod u-s`, `setcap -r`
  - check: same
  - risk: `ping`, `sudo`, `su` need theirs
- **(H) Kernel module without a package**
  - find: `lsmod`, `modinfo -n NAME`, `dpkg -S`
  - fix: blacklist, remove
  - check: restart
  - risk: drivers of the virtual machine

## 7. Software, updates, files
- **(S) Updates blocked: pin, hold, blacklist, source with `Enabled: no`, timer drop-in, proxy, Firefox policy**
  - find: `apt-cache policy`, `apt-mark showhold`, `systemctl cat apt-daily-upgrade.service`
  - fix: remove the block
  - check: `unattended-upgrade --dry-run -v`
  - risk: a version the README wants to keep
- **(S) Films with another ending, card numbers in a `.bak`**
  - find: the script goes by the content
  - fix: delete after the forensics questions
  - check: search again
  - risk: files the README protects
- **(H) Forbidden program under another name, in `/opt`, a snap, a flatpak, an AppImage, a container**
  - find: `snap list`, `flatpak list`, `find / -name '*.AppImage'`, `docker ps -a`
  - fix: remove
  - check: start menu
  - risk: needed tool
- **(H) Browser: extension, home page, proxy, saved passwords, certificate of a stranger**
  - find: `about:policies`, `about:addons`, `certutil -L -d PROFILE`
  - fix: remove
  - check: open the browser
  - risk: README's intranet page
- **(H) Old program that no package updates (`/opt`, `/usr/local`)**
  - find: `find /opt /usr/local -maxdepth 3 -type f -perm -100`
  - fix: new version or remove
  - check: `--version`
  - risk: README application

## 8. Logs and traces
- **(S) Logging runs but writes nothing: `Storage=none`, no `auth,authpriv` line, `-e 0` in the audit rules**
  - find: `grep -rn Storage /etc/systemd`, `auditctl -s`
  - fix: restore
  - check: `logger -p auth.info test`, then look in `auth.log`
- **(H) The shell history goes to `/dev/null`**
  - find: `ls -l ~/.bash_history`, `grep -r HISTFILE /etc /home`
  - fix: remove the link
  - check: new shell
  - risk: evidence for forensics: copy first

## What costs penalties most often
1. Removing a tool that the README needs, because it is on a list of hacking tools (Nmap, Wireshark).
2. Deleting media that belongs to the organization.
3. Locking an authorized user instead of giving a new password.
4. Hardening that the clients cannot follow: encrypted FTP for an old scanner, no guests on a share for guests.
5. Closing a port or stopping a service that has another name in the README ("the shop", "our file server").
