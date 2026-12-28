# Linux services and their certificates

The Linux agent reads the configuration of the services below and reports which certificate files they use. The report works when the agent can only inspect and needs no local grant. Delivery stays separate: it needs the local scope, a binding, the approvals and the host's delivery mode.

## See the services of a host

Open **Systems → Agents**, open the computer and choose **The agent on this computer → Inspect now**. Under **Certificates and services found on it**, **Services with certificates** shows each service, its systemd unit, the certificate file, the configuration file and line, and what a delivery would do. If something is missing, the row says what it is. **Commands for the computer** lists the exact `vernimp-agent allow` commands for a root administrator. A service that VERNIMP does not activate has no commands. For a service that it activates without a live check, see [Services without a live check](#services-without-a-live-check).

On the host, the same list is available offline:

```sh
sudo vernimp-agent services
sudo vernimp-agent services --json
```

To turn the inspection off or on again, run `sudo vernimp-agent allow --service-inspection off` or `on`. The console then says that it is off.

## Set up a delivery

1. Choose **Manage with VERNIMP** beside the certificate. **Add a certificate** opens with this service chosen. The other services of the computer are listed too, those that cannot be used with the reason.
2. Choose the names and the certificate authority, or a certificate that VERNIMP already manages. The unit, the file paths, their owner and mode, and the port come from the configuration of the service. Check them in the review.
3. Start it there, or preview and deliver as described in [Inspect and confirm before delivery](README.md#inspect-and-confirm-before-delivery).

To allow a service from the list, use its ID:

```sh
sudo vernimp-agent allow --path /etc/web-tls
sudo vernimp-agent allow --service nginx --unit nginx.service
```

`--service` sets the profile, the action and the configuration test from the table. The test is used only if its program and the configuration file it names exist on the host. `--unit` can be left out if one loaded unit matches. If the table names one unit after **only**, `--service` accepts no other unit of that service. A service with **Reported only** in the table cannot be allowed with `--service`. Add `--action restart` or `--action reload` to change the action. Where the table says **Must be named when it is allowed**, the command needs `--action restart`. For a PKCS#12 file, add `--profile pkcs12_unit`. For a service that is not in the table, use `--unit` with `--profile generic_unit` and your own test command, as in [Local delivery scope](README.md#local-delivery-scope).

## What the agent reads

- **Certificates.** The agent reads the certificate files and reports the SHA-256, the names, the expiry, the owner and the mode. VERNIMP matches a managed certificate by the SHA-256 of the public certificate.
- **Private keys.** The agent reports the path, owner and mode of the key file. The report never contains key contents. For a file that holds the certificate and the key, only the certificate is taken from it.
- **Configuration files.** Includes, quotes, line continuations and the documented variables are followed. The agent runs no command to read a configuration.
- **Sources other than files.** A certificate, key or chain can come from a hardware token or be written into the configuration, for example as `pkcs11:`, `engine:`, `data:` or a PEM block. The agent then reports only that the certificate comes from another provider, never the value. `file://` works like a path.
- **Variables.** A variable is filled in only if its value starts with `/`, or with another variable, and its name does not say that it is a secret, such as a password, PIN, secret or token. Otherwise the path is reported as not known.
- **Limits.** Files, sizes, includes, nesting and time are limited. If a part could not be read, the service shows **Partly read** and the reason. The agent does not guess a value.
- **System files.** The agent reads regular files only. It refuses `/proc`, `/sys` and `/dev`, except the command line of a running service.
- **Home directories.** The agent service has no access to `/home` and `/root`, so files there are reported as not readable. This includes the default MinIO directory. `sudo vernimp-agent services` runs outside the service and can read them.
- **Containers.** Certificates that Docker containers, including those of Compose, and Podman Quadlets mount from the host are reported with the container name. The agent reads the definitions in `/var/lib/docker/containers` and `/etc/containers/systemd`. Another data directory of Docker and other Podman containers are not listed. The agent does not look inside containers. [Containers](#containers) says when a delivery can restart one.
- **Jenkins.** Besides the command line, the agent reads `JENKINS_HTTPS_KEYSTORE` in `/etc/systemd/system/jenkins.service.d/*.conf`, `/etc/default/jenkins` and `/etc/sysconfig/jenkins`.

## What a delivery does

The agent writes the new files, runs the test in the table and then reloads or restarts the unit. GitLab has a command of its own, see [GitLab](#gitlab). For a container, see [Containers](#containers). All commands are fixed in the agent. Nothing from the console or a configuration file becomes part of a command.

Many services start with a self-signed certificate that `openssl req -x509` made. It is marked as a CA. The first delivery replaces it like any other certificate, and a rollback restores it, if it is alone in its file, is not marked for signing certificates or revocation lists and its private key is at the same place. If the certificate names uses of its key, one of them must be for TLS. If another CA is first in the file, the agent changes nothing and reports `linux_first_certificate_is_ca`. Put the certificate of the service first in the file, then retry.

[MySQL and MariaDB](#mysql-and-mariadb) keep the new files when a reload is unconfirmed. The following rules apply to other services.

- **Test fails:** the previous files are restored. The service is not touched.
- **Reload or restart fails:** the previous files are restored and the unit is activated once more. The delivery ends with `linux_activation_failed`. If the second activation fails too, the host holds further writes as `linux_activation_unknown`.
- **Restart without a live check:** success of the restart alone does not count. The unit must also keep running, see [Services without a live check](#services-without-a-live-check).
- **The report of that failure is lost:** the agent keeps the failure in its state directory and answers a repeated delivery of the same certificate to the same binding with `linux_activation_failed`. It does not write or activate again until the server has confirmed a report. A retry after that is a new attempt.
- **Read during an activation:** the agent answers `linux_activation_unknown`, because the files do not show what the service runs with.
- **Unit is running** in the test column means that the service has no command that tests its configuration without starting it. The agent then checks only that the unit runs. A wrong file shows up at the reload or restart.
- **A restart interrupts connections.** Restarting `docker.service` also stops containers unless live restore is enabled.

Only the live check from the VERNIMP server verifies a delivery. Where the table shows **None**, VERNIMP cannot check the service. For the services with **never verified** in the table, a delivery is still possible, see [Services without a live check](#services-without-a-live-check). For the others, the console, `vernimp-agent services` and `allow --service` offer no delivery that activates the service. The same applies to the certificates that Elasticsearch and OpenSearch use between their nodes. To install only the files for such a service, use **Linux PEM certificate and key files** and restart the service yourself.

These files are reported, but a delivery needs a change on the host first. [Prepare a service on the host](#prepare-a-service-on-the-host) has the steps.

- Paths that contain a symbolic link, and files below `/etc/letsencrypt/live`, which belong to an ACME client.
- Directories reserved for the system, such as `/etc/ssl` and `/etc/pki`.
- Java keystores in the JKS format, and keystores without the extension `.p12` or `.pfx`, such as the one of UniFi Network. Convert them to PKCS#12 first.
- Postfix with one combined file, with files that do not belong to root, or with another unit than `postfix.service`.

## Prepare a service on the host

The agent writes only into directories that belong to root and are allowed for it, and it follows no symbolic link. Some services therefore need new paths before VERNIMP can deliver to them: files behind a symbolic link or below `/etc/letsencrypt/live`, files in a reserved directory such as `/etc/ssl` or `/etc/pki`, and JKS keystores.

Open **Systems → Agents**, open the computer and expand **The agent on this computer → Certificates and services found on it**. Choose **Steps for the computer…** beside the certificate. The dialog shows the complete steps with the paths, owners, configuration lines and commands of this host. A root administrator runs them. VERNIMP and the agent never run them, and the agent never edits a service configuration.

- Each step says what it changes. **Undo this step** says how to take it back.
- The steps come from the latest inspection. If something changed since, choose **Inspect now** first.
- A key keeps the account that can read it today. The certificate file belongs to root and is readable by everybody.
- No command contains a password. `keytool` asks for it.
- If a value is missing, for example the owner of the key, the dialog says so and shows no steps.
- The copied files are not renewed by the previous ACME client. Set up the delivery soon after the steps.

### Example: nginx with files of certbot

nginx uses `/etc/letsencrypt/live/www.example.test/fullchain.pem` and `privkey.pem`, set in `/etc/nginx/sites-enabled/www`, line 12.

1. Create a directory for the certificate files.

   ```sh
   sudo install -d -o root -g root -m 0755 -- /etc/nginx-tls
   ```

2. Copy the current files. `install` copies the contents behind the links and sets the owner and mode. If a file with the new name exists, the command does nothing.

   ```sh
   sudo test '!' -e /etc/nginx-tls/www.example.test.pem && sudo install -o 0 -g 0 -m 0644 -- /etc/letsencrypt/live/www.example.test/fullchain.pem /etc/nginx-tls/www.example.test.pem
   sudo test '!' -e /etc/nginx-tls/www.example.test.key && sudo install -o 0 -g 0 -m 0600 -- /etc/letsencrypt/live/www.example.test/privkey.pem /etc/nginx-tls/www.example.test.key
   ```

3. Save the configuration outside `/etc/nginx`, so that nginx does not load the copy, and find the lines.

   ```sh
   sudo test '!' -e /root/before-vernimp_etc_nginx_sites-enabled_www && sudo cp -p -- /etc/nginx/sites-enabled/www /root/before-vernimp_etc_nginx_sites-enabled_www
   sudo grep -nHF -e /etc/letsencrypt/live/www.example.test/fullchain.pem -e /etc/letsencrypt/live/www.example.test/privkey.pem -- /etc/nginx/sites-enabled/www
   ```

   Open the file as root and change both lines:

   ```nginx
   ssl_certificate /etc/nginx-tls/www.example.test.pem;
   ssl_certificate_key /etc/nginx-tls/www.example.test.key;
   ```

4. Test and reload. Clients see the same certificate as before. Continue only if the test passes.

   ```sh
   sudo /usr/sbin/nginx -t
   sudo systemctl reload -- nginx.service
   sudo systemctl is-active -- nginx.service
   ```

5. Allow the agent to deliver here.

   ```sh
   sudo vernimp-agent allow --path /etc/nginx-tls
   sudo vernimp-agent allow --service nginx --unit nginx.service
   ```

6. Choose **Inspect now**, then **Manage with VERNIMP**. Set up the binding and deliver.
7. Wait until the live check has verified the first delivery. Only then stop the previous renewal. If another service on the host uses the same certbot certificate, move that service first.

   ```sh
   sudo mv -n -- /etc/letsencrypt/renewal/www.example.test.conf /etc/letsencrypt/renewal/www.example.test.conf.disabled
   ```

   certbot renews every certificate with a `.conf` file in this directory. The command deletes nothing. To take it back, rename the file again.

To return to the previous files before step 7, put the old paths back in the configuration, test and reload. Then withdraw the grants with `sudo vernimp-agent allow --remove --path /etc/nginx-tls` and `sudo vernimp-agent allow --remove --unit nginx.service`, and delete the copies.

### Example: Tomcat with a JKS keystore

Tomcat uses `/etc/tomcat10/server.jks`, set in `/etc/tomcat10/server.xml`, line 88. The file belongs to root and the group 991, which is the group of Tomcat on this host.

1. Create a directory for the keystore.

   ```sh
   sudo install -d -o root -g root -m 0755 -- /etc/tomcat-tls
   ```

2. Check what the keystore contains. It must show exactly one `PrivateKeyEntry`. If `keytool` is not found, use the one in the `bin` directory of the Java that runs Tomcat.

   ```sh
   sudo keytool -list -keystore /etc/tomcat10/server.jks
   ```

3. Convert it to PKCS#12. `keytool` asks for the passwords. For the new keystore, enter the password that the **key** has now, because a PKCS#12 keystore has one password for the store and the key. If step 2 showed more entries, add `-srcalias` and the alias of the server key.

   ```sh
   sudo keytool -importkeystore -srckeystore /etc/tomcat10/server.jks -destkeystore /root/vernimp-server.p12 -deststoretype PKCS12
   sudo keytool -list -storetype PKCS12 -keystore /root/vernimp-server.p12
   ```

4. Put the new keystore in place. The group of Tomcat can read it.

   ```sh
   sudo test '!' -e /etc/tomcat-tls/server.p12 && sudo install -o 0 -g 991 -m 0640 -- /root/vernimp-server.p12 /etc/tomcat-tls/server.p12 && sudo rm -- /root/vernimp-server.p12
   ```

5. Save the configuration and find the line.

   ```sh
   sudo test '!' -e /root/before-vernimp_etc_tomcat10_server.xml && sudo cp -p -- /etc/tomcat10/server.xml /root/before-vernimp_etc_tomcat10_server.xml
   sudo grep -nHF -e /etc/tomcat10/server.jks -- /etc/tomcat10/server.xml
   ```

   Open the file as root and change the path and the type. The password setting changes only if you chose another password.

   ```xml
   <Certificate certificateKeystoreFile="/etc/tomcat-tls/server.p12" certificateKeystoreType="PKCS12" certificateKeystorePassword="..." />
   ```

   If the `Connector` names the keystore with `keystoreFile`, change that and set `keystoreType="PKCS12"` there.

6. Restart. This interrupts connections. Tomcat has no command that tests its configuration first, so a mistake shows only now.

   ```sh
   sudo systemctl restart -- tomcat10.service
   sudo systemctl is-active -- tomcat10.service
   ```

7. Allow the agent to deliver here.

   ```sh
   sudo vernimp-agent allow --path /etc/tomcat-tls --uids 0 --gids 0,991
   sudo vernimp-agent allow --service tomcat --unit tomcat10.service --profile pkcs12_unit
   ```

8. On the page of the host, choose **Store PKCS#12 password…** and enter the password of the new keystore. Choose **Inspect now**, then **Manage with VERNIMP**. Set up the binding and deliver.
9. After the first verified delivery, stop whatever renewed the JKS keystore. The JKS file stays as the way back until then.

The conversion was tested with `keytool` of Java 8 and keystores made for the test. The commands of the nginx example and their undo were run in a Linux shell with stand-ins for nginx, systemd and the agent. Neither example was tested with the real service. For a stricter local test of the keystore, see [Java PKCS#12 service on Linux](README.md#java-pkcs12-service-on-linux).

### If the service cannot read the new files

AppArmor or SELinux can allow a service to read only its usual directories, even if the owner and mode are right. `sudo journalctl -k` then shows a refusal for the new path. Allow the new directory in the local policy of the service, or put the previous paths back. The steps do not change such a policy.

### Services with a special way

- **OpenLDAP with `slapd.d`.** The settings are in the `cn=config` database, whose files must not be edited. The dialog shows an `ldapmodify` command for both paths. If one file holds the certificate and the key, both settings name it. For a keystore or a separate chain file, the dialog says what to change first.
- **Exim on Debian.** The configuration is generated. Set `MAIN_TLS_CERTIFICATE` and `MAIN_TLS_PRIVATEKEY` below `/etc/exim4` and run `sudo update-exim4.conf`.
- **Path on the command line.** Change the unit with `sudo systemctl edit`, so that the file of the package stays as it is.
- **GitLab.** GitLab generates the nginx files that the agent reports. The dialog shows the settings in `/etc/gitlab/gitlab.rb` instead, with `gitlab-ctl reconfigure` and its effect.
- **Containers.** The dialog keeps the paths inside the container. You mount the new files in place of the current ones in the Compose file, the `.container` file or your own `docker run` command, and create the container again.
- **Fixed location.** UniFi Network, for example, has one place for its keystore and no setting for it. The dialog says that no steps are possible.

## Services with their own rules

### GitLab

This applies to the Linux package. systemd runs all of GitLab as one unit, so a restart of `gitlab-runsvdir.service` would interrupt everything. The agent never does that. It tests the configuration of the bundled nginx and then runs `gitlab-ctl hup nginx`, the command that GitLab documents for new certificate files. Both commands are fixed in the agent. `allow --service gitlab` stores only the name of the service, and refuses another action or profile. An earlier `allow --unit` for `gitlab-runsvdir.service` is not enough.

If the test fails, the previous files are restored. If the command fails, the previous files are restored and the command runs once more, as for every other service. `gitlab-ctl` only sends the signal, so it can report success although nginx kept the old files. The live check then finds the previous certificate.

| Part of GitLab | Where its certificate is used | New files after the command |
| --- | --- | --- |
| Web interface | Bundled nginx | Yes |
| Container registry | Bundled nginx. The registry itself has no certificate for clients | Yes |
| Pages | Bundled nginx | Yes |
| Pages with `external_https`, for custom domains | The Pages service itself. The agent does not report it | No. Restart that part yourself with `sudo gitlab-ctl restart gitlab-pages` |
| Mattermost, in versions that include it | Bundled nginx | Yes |
| KAS | Bundled nginx | Yes |

- **Let's Encrypt in GitLab.** GitLab can renew its own certificate and then overwrites the same files. Set `letsencrypt['enable'] = false` in `/etc/gitlab/gitlab.rb` and run `sudo gitlab-ctl reconfigure` before VERNIMP takes over.
- **`gitlab-ctl reconfigure`** applies every pending change in `gitlab.rb` and can restart parts of GitLab. The agent never runs it. The steps for the host contain it only if the paths have to change.
- **An nginx of your own.** If GitLab uses a web server that you installed, that server is reported under its own name.

### Containers

A delivery can restart one container, if a root administrator allowed exactly that container on the host. VERNIMP never restarts `docker.service` or `podman.service`, never runs a command inside a container and sends no signal.

```sh
sudo vernimp-agent allow --path /srv/web/certs
sudo vernimp-agent allow --container web
sudo vernimp-agent allow --quadlet proxy.service
```

`--container` names one Docker container. `--quadlet` names the systemd unit of one Podman Quadlet container. The only action is a restart. The console and the server cannot add or change such a grant, and they send no command, image, argument or signal. In a binding, a Docker container appears as `vernimp-container@web.service`. No systemd unit with that name exists. To withdraw the grant, add `--remove`.

**The container is unavailable for a short time.** The console says so before the delivery. A failed live check can trigger a rollback, which restarts the container again.

**Who talks to Docker.** The agent service does not. The root service that also runs the configuration tests looks up the local grant and runs `docker container inspect` and `docker container restart` with fixed arguments and the fixed address `unix:///run/docker.sock`. After `allow`, the agent service also cannot open the sockets of Docker and Podman that exist when it starts. This is an extra precaution and not a security boundary, because the agent runs as root.

#### Which container counts

| What happened after `allow` | What a delivery does |
| --- | --- |
| Compose created the container again, with the same name, project and service | Restarts it |
| A container without Compose was created again under the same name | Refuses. Check the container, then allow it again |
| The name now belongs to another Compose project or service | Refuses |
| Renamed or removed | Refuses |
| Stopped or paused | Refuses. A delivery does not start a container |
| Restarted by Docker again and again | Restarts it, because new files can be the correction |
| Now managed by Swarm or Kubernetes, or a single `docker compose run` | Refuses |

There is one exception for stopped containers. If a delivery restarted the container and it ended within one minute, taking that delivery back may start it again. If somebody stops the container in that minute, a rollback starts it too.

A grant for Compose also covers a new image or a changed definition of the same service. Whoever can change the Compose project decides what runs there.

#### Which files count

Every file of the delivery must reach the container through a bind mount from the host.

- **A mounted directory** is the simple case.
- **A single mounted file** works as well. Until the restart, the container keeps the old file, because the agent replaces the file and the mount still points to the old one. Docker mounts the path again at every start, so the restart brings in the new file. A Quadlet creates the container again.
- **A named volume, or a file in the image,** is not offered. The agent writes only files of the host.
- If another mount covers the place inside the container, the container does not see the new file, and the delivery is refused.

If a check refuses the container, the previous files are restored, nothing is restarted and the delivery ends with `linux_container_not_ready`. If the container does not run three seconds after the restart, the previous files are restored and the container is restarted once more. Only the live check from the VERNIMP server verifies the certificate.

#### Limits

- **Stop timeout.** A container with its own stop timeout above 15 seconds is refused, because the root service ends after 30 seconds.
- **Names.** The name of a Docker container can have at most 83 characters.
- **Several containers with the same files.** Only the container of the binding is restarted. The console names the others. Restart them yourself.
- **Containers that share the network of this one** (`network_mode: "service:web"` or `container:web`) lose their connection when it restarts. Restart them yourself. The agent does not detect this.
- **Reload.** `docker kill --signal` reaches only the first process of a container, and what that does depends on the image. The agent therefore has no reload.
- **Podman.** Only Quadlet containers of the system, with a `.container` file directly in `/etc/containers/systemd`, are covered. The agent reads `Volume=` lines in that file, not `Mount=` lines, additional `.conf` files or systemd specifiers. Templates, pods and containers started with `podman run` are not covered.
- **Rootless** Docker and Podman are not covered. Their containers belong to an account and not to the system.
- **Between check and restart** there are a few milliseconds. The restart uses the ID of the container that was checked, so a new container under the same name is not touched.

#### After an agent update

A newer agent can need more for a service than an earlier one stored. For MySQL and MariaDB, that is a permission with `--service mysql` and its account. An older permission for these units, with a test of your own or with a restart, then has no effect and a delivery ends with `unit_not_allowed`. The agent does not delete it: `sudo vernimp-agent status` lists the unit under `allow_again`, `sudo vernimp-agent services` names it, and the journal of the agent has `unit_must_be_allowed_again` with the unit at every start. Allow the unit again, or remove it with `--unit NAME --remove`. Permissions for files alone and for other units do not change.

#### After an agent rollback

An earlier agent does not know the grants for containers, for GitLab and for [services without a live check](#services-without-a-live-check). They have their own entry in `/etc/vernimp-agent/config.json`, which earlier agents ignore. The unit is then not allowed, and a delivery ends with `unit_not_allowed`. All other grants keep working. If an earlier agent changes the file, for example with `allow` or an agent update, these grants are lost. Allow them again after the next update.

### Harbor

VERNIMP delivers the files that `harbor.yml` names, but does not activate them. Add a binding of the type **Linux PEM certificate and key files**. **Steps for the computer…** beside the certificate shows the complete commands for this installation. A person runs them after every delivery, also after a renewal. Until then, Harbor presents the previous certificate, and VERNIMP does not see that.

There is no automatic way, for these reasons:

- The [documented procedure](https://goharbor.io/docs/latest/install-config/configure-https/) runs `prepare`, removes all containers of Harbor and starts them again. `prepare` applies every pending change in `harbor.yml`, not only the certificate, and replaces the generated configuration. Putting the old certificate files back does not undo that.
- `prepare` needs the same options as the installation, such as `--with-trivy`. The agent cannot know them for certain. Without the option, Trivy disappears from Harbor.
- `prepare` starts a privileged container that mounts the whole host. A fixed command of the agent should not do that.
- Harbor can take longer to start than the 30 seconds that the root service of the agent has.
- Only the container `nginx` presents the certificate, and restarting it alone would be quick. It reads copies below the data directory of Harbor, which the next `prepare` replaces with the files from `harbor.yml`. VERNIMP therefore offers no delivery to these copies.

### Services without a live check

Some services show their certificate only inside their own protocol, to a caller with an account or a key. VERNIMP has neither, so it cannot see which certificate they use. A delivery to such a service works as for every other service, with these differences:

- **It is never verified.** The binding has no endpoint. The delivery ends with **Delivered, never verified**: the files are on the host, the agent read them back, and the reload or restart succeeded. After a restart, the unit also kept running. That does not prove that the service uses the new certificate. Connect a client after the delivery and check the certificate there.
- **After a restart, the agent checks that the service stays up.** It waits 8 seconds and then asks systemd whether the unit still runs in the same start. A start that systemd made on its own in the meantime counts as an end. This needs systemd 235 or later. With an older one, a delivery after which the unit runs ends as `linux_activation_unknown`. If the unit was down before and systemd has already restarted it, the agent first runs `systemctl reset-failed` for it. This clears its restart counter, its failed state and its start limit. A unit of type `oneshot` has no process to follow, so the exit status of its command counts. OpenVPN, for example, reports that it is ready before it loads the certificate, and ends only then. If the unit did not stay up, the agent restores the previous files, restarts the unit once more and checks it in the same way.
  - The unit runs again with the previous files: the delivery ends with `linux_activation_failed`.
  - The unit does not stay up with the previous files either, or systemd does not give a clear answer: the host holds further writes as `linux_activation_unknown`.
  - The unit was already down before the delivery and stays down: the delivery ends with `linux_activation_failed`, without a hold. The files are the previous ones again.
- **After that, there is no automatic way back.** VERNIMP does not notice a service that ends later, or clients that refuse the certificate. A rollback by hand restores the previous files and restarts the service again.
- **A reload has no such check.** It keeps the process, so a running service says nothing about the new certificate. This applies to strongSwan. For [MySQL and MariaDB](#mysql-and-mariadb), the agent checks the certificate on the local socket instead.
- **It needs a grant of its own.** `allow --service` sets the profile `unchecked_unit`. A grant with another profile does not count, and an earlier agent ignores this one, see [After an agent rollback](#after-an-agent-rollback).
- **A restart that interrupts users must be named.** Without `--action restart`, the command stops and says what the restart does. Another action than the one in the table is refused, also with `allow --unit`.
- **The server must know these services.** Update the server before you allow the unit. An older server does not list it, see [Update the server before the agents](../RUNBOOK.md#update-the-server-before-the-agents).

Only PEM files are covered. A PKCS#12 file of these services is reported without a delivery.

To choose the time of each restart yourself, do not allow the unit. Allow only the directory, use a binding for **Linux PEM certificate and key files** and restart the service after the delivery. Until then, it keeps the previous certificate, and VERNIMP does not see that.

### OpenVPN

VERNIMP delivers to OpenVPN servers. A configuration counts as a server if it contains `server`, `server-bridge`, `tls-server` or `mode server`. The certificates of clients on the same host are not listed.

Each configuration file is an instance with a systemd unit of its own: `/etc/openvpn/server/site.conf` belongs to `openvpn-server@site.service`, and `/etc/openvpn/site.conf` to `openvpn@site.service`. If the file name contains a space or another character that a unit name cannot have, the agent reports the certificate without a unit and offers no delivery. Rename the file first. Allow each instance separately:

```sh
sudo vernimp-agent allow --path /etc/openvpn/tls
sudo vernimp-agent allow --service openvpn --unit openvpn-server@site.service --action restart
```

- **Every delivery ends the connections of all users of this instance**, also at each renewal. Clients connect again on their own if they are configured that way. Users with a one-time password have to sign in again. OpenVPN has no way to load a new certificate that keeps all connections. `SIGHUP` closes them too, and after `SIGUSR1` the process can lack the right to read the key.
- **There is no test.** OpenVPN has no command that tests a configuration without starting it. If the instance does not start with the new files, or ends within the 8 seconds after the restart, the agent restores the previous files and restarts it once more. A key that does not fit or a file that cannot be read shows up this way.
- **Two instances with the same files**, for example one for UDP and one for TCP: a delivery restarts only the instance of the binding. The console names the other one. Restart it yourself.
- **Clients check the issuer.** The `ca` file of each client must contain the issuer of the new certificate, and `verify-x509-name` must still match. Do not change to another CA before the clients know it.
- **The delivered key has no password.** If the configuration contains `askpass`, it is no longer needed.
- Certificates inside the configuration (`<cert>`, `<pkcs12>`), further files (`config`) and a changed working directory (`cd`) are reported as not read. A certificate from a token (`pkcs11-id`) is not listed.

### strongSwan

VERNIMP delivers to strongSwan 5.8 or later with `swanctl.conf`. The older `ipsec.conf` and its unit `strongswan-starter.service` are not supported. In versions before 5.8, `strongswan.service` is that older service. Do not allow it there.

```sh
sudo vernimp-agent allow --path /etc/swanctl/x509
sudo vernimp-agent allow --path /etc/swanctl/private
sudo vernimp-agent allow --service strongswan --unit strongswan.service
```

- **A delivery reloads the service.** A restart would end all tunnels, so `--action restart` is refused. Existing tunnels keep running with the previous certificate until they authenticate again. New tunnels use the new one.
- **A successful reload does not prove that the certificate is in use.** strongSwan reports a connection that it cannot load, but it skips a certificate or key that it cannot load and still reports success. Run `sudo swanctl --list-certs` after the delivery. The new certificate must be listed with **has private key**.
- **The key is named only if there is no doubt.** strongSwan loads every key in its directories and picks the right one by its content. The agent does not open keys. It names the key if there is exactly one key file, one certificate in the configuration, no password for a key and no token. Otherwise, enter the path of the key in the binding yourself. The agent refuses a key file that does not belong to the current certificate.
- **The delivered key has no password.** If `secrets` contains a password for the file, remove that section.
- **Put intermediate certificates into `x509ca`, one per file.** From the file that `certs` names, strongSwan loads only the first certificate. VERNIMP does not write to `x509ca`. If the CA changes its intermediate certificate, add the new one yourself.
- **Peers check the issuer and the identity.** Each peer must trust the issuer, and the `id` of the connection must be in the new certificate.
- **Keys stay in the directories of strongSwan.** It does not load a key from another place, so **Steps for the computer…** are not offered. Replace a symbolic link in `x509` or `private` with a copy of the file.
- Certificates on a token and those of `ipsec.conf` are reported as not read. Shared secrets, passwords and PINs in `swanctl.conf` stay on the host.

### FreeRADIUS

FreeRADIUS shows its certificate only inside EAP, to a device that signs in through an access point or switch. The agent finds the files in every `tls-config` and `tls` section, also those for RADIUS over TLS.

```sh
sudo vernimp-agent allow --path /etc/freeradius-tls
sudo vernimp-agent allow --service freeradius --unit freeradius.service --action restart
```

- **Use a directory outside `/etc/freeradius`.** On Debian and Ubuntu, that directory belongs to the user `freerad`. The agent accepts a directory only if it and every directory above it belong to root, so a delivery below `/etc/freeradius` ends with `path_not_allowed`. **Steps for the computer…** creates `/etc/freeradius-tls` and changes the configuration.
- **The configuration is tested first.** Without `freeradius` or `radiusd` on the host, the command `allow` refuses. The test runs `freeradius -C` as the user of the service, `freerad` or `radiusd`. It loads all modules with the new files and ends. If it fails, the previous files are restored and the service keeps running. The units from the FreeRADIUS project run the same check before each start. Some distributions run it as root there, which does not notice a key that the service cannot read. The test of the agent does.
- **The test uses the standard configuration directory.** Options in `FREERADIUS_OPTIONS`, for example another directory, are not passed to it.
- **The user of the service must be able to read the key.** The agent sets the owner, group and mode in the binding. **Manage with VERNIMP** fills in those of the current file. Without them, the key belongs to root with mode `0600`. The service then cannot read it, and the test fails.
- **A restart stops sign-ins to the network for a moment.** Devices that are already connected stay connected until they have to sign in again. A reload is not enough, because the EAP module keeps the previous certificate.
- **Devices check this certificate.** If they trust only a certain CA or server name, the new certificate must match, or they lose access. Before a change of the CA, distribute the new CA to the devices. Sign in with a test device after each delivery.
- **The delivered key has no password.** `private_key_password` is no longer needed. It and the shared secrets of the clients stay on the host.
- PacketFence has a FreeRADIUS of its own. Use its connection type under **Systems**.

### 389 Directory Server

The agent finds every instance with `nsslapd-security: on` in its `dse.ldif` and reports its unit, for example `dirsrv@example.service`, its LDAPS port and its certificate database. It does not read the database, so the row has no names and no expiry date.

To get expiry warnings, an administrator chooses **Monitor expiry…** beside the instance. The dialog has the name, the port and LDAPS filled in. VERNIMP then reads the certificate from the running server. This also shows whether the server uses a new certificate after an import. For StartTLS on port 389, choose that protocol in the dialog and change the port. The address must be in the allowed ranges under **Discovery → Networks and logs → Networks that VERNIMP may check**.

VERNIMP does not deliver to 389 Directory Server, for these reasons:

- The certificate and key are entries in an NSS database that also holds other certificates and keys. Replacing files is not enough. A delivery needs `pk12util` and `certutil`, which are not on every host, and the password of the database.
- A failed import must be undone inside the same database without losing changes that others made in the meantime. The agent has no tested way to do that.

Import a new certificate with the tools of 389 Directory Server, then restart the instance. `sudo dsctl example tls import-server-key-cert CERTIFICATE KEY` imports both for the instance `example`. Add `--nickname` if its certificate is not called `Server-Cert`. The file must contain one certificate only. Import intermediate certificates with `dsctl example tls import-ca`. Passwords in `dse.ldif` stay on the host.

### Zabbix

The live check opens a TLS connection to port 10051 of the server or proxy, or port 10050 of an agent, and reads the certificate. Zabbix accepts only callers with a certificate, and VERNIMP has none. Zabbix therefore ends the connection. The check still counts, but only if the server has proved before that it has the key of the certificate. In every other case the check fails. Each check leaves an entry about a refused connection in the log of Zabbix.

A delivery is offered only where the port presents the certificate:

- **Server and proxy:** `StartTrappers` is not `0`. A server with `HANodeName` belongs to a high-availability cluster. Only its active node answers, so VERNIMP offers no delivery that restarts it.
- **Agent and agent 2:** `Server` is set and `TLSAccept` lists `cert`. Without that, the agent uses its certificate only for its own connections. `StartAgents=0` also means that nothing listens.
- **Agent 2** answers only the addresses in `Server`. Add the address of the VERNIMP server there, otherwise the check fails and the delivery is rolled back. An entry in `Server` lets that address ask the agent for values if `TLSAccept` allows it, so keep `unencrypted` out of `TLSAccept`.

### MySQL and MariaDB

VERNIMP delivers to MySQL 8.0.16 or later, to Percona Server for MySQL of the same versions and to MariaDB 10.4.1 or later. The server loads the new files while it runs. Existing connections stay.

```sh
sudo vernimp-agent allow --path /etc/mysql/tls
sudo vernimp-agent allow --service mysql --unit mysql.service
```

**Who reads the files.** With a static systemd account such as `User=mysql`, the agent looks up the user and group. If the unit starts as root and drops privileges, add `--uids UID --gids GID` to the service command with the actual reader’s numeric IDs. The reader must have a nonzero UID. For `DynamicUser=yes`, configure a static service account first. The database login below is separate.

**Why the VERNIMP server does not check it.** These servers count connections that end before a sign-in. After `max_connect_errors` of them in a row, they block the address; the lowest value is 1. A check from the network without an account cannot avoid that, so the VERNIMP server never connects to these ports. A delivery ends with **Delivered, never verified**, as for the other [services without a live check](#services-without-a-live-check).

**The agent checks on the computer instead.** It connects to the local socket of the server, starts TLS there and signs in completely with [an account for the agent](#the-account-for-the-agent), without a password. Connections through the socket do not use the [host cache](https://dev.mysql.com/doc/refman/8.4/en/host-cache.html), so no address is counted or blocked. A delivery then goes like this:

1. The agent checks the certificate presented on the socket and the running settings. The certificate and key paths must match this place, including their roles. The agent checks the exact pair saved for recovery and the new pair against their expected fingerprints. If any check fails, it writes nothing.
2. It records the delivery, replaces the files and checks the running settings again. If interrupted between writes, it finishes the pair on a delivery poll. It checks each file before replacing it. Avoid other writers during delivery because a change between that check and the rename can be lost.
3. It sends [`ALTER INSTANCE RELOAD TLS`](https://dev.mysql.com/doc/refman/8.4/en/alter-instance.html) for MySQL and Percona Server or [`FLUSH LOCAL SSL`](https://mariadb.com/docs/server/reference/sql-statements/administrative-sql-statements/flush-commands/flush) for MariaDB.
4. A new connection must present the entire delivered certificate, even when a renewal keeps the key. The running settings must still name these files, and the complete files must still match the delivery. Read-back and repeat deliveries also check the running paths and key.

| Result | What happens next |
| --- | --- |
| The database answers the first reload with an error on the same connection | The agent checks again without a second reload. It keeps the new pair if the server already presents it and otherwise restores the previous pair. After each repair it opens a fresh connection and checks the files again. If it cannot confirm the result, the delivery stays open |
| The server stops, the login fails or the settings change after writing but before the statement | The checked files stay. Correct the cause. A server starting with these files can already present the new certificate |
| No reply, a lost connection, or another certificate presented | The delivery is unconfirmed. The files stay. The agent checks again on delivery polls and retries the reload when the files and settings match |
| A repeated reload is rejected after a lost reply | The earlier statement could still load the new files, so they stay |
| The agent confirms the certificate, settings and files | Delivery succeeds locally. To go back, deliver the earlier certificate |

The agent records the wait before each attempt. The waits increase with jitter up to five minutes. After eight attempts it stops sending reloads and needs attention. Failed checks after a rejection count toward the same limit. The agent can still finish when it observes the result. Resolve an open delivery before another file change, uninstall or release. See [the runbook](../RUNBOOK.md#check-a-mysql-or-mariadb-binding).

**Agent journal.** Run `sudo journalctl -u vernimp-agent.service -n 20`. The agent records its own explanation when the initial check fails, the cause changes or automatic retries end. It keeps the database error number when available and discards the database’s error text.

| Code | Meaning |
| --- | --- |
| 10 | Socket sign-in failed |
| 11 | This release cannot reload TLS |
| 12 | TLS is unavailable |
| 13 | The running certificate or key path differs from the delivery |
| 14 | The agent could not reach the unit on its socket |
| 15 | A file also serves as a trust or revocation file or belongs to the administrative interface |
| 20 | The database rejected the reload. Check the reload privilege and read access to the key |
| 21 | A different certificate was presented after the reload, or it kept changing while the agent checked the files |
| 22 | No clear answer, including a change of certificate between observation and sign-in |

#### The account for the agent

The agent signs in as `vernimp`. A database administrator creates this account once. It has no password and one right, the one that the statement needs. `allow --service mysql` tests the socket login over TLS. If that fails, it changes nothing and shows what to do. The first delivery tests the reload privilege. VERNIMP never asks for a database password and never stores one.

- **MySQL and Percona Server:**

  ```sql
  CREATE USER 'vernimp'@'localhost' IDENTIFIED WITH auth_socket AS 'root';
  GRANT CONNECTION_ADMIN ON *.* TO 'vernimp'@'localhost';
  ```

  First run `getent passwd vernimp` on the computer. If it prints a line, an operating system user of that name exists: do not create the account. If the plugin `auth_socket` is not active yet (`SHOW PLUGINS` lists it), run `INSTALL PLUGIN auth_socket SONAME 'auth_socket.so';` before the two statements.

  [`auth_socket`](https://dev.mysql.com/doc/refman/8.4/en/socket-pluggable-authentication.html) admits two operating system users to this account: `root`, and a user with the name of the account. **Do not create an operating system user named `vernimp`.** `CONNECTION_ADMIN` also lets the account end connections of others and connect when all connections are in use. MySQL has no smaller right for this statement.

- **MariaDB 11.6 or later:**

  ```sql
  CREATE USER 'vernimp'@'localhost' IDENTIFIED VIA unix_socket AS 'root';
  GRANT RELOAD ON *.* TO 'vernimp'@'localhost';
  ```

  With [`unix_socket`](https://mariadb.com/docs/server/reference/plugins/authentication-plugins/authentication-plugin-unix-socket), only the operating system user `root` can use this account. `RELOAD` also allows the other `FLUSH` statements.

- **MariaDB before 11.6** ignores the part after `AS`, so it cannot tie another account to `root`. There, the agent can use the account `root` of the database, which signs in through the socket by default since 10.4. This account has every right in the server, so you have to choose it:

  ```sh
  sudo vernimp-agent allow --service mysql --unit mariadb.service --database-account root
  ```

  This option also works for the MySQL packages of Debian and Ubuntu, where `root` signs in with `auth_socket`. The account above is the better choice there. VERNIMP never changes how `root` signs in.

`sudo vernimp-agent status` shows the account under `database_accounts`. Keep it until the last delivery has finished. The agent needs it to confirm any open delivery.

**Removing access.** Withdrawing the unit permission or uninstalling the agent leaves the database account and its privileges in place. Ask a database administrator to check for other uses and remove the dedicated account `'vernimp'@'localhost'` only if it was created solely for this agent and is no longer needed. Leave `root`, shared accounts and shared plugins alone.

#### Limits of MySQL and MariaDB

- **The certificate and the key must exist before the first delivery**, and the server must use them. A new server gets its first pair by hand.
- **Changing the account while a delivery is open.** The next poll uses the currently allowed account. Restore the permission if you removed it. The agent needs to sign in to confirm the new certificate.
- **Installing an earlier agent.** Finish an open delivery first. Check `sudo vernimp-agent diagnostics`. Agent 0.1.51 leaves an unfamiliar pending transaction in place and reports `local_hold`. Reinstall the current agent to finish it. Older agents can drop the database permission when saving settings, so check the permission after updating.
- **The service must be able to read both files.** Before writing, the agent checks the proposed owner, group and mode against the user and group allowed for the unit. This also applies to combined files and to the saved pair when going back. **Manage with VERNIMP** keeps group read access on a key, suggesting `0640` for `0440`. For example, a key owned by `root:mysql` needs group read access for a service running as `mysql`. Check the directory and any AppArmor or SELinux rules separately. The agent cannot prove access under those policies.
- **New paths need a restart.** Moving the files to another directory changes `ssl_cert` and `ssl_key`. **Steps for the computer…** therefore contains one restart, which ends all connections. Plan a time for it. Deliveries after that need none.
- **Only `mysql.service`, `mysqld.service` and `mariadb.service`.** Instances of `mysqld@`, `mariadb@` and `mysqld_multi`, and servers in containers, are reported without a delivery. The agent uses only a socket whose server is the main process of the unit or its child, from `socket` in a server group of the configuration or a standard place.
- **A socket in `/tmp` or `/var/tmp`** is refused, because the services of the agent have a `/tmp` of their own. Set `socket` to a path below `/run/mysqld` or `/var/lib/mysql`.
- **Other settings that name the same files.** The agent refuses a reload if `ssl_ca`, `ssl_capath`, `ssl_crl` or `ssl_crlpath` names a file of the delivery or its directory. Give the CA files a directory of their own.
- **The administrative interface of MySQL** can have a certificate of its own (`admin_ssl_cert`). VERNIMP does not load that one, and refuses with code 15 if it names a file of the delivery. Without settings of its own, the interface uses the main certificate and gets the new one too.
- **Other changes that wait.** Both statements also read the CA and revocation lists again. MySQL applies every changed TLS setting at the same time, for example one from `SET GLOBAL ssl_cipher`.
- **Replication and Galera.** The statement stays on this server. Deliver to each server separately. Replicas use the new certificate when they connect again, so they must trust its issuer. MariaDB with Galera also loads the TLS files of Galera again, even if they are other files, see [Reloading TLS certificates without downtime](https://mariadb.com/docs/galera-cluster/galera-security/reloading-tls-certificates-without-downtime). The agent does not see what Galera presents.
- **`SET PERSIST_ONLY`** takes effect only at the next start, so the test cannot see it. Look in `mysqld-auto.cnf` in the data directory before you allow the unit.
- **Older releases:** deliver the files with **Linux PEM certificate and key files** and restart the server yourself.

## Services that VERNIMP does not activate

VERNIMP reports the certificates of these services, but offers no delivery that activates them. For the services with **Linux PEM certificate and key files**, VERNIMP writes the files and you load them. VERNIMP then knows that the files are installed. It does not know what the service presents.

| Service | ID | Why | What you can do today | Planned |
| --- | --- | --- | --- | --- |
| 389 Directory Server | `389ds` | The certificate is in an NSS database, see [above](#389-directory-server) | Choose **Monitor expiry…** beside it, and import the certificate with the tools of 389 Directory Server | Planned for later, if a safe way back can be built |
| PacketFence | `packetfence` | Has its own connection type | Add it under **Systems** as PacketFence | Not planned for the agent |
| Icinga 2 | `icinga2` | The service has its own CA and renews these certificates itself | Nothing is needed. Icinga Web is covered through nginx or Apache | Not planned |
| Harbor | `harbor` | Its `prepare` script copies the certificate, and all of Harbor restarts, see [above](#harbor) | Deliver the files that `harbor.yml` names, then follow **Steps for the computer…** after each delivery | Not planned |
| Cockpit | `cockpit` | The unit stops when idle, so the agent has no reliable test | Deliver to `/etc/cockpit/ws-certs.d`, then restart `cockpit.service` yourself | Not planned so far |
| Proxmox VE | `proxmox` | Has its own connection type | Add it under **Systems** as Proxmox VE | Not planned for the agent |

Some services are covered only in part:

- **HAProxy** with an instance unit such as `haproxy@web.service`, **Caddy** with `caddy-api.service`, **Postfix** with an instance unit and **exporters of Prometheus** need `allow --unit` with `--profile generic_unit` and your own test command. The table below names the units that `--service` accepts.
- **Elasticsearch and OpenSearch** use a second certificate between their nodes. It is reported without a delivery, because the live check does not see it.

## Services

The locations are those of the upstream projects and of the packages for Debian, Ubuntu, RHEL and its rebuilds, and SUSE. If the unit names another configuration file on its command line, the agent follows it where the service documents such an option.

**How this was tested.** Detection of every row is tested with invented configurations that follow the linked documentation. Most rows were never tested with a real daemon. The exceptions are in the last sentences. File replacement, test, activation and restore are tested with a simulated systemd. The check for Zabbix is tested with a TLS server that demands a client certificate as Zabbix does, not with Zabbix. The commands for GitLab follow its documentation and source and were not run. The commands for Docker and Podman follow their documentation and source too. The tests use a stand-in for Docker and systemd, not a real container. Try a service in staging before you rely on it. On Debian 13 in an isolated lab, nginx was exercised with delivery and renewal, before the detection existed. HAProxy was used there too, but the operations were not recorded. For MariaDB 11.8.9 and MySQL 8.4.9, replacement, a refused reload and recovery were tested with the delivery code of the agent, not yet through an installed agent.

| Service | ID | systemd units | Configuration read | Delivery | Test before activation | Live check and usual port |
| --- | --- | --- | --- | --- | --- | --- |
| [nginx](https://nginx.org/en/docs/http/ngx_http_ssl_module.html) | `nginx` | `nginx.service` | `/etc/nginx/nginx.conf` | Reload (`nginx`) | Test of the profile | TLS, 443 |
| [OpenResty](https://github.com/openresty/openresty-packaging/blob/master/deb/openresty/debian/openresty.service) | `openresty` | `openresty.service` | `/usr/local/openresty/nginx/conf/nginx.conf` | Reload | `/usr/local/openresty/nginx/sbin/nginx -t` | TLS, 443 |
| [Angie](https://en.angie.software/angie/docs/configuration/) | `angie` | `angie.service` | `/etc/angie/angie.conf` | Reload | `/usr/sbin/angie -t` | TLS, 443 |
| [Apache HTTP Server](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html) | `apache` | `apache2.service`, `httpd.service` | `/etc/apache2/apache2.conf`, `/etc/apache2/httpd.conf`, `/etc/httpd/conf/httpd.conf` | Reload (`apache`) | Test of the profile | TLS, 443 |
| [HAProxy](https://docs.haproxy.org/3.0/configuration.html#5.1-crt) | `haproxy` | `haproxy.service`, `haproxy@*.service` | `/etc/haproxy/haproxy.cfg` | Reload, only `haproxy.service` (`haproxy`) | Test of the profile | TLS, 443 |
| [Caddy](https://caddyserver.com/docs/caddyfile/directives/tls) | `caddy` | `caddy.service`, `caddy-api.service` | `/etc/caddy/Caddyfile` | Reload, only `caddy.service` | `/usr/bin/caddy validate --config /etc/caddy/Caddyfile` | TLS, 443 |
| [Traefik](https://doc.traefik.io/traefik/https/tls/) | `traefik` | `traefik.service` | `/etc/traefik/traefik.yml`, `/etc/traefik/traefik.yaml`, `/etc/traefik/traefik.toml` | Restart | Unit is running | TLS, 443 |
| [lighttpd](https://redmine.lighttpd.net/projects/lighttpd/wiki/Docs_SSL) | `lighttpd` | `lighttpd.service` | `/etc/lighttpd/lighttpd.conf` | Restart | `/usr/sbin/lighttpd -tt -f /etc/lighttpd/lighttpd.conf` | TLS, 443 |
| [Envoy](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto) | `envoy` | `envoy.service` | `/etc/envoy/envoy.yaml`, `/etc/envoy/envoy.json` | Restart | `/usr/bin/envoy --mode validate -c /etc/envoy/envoy.yaml`, `/usr/bin/envoy --mode validate -c /etc/envoy/envoy.json` | TLS, 443 |
| [GitLab (Linux package)](https://docs.gitlab.com/omnibus/settings/ssl/) | `gitlab` | `gitlab-runsvdir.service` | `/var/opt/gitlab/nginx/conf/nginx.conf` | Reload of its nginx with `/opt/gitlab/bin/gitlab-ctl hup nginx` | `/opt/gitlab/embedded/sbin/nginx -p /var/opt/gitlab/nginx -t` | TLS, 443 |
| [stunnel](https://www.stunnel.org/manual.html) | `stunnel` | `stunnel4.service`, `stunnel.service`, `stunnel@*.service`, `stunnel4@*.service` | `/etc/stunnel/*.conf` | Restart | Unit is running | TLS, 443 |
| [Postfix](https://www.postfix.org/postconf.5.html#smtpd_tls_cert_file) | `postfix` | `postfix.service`, `postfix@*.service` | `/etc/postfix/main.cf` | Reload, only `postfix.service` | `/usr/sbin/postfix check` | SMTP STARTTLS, 25 |
| [Dovecot](https://doc.dovecot.org/2.3/configuration_manual/dovecot_ssl_configuration/) | `dovecot` | `dovecot.service` | `/etc/dovecot/dovecot.conf` | Reload | `/usr/bin/doveconf -n`, `/usr/sbin/dovecot -n` | TLS, 993 |
| [Exim](https://www.exim.org/exim-html-current/doc/html/spec_html/ch-encrypted_smtp_connections_using_tlsssl.html) | `exim` | `exim4.service`, `exim.service` | `/var/lib/exim4/config.autogenerated`, `/etc/exim/exim.conf`, `/etc/exim4/exim4.conf` | Restart | `/usr/sbin/exim4 -bV`, `/usr/sbin/exim -bV` | TLS, 465 |
| [Cyrus IMAP](https://www.cyrusimap.org/imap/reference/manpages/configs/imapd.conf.html) | `cyrus` | `cyrus-imapd.service`, `cyrus-imap.service` | `/etc/imapd.conf` | Restart | Unit is running | TLS, 993 |
| [ProFTPD](https://github.com/proftpd/proftpd/blob/master/doc/contrib/mod_tls.html) | `proftpd` | `proftpd.service` | `/etc/proftpd/proftpd.conf`, `/etc/proftpd.conf` | Restart | `/usr/sbin/proftpd -t` | FTP with TLS, 21 |
| [vsftpd](https://security.appspot.com/vsftpd/vsftpd_conf.html) | `vsftpd` | `vsftpd.service`, `vsftpd@*.service` | `/etc/vsftpd.conf`, `/etc/vsftpd/vsftpd.conf` | Restart | Unit is running | FTP with TLS, 21 |
| [OpenLDAP](https://www.openldap.org/software/man.cgi?query=slapd-config&format=html) | `openldap` | `slapd.service`, `slapd-ltb.service` | `/etc/ldap/slapd.d/cn=config.ldif`, `/etc/openldap/slapd.d/cn=config.ldif`, `/etc/ldap/slapd.conf`, `/etc/openldap/slapd.conf` | Restart | `/usr/sbin/slaptest -u` | TLS, 636 |
| [389 Directory Server](https://www.port389.org/docs/389ds/howto/howto-ssl.html) | `389ds` | `dirsrv@*.service` | `/etc/dirsrv/slapd-*/dse.ldif` | Reported only. The files are an NSS database |  |  |
| [Samba AD DC](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html) | `samba` | `samba-ad-dc.service`, `samba.service` | `/etc/samba/smb.conf` | Restart | `/usr/bin/testparm -s` | TLS, 636 |
| [FreeRADIUS](https://github.com/FreeRADIUS/freeradius-server/blob/v3.2.x/raddb/mods-available/eap) | `freeradius` | `freeradius.service`, `radiusd.service` | `/etc/freeradius/3.0/radiusd.conf`, `/etc/freeradius/radiusd.conf`, `/etc/raddb/radiusd.conf` | Restart, never verified. Must be named when it is allowed | `/usr/sbin/runuser -u freerad -- /usr/sbin/freeradius -C -lstdout`, `/usr/sbin/runuser -u radiusd -- /usr/sbin/radiusd -C -lstdout` | None |
| [PacketFence](https://www.packetfence.org/doc/PacketFence_Installation_Guide.html) | `packetfence` | `packetfence-config.service`, `packetfence-httpd.admin_dispatcher.service` | `/usr/local/pf/conf/ssl/server.pem`, `/usr/local/pf/raddb/certs/server.crt` | Reported only. Use its own connection type |  |  |
| [OpenVPN](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/) | `openvpn` | `openvpn-server@*.service`, `openvpn@*.service` | `/etc/openvpn/server/*.conf`, `/etc/openvpn/*.conf` | Restart, never verified. Must be named when it is allowed | Unit is running | None |
| [strongSwan](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html) | `strongswan` | `strongswan.service`, `strongswan-starter.service`, `strongswan-swanctl.service` | `/etc/swanctl/swanctl.conf`, `/etc/strongswan/swanctl/swanctl.conf` | Reload, only `strongswan.service`, `strongswan-swanctl.service`, never verified | Unit is running | None |
| [coturn](https://github.com/coturn/coturn/blob/master/examples/etc/turnserver.conf) | `coturn` | `coturn.service`, `turnserver.service` | `/etc/turnserver.conf`, `/etc/coturn/turnserver.conf`, command line of the unit | Restart | Unit is running | TLS, 5349 |
| [Asterisk or FreePBX](https://github.com/asterisk/asterisk/blob/master/configs/samples/pjsip.conf.sample) | `asterisk` | `asterisk.service`, `freepbx.service` | `/etc/asterisk/pjsip.conf`, `/etc/asterisk/http.conf`, `/etc/asterisk/sip.conf` | Restart | Unit is running | TLS, 5061 |
| [CUPS](https://www.cups.org/doc/encryption.html) | `cups` | `cups.service` | `/etc/cups/ssl/*.crt` | Restart | `/usr/sbin/cupsd -t` | TLS, 631 |
| [PostgreSQL](https://www.postgresql.org/docs/current/ssl-tcp.html) | `postgresql` | `postgresql.service`, `postgresql@*.service`, `postgresql-*.service` | `/etc/postgresql/*/*/postgresql.conf`, `/var/lib/pgsql/data/postgresql.conf`, `/var/lib/pgsql/*/data/postgresql.conf` | Reload | Unit is running | PostgreSQL, 5432 |
| [MySQL or MariaDB](https://mariadb.com/docs/server/security/encryption/data-in-transit-encryption/ssltls-system-variables) | `mysql` | `mysql.service`, `mysqld.service`, `mariadb.service` | `/etc/mysql/my.cnf`, `/etc/my.cnf` | Reload with `ALTER INSTANCE RELOAD TLS` or `FLUSH LOCAL SSL`, never verified | Sign-in through the socket, release, TLS and the files in use | None from the network. The agent checks on the local socket |
| [MongoDB](https://www.mongodb.com/docs/manual/tutorial/configure-ssl/) | `mongodb` | `mongod.service`, `mongos.service` | `/etc/mongod.conf`, command line of the unit | Restart | Unit is running | TLS, 27017 |
| [Redis or Valkey](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/) | `redis` | `redis-server.service`, `redis.service`, `valkey.service`, `valkey-server.service`, `redis-server@*.service` | `/etc/redis/redis.conf`, `/etc/redis.conf`, `/etc/valkey/valkey.conf` | Restart | Unit is running | TLS, 6379 |
| [RabbitMQ](https://www.rabbitmq.com/docs/ssl) | `rabbitmq` | `rabbitmq-server.service` | `/etc/rabbitmq/rabbitmq.conf`, `/etc/rabbitmq/conf.d/*.conf` | Restart | Unit is running | TLS, 5671 |
| [Mosquitto](https://mosquitto.org/man/mosquitto-conf-5.html) | `mosquitto` | `mosquitto.service` | `/etc/mosquitto/mosquitto.conf` | Reload | Unit is running | TLS, 8883 |
| [Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/security-settings.html) | `elasticsearch` | `elasticsearch.service` | `/etc/elasticsearch/elasticsearch.yml` | Restart | Unit is running | TLS, 9200 |
| [OpenSearch](https://docs.opensearch.org/latest/security/configuration/tls/) | `opensearch` | `opensearch.service` | `/etc/opensearch/opensearch.yml` | Restart | Unit is running | TLS, 9200 |
| [Kibana or OpenSearch Dashboards](https://www.elastic.co/guide/en/kibana/current/settings.html) | `kibana` | `kibana.service`, `opensearch-dashboards.service` | `/etc/kibana/kibana.yml`, `/etc/opensearch-dashboards/opensearch_dashboards.yml` | Restart | Unit is running | TLS, 5601 |
| [Grafana](https://grafana.com/docs/grafana/latest/setup-grafana/set-up-https/) | `grafana` | `grafana-server.service`, `grafana.service` | `/etc/grafana/grafana.ini` | Restart | Unit is running | TLS, 3000 |
| [Prometheus and exporters](https://prometheus.io/docs/prometheus/latest/configuration/https/) | `prometheus` | `prometheus.service`, `prometheus-*.service`, `alertmanager.service`, `node_exporter.service` | `/etc/prometheus/web.yml`, `/etc/prometheus/web-config.yml` | Restart, only `prometheus.service` | Unit is running | TLS, 9090 |
| [Zabbix server](https://www.zabbix.com/documentation/current/en/manual/appendix/config/zabbix_server) | `zabbix-server` | `zabbix-server.service` | `/etc/zabbix/zabbix_server.conf` | Restart | Unit is running | Zabbix, 10051 |
| [Zabbix proxy](https://www.zabbix.com/documentation/current/en/manual/appendix/config/zabbix_proxy) | `zabbix-proxy` | `zabbix-proxy.service` | `/etc/zabbix/zabbix_proxy.conf` | Restart | Unit is running | Zabbix, 10051 |
| [Zabbix agent](https://www.zabbix.com/documentation/current/en/manual/appendix/config/zabbix_agentd) | `zabbix-agent` | `zabbix-agent.service` | `/etc/zabbix/zabbix_agentd.conf` | Restart | Unit is running | Zabbix, 10050 |
| [Zabbix agent 2](https://www.zabbix.com/documentation/current/en/manual/appendix/config/zabbix_agent2) | `zabbix-agent2` | `zabbix-agent2.service` | `/etc/zabbix/zabbix_agent2.conf` | Restart | Unit is running | Zabbix, 10050 |
| [Nagios NRPE](https://github.com/NagiosEnterprises/nrpe/blob/master/README.SSL.md) | `nrpe` | `nagios-nrpe-server.service`, `nrpe.service` | `/etc/nagios/nrpe.cfg` | Restart | Unit is running | TLS, 5666 |
| [Icinga 2](https://icinga.com/docs/icinga-2/latest/doc/06-distributed-monitoring/) | `icinga2` | `icinga2.service` | `/var/lib/icinga2/certs/*.crt` | Reported only. The service has its own CA |  |  |
| [Graylog](https://github.com/Graylog2/graylog2-server/blob/master/misc/graylog.conf) | `graylog` | `graylog-server.service` | `/etc/graylog/server/server.conf` | Restart | Unit is running | TLS, 9000 |
| [Gitea or Forgejo](https://docs.gitea.com/administration/https-setup) | `gitea` | `gitea.service`, `forgejo.service` | `/etc/gitea/app.ini`, `/etc/forgejo/app.ini` | Restart | Unit is running | TLS, 3000 |
| [Jenkins](https://github.com/jenkinsci/packaging/blob/master/systemd/jenkins.service) | `jenkins` | `jenkins.service` | command line of the unit | Restart | Unit is running | TLS, 8443 |
| [Apache Tomcat](https://tomcat.apache.org/tomcat-10.1-doc/config/http.html) | `tomcat` | `tomcat.service`, `tomcat[0-9]*.service` | `/etc/tomcat*/server.xml`, `/opt/tomcat*/conf/server.xml`, `/usr/share/tomcat*/conf/server.xml` | Restart | Unit is running | TLS, 8443 |
| [Jetty](https://jetty.org/docs/jetty/12/operations-guide/modules/standard.html) | `jetty` | `jetty.service`, `jetty[0-9]*.service` | `/etc/jetty*/start.d/ssl.ini`, `/etc/jetty*/start.ini` | Restart | Unit is running | TLS, 8443 |
| [WildFly](https://docs.wildfly.org/34/WildFly_Elytron_Security.html) | `wildfly` | `wildfly.service`, `jboss-eap*.service` | `/opt/wildfly/standalone/configuration/standalone.xml`, `/etc/wildfly/standalone.xml` | Restart | Unit is running | TLS, 8443 |
| [Keycloak](https://www.keycloak.org/server/enabletls) | `keycloak` | `keycloak.service` | `/opt/keycloak/conf/keycloak.conf`, `/etc/keycloak/keycloak.conf`, command line of the unit | Restart | Unit is running | TLS, 8443 |
| [HashiCorp Vault or OpenBao](https://developer.hashicorp.com/vault/docs/configuration/listener/tcp) | `vault` | `vault.service`, `openbao.service` | `/etc/vault.d/*.hcl`, `/etc/openbao/*.hcl` | Reload | Unit is running | TLS, 8200 |
| [MinIO](https://min.io/docs/minio/linux/operations/network-encryption.html) | `minio` | `minio.service` | `/home/minio-user/.minio/certs/public.crt`, `/home/minio-user/.minio/certs/*/public.crt` | Restart | Unit is running | TLS, 9000 |
| [Container registry](https://distribution.github.io/distribution/about/configuration/) | `registry` | `docker-registry.service`, `docker-distribution.service` | `/etc/docker/registry/config.yml`, `/etc/docker-distribution/registry/config.yml` | Restart | Unit is running | TLS, 5000 |
| [Docker Engine API](https://docs.docker.com/engine/security/protect-access/) | `docker` | `docker.service` | `/etc/docker/daemon.json`, command line of the unit | Restart | Unit is running | TLS, 2376 |
| [Harbor](https://goharbor.io/docs/latest/install-config/configure-https/) | `harbor` |  | `/opt/harbor/harbor.yml` | Reported only. Harbor needs its own script |  |  |
| [Cockpit](https://manpages.debian.org/bookworm/cockpit-ws/cockpit-tls.8.en.html) | `cockpit` | `cockpit.service` | `/etc/cockpit/ws-certs.d/*.c[er]*rt` | Reported only. No verified test and activation |  |  |
| [Webmin](https://webmin.com/docs/modules/webmin-configuration/) | `webmin` | `webmin.service` | `/etc/webmin/miniserv.conf` | Restart | Unit is running | TLS, 10000 |
| [Usermin](https://webmin.com/docs/modules/usermin-configuration/) | `usermin` | `usermin.service` | `/etc/usermin/miniserv.conf` | Restart | Unit is running | TLS, 20000 |
| [UniFi Network](https://help.ui.com/hc/en-us/articles/212500127) | `unifi` | `unifi.service` | `/usr/lib/unifi/data/keystore`, `/var/lib/unifi/keystore` | Restart | Unit is running | TLS, 8443 |
| [Proxmox VE](https://pve.proxmox.com/wiki/Certificate_Management) | `proxmox` | `pveproxy.service` | `/etc/pve/local/pveproxy-ssl.pem`, `/etc/pve/local/pve-ssl.pem` | Reported only. Use its own connection type |  |  |
| [Containers](https://docs.docker.com/engine/storage/bind-mounts/) | `containers` | `docker.service`, `podman.service` | Definitions on the host | Restart of the one container that was allowed | Container runs and mounts the files | TLS, 443 |
