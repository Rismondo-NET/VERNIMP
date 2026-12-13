#!/bin/sh
# Run as root before the external backup freezes the filesystem.
exec systemd-run --quiet --wait --collect --pipe \
  --property=Type=oneshot --property=User=vernimp --property=Group=vernimp \
  --property=WorkingDirectory=/var/lib/vernimp --property=SyslogIdentifier=vernimpd-backup \
  --property=UMask=0077 --property=LimitNOFILE=8192 \
  --property=LoadCredential=kek:/etc/vernimp/kek \
  --property=StateDirectory=vernimp --property=StateDirectoryMode=0750 \
  --property=ProtectSystem=strict --property=ProtectHome=yes --property=PrivateTmp=yes \
  --property=NoNewPrivileges=yes --property=CapabilityBoundingSet= --property=AmbientCapabilities= \
  --property=RestrictAddressFamilies=AF_UNIX --property=LockPersonality=yes \
  --property=MemoryDenyWriteExecute=yes --property=RestrictRealtime=yes \
  --property=RestrictSUIDSGID=yes --property=RestrictNamespaces=yes \
  --property=SystemCallArchitectures=native --property=SystemCallFilter=@system-service \
  '--property=SystemCallFilter=~@privileged @resources' --property=SystemCallErrorNumber=EPERM \
  /opt/vernimp/current/vernimpd backup -external-hook \
    -config /etc/vernimp/vernimpd.json -out /var/lib/vernimp/backups
