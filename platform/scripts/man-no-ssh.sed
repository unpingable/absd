# The names a no-SSH image's own programs print and read, applied to the
# manual's sources when scripts/render-man.sh renders manpages-no-ssh/.
# Each rule is a rename the build itself makes (fsd/src/journal.rs,
# fsd/src/config_components.rs, served-core/src/presentation.rs,
# served-core/src/local_auth.rs), so a page shows the command an operator of
# that image would type. A page that needs more than renames has its own
# source under man/no-ssh/. The renderer then refuses any page that still
# names an SSH program or path (scripts/image_flavor.py).
s|/etc/sshd\.conf|/accounts/remote.conf|g
s|^\.Xr sshd\.conf 5|.Xr config 8|
s|Xr sshd\.conf 5|Xr config 8|g
s|sshd\.conf(5)|config(8)|g
s|sshd\.conf|remote.conf|g
s|/ssh/authorized_keys|/accounts/authorized_keys|g
s|/ssh/local-login|/accounts/local-login|g
s|service\.sshd|service.served|g
s|/var/log/sshd|/var/log/served|g
s|via=sshd-session-channel|via=served-session-channel|g
s|SSHD authentication|remote-transport authentication|g
s|sshd|served|g
# The SFTP worker is not installed; general pages that mention it say whose
# it is instead of pointing at a page this manual does not have.
s|^\.Xr absd-sftp 8|.No the file-transfer worker of an SSH image|
s|absd-sftp|the SSH image's file-transfer worker|g
