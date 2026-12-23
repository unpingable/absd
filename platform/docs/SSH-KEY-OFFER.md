# First SSH key from a LAN workstation

On a fresh private installation with ssh-enroll (AL or later), run this on the client with its own
Ed25519 public key. Replace ABSD_IP with the installed computer’s address.

    python3 scripts/offer-ssh-key.py ABSD_IP ~/.ssh/id_ed25519.pub

At the authenticated ABSD console run `ssh-enroll CLIENT_IP` using the
address the client prints. Alternatively serve a single public key at
`/key` and use `ssh-enroll CLIENT_IP:PORT`, or use `ssh-enroll file PATH`
for a public key already on disk. Never transfer the private key.

Compare the complete SHA256 fingerprint against `ssh-keygen -lf ~/.ssh/id_ed25519.pub`
on the trusted client. HTTP cannot establish identity. On a match use
`ssh-enroll confirm CODE` with the displayed digits within three minutes.
Otherwise run `ssh-enroll cancel`. Confirmation enrolls the first ordinary
operator key and requests SSH startup. Check the host fingerprint shown
locally at first connection. If the key was committed but startup failed,
run `ssh-enroll start`. Existing keys and management access are unchanged.

[Private development policy](PRIVATE-LAN.conf) permits operator-directed
local outbound connections to numeric private IPv4 destinations on any
nonzero port. C11 also permits a single local echo with `net ping LAN_IP` for a directly attached private peer. Existing explicit address rules still take precedence.
Use on a trusted LAN. This changes neither incoming access nor the remote
shell policy. Existing installations retain their own policy.

## Earlier AK images only

Use this workaround on an installed system when there is no secure file
transfer yet. You need a trusted local console, the intended client at
hand and a quiet machine with no other configuration writers. The temporary
policy **persists across reboot** until restored. It interrupts application
connections and lets explicitly networked local commands reach one LAN
endpoint. It does not grant remote sessions that access.

Only use this recipe for an empty operator key list and the exact factory
DHCP policy below. It replaces both lists in full. For a customized system
preserve your own policies and use the [console guide](LOCAL-CONSOLE.md).
Use unused names for the three files below in the operator's home directory.
Never serve a home directory or copy a private key.

## Check the starting point on ABSD

Run `config show authorized-keys` and `config show net-access`. Require
`# No remote keys enrolled`, a stable live configuration with matching
stored-good and observed-active generations, and exactly these policy lines.

```text
absd-net-access/1
resolver dhcp
allow any 80 443 for remote
allow any 80 443 for local
bytes 67108864
```

Prepare the restoration file **before making any change**. Check it
line for line against the output above. Validation alone cannot tell
whether a different valid policy was intended.

```sh
cd /home/operator
printf 'absd-net-access/1\nresolver dhcp\nallow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\n' > original
cat original
config check net-access original
```

## Offer the public key from the client

Run the following from the platform checkout on the client, replacing
ABSD_IP with the installed computer's LAN IPv4 address. The script is
standalone and only needs Python 3.

```sh
python3 scripts/offer-ssh-key.py ABSD_IP ~/.ssh/id_ed25519.pub
```

The helper listens on the selected LAN interface, port 8080, for up
to ten minutes or one response. It accepts only the indicated source
address. It serves one normalized Ed25519 public line without comments.
Compare against the digest it displays, which can differ from that of
the original file. An address check does not authenticate the transfer.

## Fetch at the ABSD console

Replace CLIENT_IP with the address printed by the helper. The numbers
2, 4 and 6 below are example configuration revisions from a fresh install.
Use the revision from the immediately preceding show. Stop if someone
else changed the configuration. Run commands individually.

```sh
echo absd-net-access/1 > one
echo allow CLIENT_IP 8080 for local >> one
cat one
config check net-access one
config show net-access
config apply 2 net-access one
config show net-access
net fetch http://CLIENT_IP:8080/key offer
sha256sum offer
```

**Restore even if the download failed or you were interrupted.** Check
that the temporary policy is still yours. If the outcome is uncertain,
inspect the active generation before any further change.

```sh
config show net-access
config apply 4 net-access original
config show net-access
```

Require the original policy and a stable live state. Compare all 64 hex
digits against the client's display. On failure or mismatch stop here.
HTTP is unauthenticated. Do not run downloaded commands.

## Enable the operator

Check the file again immediately before approval. Use only the same
verified public line. Do not proceed if any prior keys appeared.

```sh
config check authorized-keys offer
config show authorized-keys
sha256sum offer
config apply 6 authorized-keys offer
config show authorized-keys
svc status sshd
```

If offline, use the reported service generation (1 below). Verify the
host fingerprint locally before accepting a first connection as described
in [Enabling SSH](LOCAL-CONSOLE.md#enabling-ssh-after-local-installation).

```sh
svc start sshd@1
net-status
grep SHA256 /var/log/sshd
```

Once listening, connect from the client with `ssh operator@ABSD_IP`.
After verification remove only the temporary original, one and offer
files that you created. This procedure grants no management key.
