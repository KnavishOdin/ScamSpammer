# Preparing the Windows analysis VM (VM backend)

The VM backend is **experimental**. These are the one-time steps it expects.

## 1. An isolated libvirt network

Create a network with **no `<forward>` element**, so the guest has no route off the host:

```xml
<network>
  <name>scamspammer-isolated</name>
  <bridge name="virbr-ss" stp="on" delay="0"/>
  <ip address="10.77.0.1" netmask="255.255.255.0"/>
</network>
```

```sh
virsh net-define scamspammer-isolated.xml && virsh net-start scamspammer-isolated
```

ScamSpammer checks this before every run and refuses to start if the network forwards.

## 2. A sinkhole on that network

Run the sinkhole on the host side of the bridge so the guest's traffic lands on it:

```sh
docker run -d --name ss-vm-sinkhole --network host --cap-add NET_BIND_SERVICE \
  -v /srv/sinkhole:/out scamspammer/sinkhole:latest --ip 10.77.0.1 --out /out
```

Note that `--network host` here binds the sinkhole on every host interface; use a
host firewall to accept connections only from `virbr-ss`. Empty `/srv/sinkhole` between
runs, and pass `--vm-sinkhole-dir /srv/sinkhole` to `scamspammer detonate`.

## 3. The guest

- Windows 10/11, with a single NIC on `scamspammer-isolated`, static IP `10.77.0.10`,
  gateway and DNS `10.77.0.1`.
- A local user `victim` (the decoy profile is copied to `C:\Users\victim`).
- [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) installed with a
  config that logs event IDs 1, 3, 11, 12, 13, 14, 22 and 23.
- The QEMU guest agent installed and running (from the virtio-win ISO).
- Windows Defender real-time protection and automatic sample submission turned off,
  Windows Update disabled.
- Then shut it down and take a snapshot named `clean`.

## 4. Run

```sh
scamspammer detonate <sha256> --backend vm --vm-domain win10-analysis \
  --vm-network scamspammer-isolated --vm-sinkhole-dir /srv/sinkhole
```

Each run reverts to `clean`, copies in the decoy profile and the sample, runs it once,
exports Sysmon events, then powers off and reverts again.
