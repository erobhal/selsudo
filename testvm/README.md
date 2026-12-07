# Test VMs (`testvm/`)

Rocky 9 and 10 run as QEMU/KVM guests inside one container, with SELinux enforcing in the guests' own
kernels. Nothing changes on the Docker host apart from `/dev/kvm` being passed to the container. The live tests
(`tools/live-test.sh`) and the demo targets (`demo/vms`, built on this image) use it.

The VM images are never in the repository: `fetch-image` downloads Rocky's GenericCloud images into a
volume and checks them against Rocky's `CHECKSUM`.

## Setting it up

From the repository root, on a host with Docker and `/dev/kvm` (or a workstation with `SELSUDO_HOST` set,
see `tools/lib.sh` and `tools/local.env.example`):

```bash
tools/lab.sh build        # images selsudo-build-el9, selsudo-build-el10, selsudo-testvm
tools/lab.sh up           # network selsudo-lab, volumes, container selsudo-testvm
tools/lab.sh fetch el9    # about 1 GB each
tools/lab.sh fetch el10
tools/lab.sh status
```

| Name (default) | What |
|---|---|
| `selsudo-testvm` | the container; `--restart unless-stopped`, 8 GB, 4 CPUs (`TESTVM_MEMORY`, `TESTVM_CPUS`) |
| `selsudo-lab` | its network; the live tests' throwaway LDAP and OpenVox servers join it |
| `selsudo-vm-images` | volume: base images `el9.qcow2`, `el10.qcow2` and Rocky's checksum files `CHECKSUM.el9`, `CHECKSUM.el10` |
| `selsudo-lab-keys` | volume: the SSH key for the VMs, made by the container on first start |

Every name, and the sizes (`TESTVM_MEMORY`, `TESTVM_CPUS`), can be changed in `tools/local.env`.

## Commands in the container

| Command | Does |
|---|---|
| `fetch-image el9\|el10` | downloads and checks a base image |
| `vm-start el9\|el10` | starts a clean VM from the base image (30 to 60 s); a VM left running is discarded first |
| `vm-ssh el9\|el10 [command]` | runs a command in the VM as `tester` (passwordless `sudo`), stdin passed through |
| `vm-stop el9\|el10` | stops the VM and discards all changes; harmless when none runs |

For example `docker exec -it selsudo-testvm vm-ssh el9` (on the Docker host) for a shell. `tester` is just for
setting tests up. The tests create the accounts that the roles apply to.

## What a guest provides

| | el9 | el10 |
|---|---|---|
| Base image | Rocky 9 GenericCloud | Rocky 10 GenericCloud |
| SELinux | enforcing, targeted, MLS | enforcing, targeted, MLS |
| sudo | with SELinux RBAC support | with SELinux RBAC support |

Each VM gets 2 CPUs and 3 GB. The guests reach the internet through QEMU user networking (for `dnf`) and
can reach other containers on `selsudo-lab` by their IP address. SSH is forwarded to port 2209 or 2210 inside
the container only; nothing is published on the host. The base images lack `setools-console` and
`selinux-policy-devel`; tests install them when needed.

## Why an overlay layer

`vm-start` puts a qcow2 layer on top of the base image and `vm-stop` discards it. Since `semodule -i`,
`semanage` and `restorecon` make permanent changes to the guest, each test run has to start from a clean
machine.

## Limitations

- Base images are checked against Rocky's `CHECKSUM` from the same server. This catches broken downloads, but it
  won't help if the server itself has been tampered with.
- KVM is needed; hosted CI runners usually have none, so the live tests are run by hand.
