# Test VMs: Rocky 9 and 10 as QEMU/KVM guests, SELinux enforcing in their own kernels. The host only passes
# /dev/kvm. Built and started by tools/lab.sh; see testvm/README.md.
FROM registry.fedoraproject.org/fedora:latest

RUN dnf -y install         qemu-system-x86-core qemu-img genisoimage         openssh-clients curl procps-ng iproute     && dnf clean all

COPY bin/ /usr/local/bin/
RUN chmod 0755 /usr/local/bin/*

ENTRYPOINT ["/usr/local/bin/entrypoint"]
