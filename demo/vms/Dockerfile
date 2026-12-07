# The two demo targets: Rocky 9 and Rocky 10 as persistent QEMU/KVM guests, each with its own kernel and
# SELinux enforcing. Based on the test VM image (testvm/, tools/lab.sh build), which has QEMU and genisoimage.
ARG TESTVM_IMAGE=selsudo-testvm
FROM ${TESTVM_IMAGE}:latest

RUN dnf -y install nmap-ncat openssl && dnf clean all

COPY demo-vms /usr/local/bin/demo-vms
RUN chmod 0755 /usr/local/bin/demo-vms

ENTRYPOINT ["/usr/local/bin/demo-vms"]
