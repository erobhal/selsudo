# Build container per target platform. Policy is built and verified against the target's own
# selinux-policy-devel. The kernel's SELinux is not needed: semodule -n works offline.
#   docker build --build-arg EL=9  -t selsudo-build-el9  - < build/Dockerfile
#   docker build --build-arg EL=10 -t selsudo-build-el10 - < build/Dockerfile
# tools/lab.sh build does both.
ARG EL=9
FROM docker.io/rockylinux/rockylinux:${EL}

RUN dnf -y install dnf-plugins-core \
    && dnf config-manager --set-enabled crb \
    && dnf -y install \
        selinux-policy-targeted selinux-policy-devel \
        policycoreutils policycoreutils-python-utils policycoreutils-devel \
        checkpolicy setools-console python3-setools \
        python3 python3-pyyaml python3-pytest \
        make m4 tar \
    && dnf clean all

RUN ls -d /var/lib/selinux/targeted/active/modules \
    && ls /etc/selinux/targeted/policy/policy.*

WORKDIR /workspace
CMD ["sleep", "infinity"]
