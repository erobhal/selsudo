# Demo admin server: OpenLDAP, OpenVox server, SSH and the selsudo build. No systemd.
# Build context is the repository root (demo/compose.sh build). The selsudo build runs in chroots made from
# the build images (tools/lab.sh build), so each target is built against its own selinux-policy-devel.
ARG BUILD_IMAGE=selsudo-build
FROM ${BUILD_IMAGE}-el9:latest AS el9root
FROM ${BUILD_IMAGE}-el10:latest AS el10root

FROM docker.io/rockylinux/rockylinux:9

RUN dnf -y install epel-release \
        https://yum.voxpupuli.org/openvox8-release-el-9.noarch.rpm \
    && dnf -y install \
        openvox-server openvox-agent \
        openldap-servers openldap-clients \
        openssh-server openssh-clients sshpass \
        openssl sudo procps-ng iproute hostname util-linux nano less \
    && dnf clean all

# puppet-selinux (and stdlib, its dependency) for the environment.
# The version comes from tools/lib.sh through demo/compose.sh build.
ARG PUPPET_SELINUX_VERSION
RUN test -n "$PUPPET_SELINUX_VERSION" \
    && /opt/puppetlabs/bin/puppet module install --target-dir /opt/demo/modules \
        --version "$PUPPET_SELINUX_VERSION" puppet-selinux

COPY --from=el9root / /opt/build/el9/
COPY --from=el10root / /opt/build/el10/

RUN useradd -m demoadmin \
    && echo 'demoadmin ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/demoadmin \
    && chmod 0440 /etc/sudoers.d/demoadmin

COPY src /opt/selsudo/src
COPY examples /opt/selsudo/examples
COPY puppet /opt/selsudo/puppet
COPY demo/admin/puppet /opt/demo/puppet
COPY demo/admin/bin/ /usr/local/bin/
RUN chmod 0755 /usr/local/bin/*

ENTRYPOINT ["/usr/local/bin/demo-entrypoint"]
