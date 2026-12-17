# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# The builder and the runtime image share the same Debian release (trixie), so
# the MIT Kerberos libraries copied from the builder match the runtime glibc.
FROM docker.io/library/rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder

# - libkrb5-dev, libclang-dev: libgssapi-sys generates its bindings with
#   bindgen from the MIT Kerberos headers.
# - pkg-config: libgssapi-sys locates MIT Kerberos with it. Its fallback search
#   ignores the Debian multiarch library directory.
# - make: tikv-jemalloc-sys builds jemalloc from source.
# The versions are not pinned: the trixie repository only keeps the latest
# point release, so pinned versions would break the build after an update.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libclang-dev libkrb5-dev make pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# With --path, cargo install reuses the workspace target directory, so the
# cache mount speeds up rebuilds. --no-track keeps the .crates.toml and
# .crates2.json tracking files out of the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo install --locked --no-track --path . --root /out/usr/local \
        --bin factory-backend --bin healthcheck

# Shared libraries needed by libgssapi_krb5 that distroless/cc does not ship.
# The multiarch directory depends on the target platform.
# The status of the package of each library is recorded in status.d, as
# distroless does for its own packages, so that image scanners and SBOM tools
# see these packages and their versions.
RUN libdir="/usr/lib/$(gcc -print-multiarch)" \
    && statusdir=/out/var/lib/dpkg/status.d \
    && mkdir -p "/out${libdir}" "${statusdir}" \
    && for lib in libgssapi_krb5.so.2 libkrb5.so.3 libk5crypto.so.3 \
        libkrb5support.so.0 libcom_err.so.2 libkeyutils.so.1; do \
        cp -L "${libdir}/${lib}" "/out${libdir}/" \
        && owner="$(dpkg-query --search "${libdir}/${lib}")" \
        && pkg="${owner%%:*}" \
        && dpkg-query --status "${pkg}" > "${statusdir}/${pkg}" \
        || exit 1; \
    done

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

COPY --from=builder /out/ /

# Listen on all interfaces so the port can be published. The healthcheck binary
# reads the same variable to find the port.
ENV FACTORY_BACKEND_LISTEN=0.0.0.0:8080
# Keep the Kerberos tickets obtained from the client keytab in the process
# memory (see docs/ldap.md).
ENV KRB5CCNAME=MEMORY:

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/healthcheck"]

ENTRYPOINT ["/usr/local/bin/factory-backend"]
