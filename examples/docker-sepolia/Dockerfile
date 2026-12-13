ARG WALLET_IMAGE=agent-wallet-sepolia-core
FROM ${WALLET_IMAGE} AS core
FROM busybox:1.37.0-musl
COPY --from=core /usr/local/bin/walletd /usr/local/bin/walletd
COPY --from=core /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=core /usr/share/doc/walletd /usr/share/doc/walletd
RUN mkdir -p /etc/walletd /var/lib/walletd /var/lib/walletd.recovery-packages /run/walletd /run/unseal \
    && chown 31001:31003 /var/lib/walletd /var/lib/walletd.recovery-packages /run/walletd /run/unseal \
    && chmod 0700 /var/lib/walletd /var/lib/walletd.recovery-packages /run/unseal \
    && chmod 0710 /run/walletd
USER 31001:31003
ENTRYPOINT ["/usr/local/bin/walletd"]
