# AWS Emulator container for ace-rs's local AWS development stack (PLAN.md 8.11, 0007).
# Always installs the latest LTS package (never pinned), binds aws-emulator on loopback
# 127.0.0.1:9297 with telemetry off, creates the versioned S3 bucket, and proxies internal Compose
# traffic on 0.0.0.0:4566 over verified HTTPS using the generated ca.pem.
FROM public.ecr.aws/amazonlinux/amazonlinux:2023-minimal
ARG TARGETARCH
RUN case "$TARGETARCH" in arm64) a=aarch64 ;; amd64) a=x86_64 ;; *) exit 1 ;; esac \
    && microdnf install -y python3 \
    && microdnf clean all \
    && curl -fsSLo /tmp/aws-emulator.rpm \
       "https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-$a.rpm" \
    && rpm -i /tmp/aws-emulator.rpm && rm /tmp/aws-emulator.rpm \
    && mkdir -p /home/emulator/.aws/emulator/9297 && chown -R 1000:1000 /home/emulator
COPY entrypoint.py /usr/local/bin/aws-emulator-entrypoint
RUN chmod 755 /usr/local/bin/aws-emulator-entrypoint
USER 1000
ENV HOME=/home/emulator
ENV PATH=/opt/aws-emulator/bin:$PATH
ENV EMULATOR_TELEMETRY=off
EXPOSE 4566
ENTRYPOINT ["/usr/local/bin/aws-emulator-entrypoint"]
