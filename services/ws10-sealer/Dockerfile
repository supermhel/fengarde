FROM python:3.12-slim@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de
WORKDIR /app
COPY services/shared /app/shared
COPY services/ws10-sealer /app/ws10-sealer
RUN pip install --no-cache-dir --require-hashes -r /app/ws10-sealer/requirements.txt
ENV PYTHONPATH=/app
ENV BUS_BACKEND=redis
# Security-adversarial #2 (2026-07-29 audit) convention: drop root before running.
# The two mount points exist in the image, owned by the app user with mode 0700, so a new named
# volume mounted there starts with that owner (seal-log: the per-tenant logs; seal-key: the
# signing key, written once by keygen.py and mounted read-only into the sealer).
RUN groupadd --system app && useradd --system --gid app --uid 10001 --no-create-home app \
    && mkdir -p /var/lib/fengarde/seal /run/fengarde/seal-key \
    && chown -R app:app /app /var/lib/fengarde/seal /run/fengarde/seal-key \
    && chmod 0700 /var/lib/fengarde/seal /run/fengarde/seal-key
USER app
WORKDIR /app/ws10-sealer
# OSPS-LE-03.02: the licence travels with the image (tools/test_image_licence.py checks both lines).
LABEL org.opencontainers.image.licenses="Apache-2.0"
COPY LICENSE /usr/share/licenses/fengarde/LICENSE
CMD ["python", "main.py"]
