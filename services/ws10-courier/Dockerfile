FROM python:3.12-slim@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de
WORKDIR /app
COPY services/shared /app/shared
COPY services/ws10-courier /app/ws10-courier
RUN pip install --no-cache-dir --require-hashes -r /app/ws10-courier/requirements.txt
ENV PYTHONPATH=/app
# Drop root before running. The user has the sealer's uid (10001): the store that this image reads (read-only) belongs
# to it, mode 0700. seal-outside, the courier's own volume, exists in the image with that owner and mode, so a new
# named volume mounted there starts with them.
RUN groupadd --system app && useradd --system --gid app --uid 10001 --no-create-home app \
    && mkdir -p /var/lib/fengarde/seal /var/lib/fengarde/seal-outside /run/fengarde/seal-outside \
    && chown -R app:app /app /var/lib/fengarde/seal-outside \
    && chmod 0700 /var/lib/fengarde/seal-outside
USER app
WORKDIR /app/ws10-courier
# OSPS-LE-03.02: the licence travels with the image (tools/test_image_licence.py checks both lines).
LABEL org.opencontainers.image.licenses="Apache-2.0"
COPY LICENSE /usr/share/licenses/fengarde/LICENSE
CMD ["python", "main.py"]
