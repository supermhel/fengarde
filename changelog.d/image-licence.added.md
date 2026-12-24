- Service images: every `services/*/Dockerfile` now sets `org.opencontainers.image.licenses=Apache-2.0`
  and copies `LICENSE` to `/usr/share/licenses/fengarde/LICENSE` (OpenSSF Baseline OSPS-LE-03.02).
  `tools/test_image_licence.py`, part of the gate, reads the Dockerfiles and fails if either line is
  missing, also for a new service, or if a `.dockerignore` or a narrower build context in a compose
  file or workflow would leave `LICENSE` out. It builds nothing: no image was built for this change, and images
  released before it were built without these lines.
