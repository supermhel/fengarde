- **The console no longer ships the demo's recording.** The normal build, the one in the Docker image, still made the
  demo's two files: the recording with the code that answers from it (930 KB) and the demo bar (5 KB). No page loaded
  them, but they were in the image and could be fetched by name. The guide said that the build contains none of it; now
  that is true, and `python tools/check_console_build.py --normal` fails when any of it comes back. The published demo is
  byte for byte the same.
