- `services/ws1-collectors/test_client_cert_identity.py` no longer depends on how fast the server's connection
  threads run. It waits for the server to free the per-address slots before the POST that must pass, and for
  alpha's frames to be produced before beta connects. Both races were reproduced by slowing one server step
  down. No product code changed.
