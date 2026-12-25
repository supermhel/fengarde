- `tools/shipping_proof.py` runs every Linux shipping config with the shipper's own image, takes ws1 away for 60 seconds
  (connections refused, or packets dropped) and checks the relay bindings; raw output in `docs/reports/shipping-proof/`.
  `tools/test_shipping_proof.py` in the gate holds configs, records and pages together. Not covered: the Windows config,
  full buffers.
