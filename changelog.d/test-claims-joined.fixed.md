- `tools/test_claim_guards.py`: the check that Kafka is no bus backend now calls `Bus()` for each backend name; before, a
  branch such as `if "kafka" in backend` stayed green.
- `tools/test_shipping_proof.py`: a changed Lua script or parsers file of a Fluent Bit recipe turns the recorded runs red,
  as a changed main config already did.
