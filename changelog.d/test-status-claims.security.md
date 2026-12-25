- MCP agent parser: `WITH ... DELETE FROM users` (also with the `DELETE` inside the `WITH`) counts as a destructive command,
  and "truncate logs" in the `query` of a tool such as `query_logs` no longer does. The price, named in
  `docs/guides/agent-monitoring.md`: a `DELETE FROM users` sent to a tool named `query_data` is missed.
  `services/ws2-normalization/parsers/test_mcp_agent.py`.
