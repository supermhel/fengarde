- MCP agent parser: `WITH ... DELETE FROM users` (also with the `DELETE` inside the `WITH`) counts as a destructive command,
  and "truncate logs" in the `query` of a tool such as `query_logs` no longer does. The price, named in
  `docs/guides/agent-monitoring.md`: a bare `TRUNCATE users` sent to a tool named `query_data` is missed; `DELETE FROM` is not.
  `services/ws2-normalization/parsers/test_mcp_agent.py`.
- MCP agent parser: a database tool (`postgres`, `execute_sql`, `run_query`) is read in every argument: `DELETE FROM users` counts
  in `q`, `input`, `text`, `code` or any other, a bare `TRUNCATE users` in those four and in `query`.
