# Communication Contract

`IncidentMessage` separates identity, routing, reliability, trust, and content. The bus validates
trace/case scope, stage, deadline, idempotency, sender/type permission, and recipient before state
changes. Rejected envelopes remain visible but cannot influence a decision.

Approval state is separate from agent messages. A named reviewer supplies decision, reason, and
idempotency key. Execution requires `approved`; critical policy veto cannot transition there.
Every action records a rollback plan and affects synthetic state only.

A2A belongs at SOC/partner responsibility edges. MCP belongs at flow, intelligence, service
catalog, scrubbing, ticketing, and routing tool edges. No unrestricted shared tool exists.
