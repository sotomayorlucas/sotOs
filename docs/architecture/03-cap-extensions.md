# Capability extensions

> Empty. Pendiente diseño formal en TLA+ y discusión con Diego antes de comprometer una API.

Working hypothesis: a "transactional cap" derived from an original cap, valid only while the underlying STO transaction is in ACTIVE/COMMITTED state. Revoked automatically on ABORT.
