# State-read discovery checks

`reads.py profile INPUT.json` returns the earliest wave for each read and summarizes its width and accounted bytes. Its input contains a `dependencies` object mapping each read ID to its prerequisite read IDs, an `evidence` object mapping each read to packet-scoped emitted item IDs, and a `sizes` object mapping those item IDs to their byte lengths. Use `null` for unavailable evidence. One item's size contributes once per wave, so use separate IDs for material emitted in separate packets. Supply the packet framing as emitted items if the result is meant to include it.

`reads.py coverage INPUT.json` takes an array of read-set observations with `call_id`, `block_hash`, `parent_hash`, `status` and `keys`. The call ID binds the method and arguments excluding the block selector. A complete observation records distinct state-read identities. The output compares a complete observation with that call's observation at its immediate parent. It reports intervening missing and incomplete observations explicitly.

`reads.py self-check` compares both wave and byte accounting with exhaustive schedules and assignments on all forward-edge DAGs with up to four reads.
