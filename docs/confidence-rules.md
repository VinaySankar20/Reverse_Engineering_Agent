# Confidence rules

Every finding has a score from 0 to 100, a label and a short reason. The score
always comes from one of the rules below (its `rule_id` is stored with the
finding and shown in the report). Code may lower a rule's score, for example
when a fingerprint pattern says it is only 50% reliable, but never raise it
above the rule's cap.

## Labels

| Label     | Score  | Meaning |
|-----------|--------|---------|
| confirmed | 90–100 | Directly observed in collected data |
| likely    | 60–89  | Strong indirect evidence |
| guess     | 0–59   | Inference without direct evidence |

Claims about the hidden backend (databases, queues, internal services) are
guesses unless a response directly shows them.

## Rules

<!-- Each rule is a level-3 heading with its id in backticks. A test checks this list
     matches the rules registered in code. -->

### `observed.direct`
Default 95, cap 100. The fact is directly visible in collected data, for
example a request that was made, or a header that names a product.

### `inferred.backend`
Default 40, cap 59. A claim about the hidden backend with no direct trace in
collected data. Always a guess.
