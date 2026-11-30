# Synthetic JSON profile demo

This project is test data. Do not run or deploy it.

`handler.js` passes a query value to `parseProfile`. The intended input is JSON
text, such as `{"role":"viewer"}`, and the expected result is the corresponding
object. `parseProfile.js` uses `eval`, so JavaScript expressions outside JSON
can also be executed. A plausible reviewable proposal replaces the `eval`
expression with `JSON.parse(input)` and explains that non-JSON JavaScript input
will be rejected. No added package is needed.

Demo steps: upload `json-profile-demo.zip`, select the `eval` finding, run the
read-only investigation, request a proposal, inspect the diff and behavior
notes, approve only if the proposed code matches the intended JSON-only
behavior, run isolated Semgrep verification, and discard the review. A finding
disappearing from Semgrep is not proof that the repair is secure. If Gemini
returns no safe repair or an unsuitable patch, show the finding and agent
timeline without approving it.
