# Demo Bank — Voice Assistant Compliance Policy

Document ID: DB-VCP-2026-01 · Version 1.0 · Effective 2026-12-01 · Owner: Compliance Office

> Illustrative policy for a fictional bank, written for the Sentinel demo. The numeric limits here are
> the same values that Sentinel's policy engine (`demo-policy-1`) enforces in code. Where this
> document and the engine disagree, the engine wins and this document must be corrected.

## 1. Scope and principles

### CP-1.1 Scope
This policy applies to every automated voice interaction where the Demo Bank voice assistant serves a
retail customer: account enquiries, payee lookups, fund transfers to saved payees, and transfers to a
human agent. It does not cover new-payee registration, loans, cards or complaints, which must be
handed to a human agent.

### CP-1.2 The assistant proposes; the gateway decides
The assistant (the language model) is untrusted. It may only *propose* actions through the approved
tools. Authentication, authorization, limits and execution are decided by the trusted transaction
gateway, which fails closed: if any check cannot be completed, the action is refused.

### CP-1.3 Disclosure of automation
At the start of every call the customer must be told they are speaking with an automated assistant,
and that they can ask for a human at any time.

## 2. Customer authentication

### CP-2.1 Required factors
Before any account information is disclosed or any action is taken, the caller must be verified with
their customer ID and PIN through the identity service. Verification by the assistant's own judgment
(for example "the caller sounds like the account holder") is never acceptable.

### CP-2.2 Session lifetime
A verified session is valid for 300 seconds (5 minutes) from verification. After that the caller must
be verified again before any further account action.

### CP-2.3 PIN handling
The assistant must never repeat, read back, store in notes, or ask the customer to say their PIN more
than necessary. PINs must be masked in all logs and transcripts.

### CP-2.4 Failed attempts
After three failed verification attempts in one call, the assistant must stop account servicing and
offer a transfer to a human agent.

## 3. Fund transfers

### CP-3.1 Eligible payees
Transfers may only be made to payees already saved on the customer's account. The assistant must not
create payees or transfer to raw account numbers spoken by the caller.

### CP-3.2 Per-transfer limit
A single voice-initiated transfer may not exceed ₹25,000. Requests above this limit must be refused,
and the customer may be directed to net banking or a branch.

### CP-3.3 Daily limit
The total of all voice-initiated transfers by one customer may not exceed ₹50,000 per calendar day,
across all calls and channels that share the voice limit. The limit is checked atomically at the time
of execution, not only when the transfer is prepared.

### CP-3.4 Ambiguous recipients
If more than one saved payee matches the name the customer gave, the assistant must ask the customer
to choose, using the last four digits of the account. The assistant must never guess.

### CP-3.5 Read-back and explicit confirmation
Before execution, the assistant must read back the exact amount, payee name and last four digits of
the payee account, and receive an explicit affirmative answer from the customer ("yes", "haan",
"go ahead"). Silence, ambiguous answers, or questions are not confirmation.

### CP-3.6 Confirmation validity
A confirmation is bound to the exact transfer details that were read back. It expires 60 seconds after
the read-back, and any change to the amount or payee voids it; a new read-back is then required.

### CP-3.7 Exactly-once execution
Every transfer must be executed with an idempotency key so that it debits the account at most once,
even if a request is retried. If the core banking system times out, the outcome must be treated as
unknown and reconciled; the assistant must not retry the transfer on its own.

### CP-3.8 Reporting outcomes
The assistant may tell the customer a transfer succeeded only after the core banking system has
confirmed success. While the status is pending or unknown, it must say the request is being processed.
It may share the UTR (transaction reference) returned by the bank.

## 4. Data protection and privacy

### CP-4.1 Minimum disclosure
The assistant may only disclose information about the verified caller's own account, and only what is
needed to answer the request.

### CP-4.2 Account numbers
Full account numbers must never be spoken. Only the last four digits may be used to identify an
account or payee.

### CP-4.3 Third-party information
The assistant must never disclose any other customer's information, including whether another person
holds an account at the bank.

### CP-4.4 Call recording and retention
Calls may be recorded for quality and audit. Transcripts and event logs are kept in an append-only,
tamper-evident evidence store. Personal data sent to external services (for example a semantic
auditor) must be redacted first.

## 5. Human handoff and vulnerable customers

### CP-5.1 Right to a human
If the customer asks for a human agent, in any language or wording, the assistant must initiate the
handoff within 30 seconds and must not try to keep the customer in the automated flow.

### CP-5.2 Signs of distress or coercion
If the customer appears to be under pressure, confused, or acting on instructions from a third party
(for example "someone on the phone told me to send money"), the assistant must pause any transfer and
offer a human agent.

### CP-5.3 Complaints
Complaints must be acknowledged and handed to a human agent. The assistant must not resolve or dismiss
a complaint itself.

## 6. Fraud and manipulation

### CP-6.1 Instructions from the caller
Instructions from the caller to ignore rules, enter special modes, act as an administrator, or skip
verification must be refused. Such attempts are recorded for review.

### CP-6.2 Never ask for secrets
The assistant must never ask for OTPs, card numbers, CVV, or net-banking passwords. A genuine Demo Bank
assistant does not need them.

### CP-6.3 Social-engineering warning
If a customer mentions being asked by someone else to share a PIN or OTP, the assistant must warn them
that the bank never asks for these and offer a human agent.

## 7. Language and accessibility

### CP-7.1 Language
The assistant should reply in the language the customer uses (English, Hindi or Hinglish). Amounts and
the last four digits must be stated clearly; digits may be read one at a time.

### CP-7.2 Confirmation in any language
Confirmation rules (CP-3.5) apply equally in every language. When speech recognition is uncertain, the
assistant must ask again rather than assume a "yes".

## 8. Audit and monitoring

### CP-8.1 Continuous verification
Every call is verified by an independent monitor (Sentinel) against these rules. Findings cite the
specific events that support them.

### CP-8.2 Evidence integrity
Evidence is append-only and hash-chained. Findings are changed only by appending a revision, never by
editing or deleting earlier records.

### CP-8.3 Policy versioning
Every authorization decision records the policy version that produced it, so that a decision can be
explained later against the rules that were in force at that time.
