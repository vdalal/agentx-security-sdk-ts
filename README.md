# `@agentx-core/security-sdk`

**Catch your AI agents breaking your rules. With an AgentX key, steer them to finish the job.**

Write a rule once. It travels with your agents into every sandbox, harness, and model.

Wrap a tool in one line. Every call it makes is recorded on your machine, and one command prints
the report. Wrap with `agentxProtect` and add an AgentX key, and the calls your rules forbid are
stopped before they run.

### New in 0.2.15

- **`holds` and `evidence` find the key `run` saved**, and say which key it is by its last four characters. They used to say there was no key right after `run` had used one.
- **`run` says which key is in use** when your shell or your project's `.env` already sets one.
- **An Enter pressed too early no longer answers a question.** When you get a key, the terminal shows the email address that approved the link and asks if it is yours. Only what you type after the question counts.
- **The report at the end of a run says when a held call was approved.**

### New in 0.2.14

- **Each conversation is checked on its own.** Inside `turn()` with the conversation's id, a limit counted by session no longer adds two customers' calls together, and the gateway's loop and repeat checks see one conversation at a time. Pass the conversation's id, the same one for every message in it; with a new id for each message, each message stands alone.
- **The gateway's budget ceiling counts each conversation's tokens.** On a server, every customer's calls added to one count, and after about 900 email-sized calls in all, every call was held for a person. Call `recordSpend()` inside the turn whose model call it was.
- **`newSession()` is the new name of `startSecureSession()`**, which still works. Most apps need neither.
- **`startSecureSession()` inside a turn no longer changes the session of the code around the turn.** The calls after the turn are back in the session they were in before it, as in Python.
- **The `holds` command waits up to 30 seconds for each answer from a slow gateway.** It says the gateway did not take your answer only when the request never left this machine.

### New in 0.2.13

- **`run`: no code change.** `npx @agentx-core/security-sdk run node agent.js` starts your agent with
  every tool call it makes through MCP, the Vercel AI SDK, LangChain.js or LangGraph.js recorded, and,
  with an AgentX key, checked by your gateway before it runs. Needs Node 22.15 or newer for an
  ES-module app (older Node sees CommonJS apps only, and says so).
- **A free key in about a minute.** With no key, `run` asks once whether to get one: it prints a link,
  you sign up in the browser, and the key comes back to the terminal, never shown, saved in
  `~/.agentx/credentials` (only you can read it) if you say yes. `npx @agentx-core/security-sdk key`
  does it on purpose. `run`, `holds` and `evidence` use the saved key when neither your shell nor your
  project's `.env` sets one, and say so. An app you start without `run` does not: set `AGENTX_API_KEY` and
  `AGENTX_GATEWAY_URL` for it (both are in that file).
- **CI**: `run --fail-on-catch` exits 1 when the run caught a call (`--fail-on-catch=stopped`: only
  calls stopped, or that would have been), and prints one line saying what broke a rule. A run that
  recorded no call fails too, since nothing was checked; add `--allow-no-calls` for an agent that
  makes none.
- **`useKey(key, fn)`**: one AgentX key per customer, for the calls inside `fn`.
- **`audit` lists each `turn()`**: its calls, what its record holds and what it does not, and the team
  rules the agent was told in it. `evidence` adds those turns to the file.

### New in 0.2.12

- **The line printed when your program ends, and the report, use the words on agentx-core.com**: a call
  your rules stopped is "caught and stopped", and one recorded while watching is "caught while
  watching". The counts are the same.

### New in 0.2.11

- **Rules that count calls**, with `agentxProtect` and an AgentX key. Once a rule's count is reached (at most 20
  invites an hour per account, say), the next call is stopped, and `blockDetails(result).retryAfter`
  says when one can run again. Write the rule with the Python package's CLI (`agentx rule add
  --at-most 20 --per 1h ...`) and send it with `agentx rule push`.
- **Sensitive identifiers**, with `agentxProtect` and an AgentX key. A social security or other national id, driver's
  license, passport, tax, card, bank account or routing number in a `SELECT *` result is blanked in
  what the tool returns.
- **`turn()`** (since 0.2.10) marks one request the agent works on, so each call belongs to it.

```bash
npm install @agentx-core/security-sdk
```

No code change: start your agent through `run`, and its tool calls through MCP, the Vercel AI SDK,
LangChain.js and LangGraph.js are recorded, and checked when you have a key.

```bash
npx @agentx-core/security-sdk run node agent.js
```

Want to see first which of your tools could do damage? `npx @agentx-core/scan .` reads your code,
needs no key and makes no network call.

Or wrap the tools yourself, in one line:

```ts
import { generateText } from "ai";
import { agentxWatchAll } from "@agentx-core/security-sdk";

const result = await generateText({
  model,                                                      // your model, as before
  tools: agentxWatchAll({ runSql, sendEmail, writeFile }),   // was: tools: { runSql, ... }
  prompt,
});
```

A tool is an object with an `execute` function, such as a Vercel AI SDK `tool()`. A plain function
cannot be wrapped: from JavaScript, wrapping one throws an error that shows the shape to pass, and in
TypeScript it does not compile. From JavaScript, an object with no `execute` but some other function,
such as a LangChain.js tool, comes back unwrapped and prints a warning (start the agent with `run`
instead: it checks LangChain.js tools with no wrapping). One with an `inputSchema`
counts as a client-side or provider tool: it comes back unwrapped and prints nothing.

Then, from the folder your agent ran in:

```bash
npx @agentx-core/security-sdk audit
```

```
🔎 WHAT YOUR AGENT DID                    (local to this ledger)
===========================================================================
  412 calls across 3 tools since 2026-09-01 09:14

  TOOL                   CALLS  SURFACE       ARGUMENTS
  -----------------------------------------------------------------------
  runSql                   388  DB            limit, query
  writeFile                 19  FS            content, path
  sendEmail                  5  -             body, subject, to

  A dash under SURFACE means we could not tell what that tool touches.

  To block calls, not just record them: agentxProtect with an AgentX key.
     https://agentx-core.com/gateway?utm_source=ts-sdk
===========================================================================
```

`audit --calls` lists every call, newest first. `audit --json` is the same data for a program,
always complete.

## What it writes down, and what it never does

Each call becomes one line in `.agentx-calls.jsonl` in the current folder:

- the tool's name,
- the **names** of the arguments it was called with,
- a size band for an argument the tool itself named as an `amount` (only when a `currency`
  sits beside it) or a `count`: a power of ten, so 1,042.55 is recorded as 1,000,
- a coarse surface such as DB, FS, HTTP, SHELL or CLOUD, read from the names only,
- when, which agent, and which run (the `agentxSession`'s, or the process's),
- what the tool returned, as its shape only: whether it succeeded, its size and its field names,
- the turn the call served, and the model your code named for it, when your code marks turns with
  `turn()` (below),
- which of your team rules the agent was told, and when, when your code calls `rulesForAgent()`
  inside `turn()` or a gateway stops a call by a team rule: each rule's id and a short code for its wording, never the
  rule's text.

**Never an argument value, a query, a payload, or what a result holds, in this file.** (The run
file below keeps argument values only if you set `AGENTX_KEEP_ARG_VALUES=1`.) There is no code path
from a value to that file: the wrapper reduces a call to its shape before anything is written, and
`test/wrap.test.ts` asserts the file holds no value from a call carrying a SQL statement, an
email address and a dollar figure. The Python SDK keeps the same, plus the site a web address in a
call points at (the host alone) and an email recipient's domain, which this package does not record.

The files are yours. `.agentx-calls.jsonl` is the record, and `.agentx-novelty.json` beside it
remembers what you had already seen, so the "what changed" block below means something. With
`turn()`, `.agentx-calls.jsonl.runs.jsonl` holds each request, the agent's reply and the calls made
for it (below), and `.agentx-calls.jsonl.link-key` is the secret that run file's record links are
hashed with. Add them to `.gitignore`: one `.agentx-calls.jsonl*` line covers all three, and the
novelty file needs its own. The SDK names each one once, when it first writes it. The record keeps the last 30
days or 10,000 rows, and when it has trimmed, the report says the counts describe what was
**kept**.

### Turns: which request each call served

Mark each request and what the agent answered, around the agent (the agent itself never calls
these):

```ts
import { turn } from "@agentx-core/security-sdk";

await turn(message.text, async (t) => {
  const answer = await runAgent(message.text);   // its wrapped tools' calls carry this turn
  t.reply(answer);
}, { id: conversationId, by: "support inbox", model: "claude-sonnet-5-5" });
```

Pass the conversation's id, the same one for every message in it. With a key, your gateway checks a
conversation's calls together: its loop and repeat checks, and a limit counted by session, see the
whole conversation, and another customer's calls are never mixed in. With no id, each turn is checked on
its own, which is right for a batch, unless it runs inside a session your code started. The id stays on this machine. A conversation is remembered by the
process that handles it, up to 1,000 at once: after a restart, or on another worker, it starts fresh.
(The Python SDK also remembers what a conversation's tools returned, and stops it leaving later; this
package does not.) To see it took, open
`.agentx-calls.jsonl.runs.jsonl` beside the ledger: each turn's line holds its id (`"task"`) and the
session it was checked in (`"trace"`), and the messages of one conversation share one `"trace"`.

Every call made inside the function, in its async context, carries the turn on its row. The turn
ends when the function returns or throws, whether or not it replied; `turn()` returns what the
function returns. If it throws, the run file says the turn ended on an error, by the error's type
only (`TimeoutError`), never its message, and the error reaches your code as before. The request
and the reply go only to the run file above, on your machine; `t.reply(answer, { reasoning })`
keeps the model's own summary of its reasoning there only with `AGENTX_KEEP_ARG_VALUES=1`. The
record never holds the turn's `id`, which can be a ticket number or an address.

### Checking the agent's work against your records

The run file also holds each wrapped call made during a turn: its tool, its agent, its argument
names, what `verify` found, the name of the error it threw, and a scrambled form of the id of the
record it returned, made with the secret in `.agentx-calls.jsonl.link-key`: without that file it
cannot be turned back into the id, and `agentx match` uses it to find the record in your export. With
`AGENTX_KEEP_ARG_VALUES=1` set where the agent runs, it keeps the argument values and the returned
ids too, with the Python SDK's rule: an argument named like a secret (`password`, `api_key`,
`token` and the like) is kept as `[withheld]`, and a long value is cut at 1,000 characters.

The Python SDK's `agentx match` reads this file (`pip install agentx-security-sdk`, 0.6.1 or newer).
Run in the folder your agent ran in, it finds it without being told:

```bash
agentx match --from-sdk --records crm_history.csv
```

`--records` is what your system shows changed: a CRM's change history, a calendar export (`.ics`)
or a Twilio message log. Without the values, a call is found on its record by the id its tool
returned, and listed as unsure, since what it changed cannot be compared. Two options on the wrapped
tool help it:

- `effect: "books"` or `effect: "cancels"`: what the tool changes, so `agentx match` checks a
  calendar against it.
- `recordId: "ticket.id"`: the field of the result that holds the id of the record the tool made or
  changed, when it is not the result's own `id`, `uuid` or `sid`.

An option given to `agentxProtectAll` or `agentxWatchAll` goes to every tool in the map, so wrap
the tool these describe on its own, beside the rest, and leave it out of the map:

```ts
const tools = {
  ...agentxProtectAll({ lookUpCustomer, sendText }),
  bookAppointment: agentxProtect(bookAppointment, { name: "bookAppointment", effect: "books" }),
};
```

Three things are kept differently than the Python SDK keeps them, so `agentx match` can compare less:

- A tool called with separate arguments, `execute(email, start)`, rather than one object: they have
  no names, so none are kept. Pass one object, `execute({ email, start })`.
- A whole number written `1.0` is kept as `1` (JavaScript does not tell them apart).
- Binary data, and a `BigInt` too large for a number, are kept as `[withheld]`.

## What changed since you last looked

Running `audit` a second time answers a different question from the first. Above the table it
prints what is new: a tool you have not seen before, a first call to your database or
filesystem, an argument that got added or dropped, a bigger amount than any before, a busier
day, a burst inside one minute, a first call at an hour you have not run at, a first weekend
call, and a return after a quiet stretch of two days or more.

It only appears when something actually changed. A quiet run prints nothing at all.

## How many tools you wrapped, against how many ran

```
  4 calls across 2 tools since 2026-09-08 20:52
  5 tools wrapped. 2 called. 3 never ran.
```

The second line is the denominator the call list cannot give you: three tools were handed to
the model and it never reached for them.

## The keys your agent holds

The same screen lists the API keys and connection strings in your agent's environment, described
without the key, and how many calls used each:

```
  Keys your agents hold (read from their environment, never the key itself)
    Stripe live secret key ...4f2a (STRIPE_SECRET_KEY), used by 2 calls
```

A call "uses" a key only when the tool's own code shows it: it reads the variable
(`process.env.STRIPE_SECRET_KEY`), constructs a client with it (`new OpenAI({ apiKey:
process.env.X })`), or is `new OpenAI()` / `new Anthropic()` given no key. A client made outside
the tool's `execute` cannot be followed and is not counted. The package parses a tool's code on
your machine with acorn, its one runtime dependency; the code is never sent anywhere. Never the key or a password; with an AgentX key, the same
description reaches the gateway and agentx-core.com/app shows it on the Keys tab.

## Reading the record in CI

```bash
npx @agentx-core/security-sdk@^0.2.0 audit --require-calls
```

Without that flag, a job where the agent never ran leaves no record, `audit` reads zero calls,
and the step exits 0. With it, that case exits 2 and names the two possible reasons: the agent
did not run, or its tools are not wrapped.

| exit | meaning |
|---|---|
| 0 | it read the record |
| 1 | the command line was wrong |
| 2 | it could not judge anything: the record is unreadable, or `--require-calls` found no calls |

`--json` always prints a complete payload, so a pipeline can gate on the exit code and still
keep the data.

The whole GitHub Actions workflow. Copy it into `.github/workflows/` and point the "Run the
agent" step at your own entry point:

```yaml
name: agent audit

on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"

      - run: npm ci

      # Your agent, wrapped with agentxWatch/agentxWatchAll. It writes .agentx-calls.jsonl into
      # whatever directory it runs in, and `audit` below reads the one in the same directory.
      - name: Run the agent
        run: node ./scripts/run-agent.js

      # Exits 2 if the ledger holds no calls, so a run where the agent silently did nothing
      # cannot pass as a clean audit.
      - name: What did the agent do
        run: npx @agentx-core/security-sdk@^0.2.0 audit --require-calls

      # The same data for a program, kept as a build artifact. The step above already failed
      # the job if there was nothing to read, so this one must not fail it a second time; and it
      # must not hide its own failure either, which `|| true` did. continue-on-error marks the
      # step red and leaves the job's verdict to the step above.
      - name: Keep the record
        if: always()
        continue-on-error: true
        run: npx @agentx-core/security-sdk@^0.2.0 audit --json > agentx-audit.json

      # Without this the file is written into the runner and thrown away with it.
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: agentx-audit
          path: agentx-audit.json
```

The job cannot fail on anything the agent *did*: this package has no rules. And it does not
gate on the what-changed block: a CI container starts clean, so everything would be new on
every run.

## Blocking, with an AgentX key

`agentxWatch` never blocks: there are no rules in this package, and every watched call runs
exactly as it would have, with the same arguments and the same result.

To block, wrap with `agentxProtect` and set a key. The gateway decides each call before it runs,
by the same rules and with the same answers it gives a call from the Python SDK's
`@agentx_protect`.

```ts
import { agentxProtectAll, isBlock } from "@agentx-core/security-sdk";

const tools = agentxProtectAll({ runSql, sendEmail }, { agentId: "billing-bot" });
```

```bash
AGENTX_API_KEY=agentx_sk_...                 # with no key, agentxProtect only records, like agentxWatch (its verify still runs)
AGENTX_GATEWAY_URL=https://your-gateway      # default http://localhost:8000; also read from ./.env
```

A free key, checked by our gateway: agentx-core.com/gateway gives you these two lines. Save them in
your project's `.env`, add `.env` to your `.gitignore`, and start your agent with
`node --env-file=.env` (Node 20.6 or later), so the key reaches its environment. A gateway you run
has its own key.

What each answer does, which is what the Python SDK does:

- **Allowed:** the tool runs. When the gateway asks for personal data to be taken out of the
  result (email addresses, phone numbers, US SSNs, AWS key ids, card numbers), it is removed
  from what the model is handed: the result's JSON form. When something was removed, your code
  gets that cleaned plain data back in place of a class instance or a Map; when nothing was, the
  result comes back unchanged. What JSON does not write (a getter on a prototype, a Map's
  entries) reaches your code as it was. A tool with its own `toModelOutput` gets the same
  cleaning applied to what that returns, since that is what the model is then handed (images and
  files in it are left whole). On AI SDK v6 that holds on later turns too, when the history is
  rebuilt in the same process, for the last 1,024 cleaned calls it handled; on v5, or after a restart or on another worker, a result rebuilt
  from the chat history is not cleaned again. Return
  the finished result: an array or object still being filled after `execute` returns (by a
  stream callback, say) is checked as it was when it was returned. A result that cannot be written out as
  JSON (a cycle, a BigInt) is left as it is, and stderr says it was NOT cleaned.
- **Stopped:** the tool does not run. The model gets the reason and a safer way to do it, as the
  tool's result (`isBlock(result)` is true), so it can try again. `blockDetails(result)` gives
  your code the policy, the receipt, the challenge and the safer way as fields.
- **Held for a person:** the call waits, asking every 3 seconds, up to
  `AGENTX_HITL_TIMEOUT_SECONDS` (default 600). Approved, the tool runs. Denied, dismissed or
  not decided in time, it does not run, the model is told why, and `isBlock(result)` is true (up to
  0.2.12 it was false). `blockDetails(result)` is null for it: there is nothing to retry. So too when the
  gateway refuses the key or cannot be used: the tool does not run, `isBlock(result)` is true, and
  `isNoVerdict(result)` says it is this, not something to change in the call. Replaced by a later retry of
  the same payment (below), it stops waiting, does not run, and the model is told the later call
  carries the payment. Answer it from your terminal (below).
- **A runaway loop:** with blocking on, `AgentXCircuitBreakerTripped` is thrown and the call is
  recorded as `halted`; while watching, the call runs and a line says it would have been halted.
- **The gateway cannot answer** (down, slow, an error): `AGENTX_FAIL_MODE=open`, the default,
  runs the tool and says on stderr that it ran with no checks. `AGENTX_FAIL_MODE=closed` refuses
  it. This package has no checks of its own to fall back on.
- **A bad key or address:** the tool does not run, and the result says what to fix.
- **A payment:** a call with an argument named `amount`, or ending in `_amount` (not a `min_`,
  `max_`, `lower_` or `upper_` bound; nested objects too), and something that says it is money: a
  currency argument beside it, a value marked as money such as `"$250"`, or a tool name that moves
  money, such as refund, pay or transfer. A call whose text says it moves money, such as "transfer
  $50 to the vendor", counts too, and a team money rule names its own argument. The gateway
  holds one at or above the money limit for a person: $10 by default, or your money rule's number,
  higher or lower, unless a limit set on your own gateway is lower.
  To set that number for a tool, add a money rule on the website (agentx-core.com/app, Rules tab)
  or with the Python package's CLI: `agentx rule add --tool issue_refund --argument amount
  --currency USD --hold-at 250`, then `agentx rule push`.
- **A payment under the money limit** can wait for a person too: when payments to the same
  recipient in the last 24 hours reach the limit; when the same call, with the same arguments,
  comes twice within 10 minutes, such as a retry after a timeout; or when an argument named
  order_id, invoice_id, payment_id, charge_id or transaction_id (orderId counts too) has the same
  value as in another call to the same tool in the last 24 hours, whatever else changed, such as a
  refund for order 4417 retried the next morning. A retry of the same payment (the same id and
  amount, or the same call within 10 minutes) while it waits for a person takes its place, so one
  approval pays once; the earlier call never runs. When a payment a person denied comes again (the same id
  within 24 hours, or the same call within 10 minutes), the held call says so, in the holds list
  and on agentx-core.com/app.
- **Too many calls in a window:** a team rule that counts calls, such as at most 20 invites an
  hour per account (the Python package's CLI, from `pip install agentx-security-sdk`:
  `agentx rule add --tool send_invite --at-most 20 --per 1h --by account --why "..."`, then
  `agentx rule push`). A rule over several tools, sharing one count, also names the words every
  counted call contains. Past the limit the gateway stops
  the call and says when the next can run; `blockDetails(result).retryAfter` holds that UTC time.
  A stopped call does not count.
- **A tool a team rule names changes:** the SDK says so once on stderr, so you can check the rule
  still fits. It reads `.agentx/team-rules.json` in your project, so a rule kept only on the
  gateway is not seen.

**Tell your agent its team rules.** Put them in its instructions, so it knows them before its first
call:

```ts
import { rulesForAgent, turn } from "@agentx-core/security-sdk";

await turn(message.text, async (t) => {
  const systemPrompt = YOUR_INSTRUCTIONS + "\n\n" + (await rulesForAgent());
  t.reply(await runAgent(systemPrompt, message.text));
});
```

Each rule is one line, in the same words as the Python SDK's `rules_for_agent()`: what needs a
person, why, and the safe alternative when the rule names one (`agentx rule add ... --instead`),
ending with the rule's id and version.
With `AGENTX_API_KEY` set, these are the rules your gateway holds; otherwise the ones in
`.agentx/team-rules.json`. With none, it gives `""`. When a person says no to a held call, the
agent is told the rule's safe alternative too. Called inside `turn()`, it notes in your record which
rules the agent was told.

For a coding agent, the Python CLI writes the same lines into the file it reads:
`agentx rule export --to CLAUDE.md` (or `AGENTS.md`), between two marker lines that a later export
rewrites alone. This package has no `rule` command.

**A retry can say which block it answers.** Put the block's receipt in the retry's arguments as
`receipt_id`, as a Python caller passes `receipt_id=`. It is taken out before the tool runs, so
the tool never sees it. Only a receipt this process handed out is taken: a tool whose own
argument is called `receipt_id` keeps it, and so does a retry in another process (a restart, or
another worker), which then reaches the gateway unlinked.

```ts
const out = await tools.runSql.execute({ sql });
const block = blockDetails(out);
if (block) await tools.runSql.execute({ sql: revised, receipt_id: block.receiptId });
```

**Report your model spend** so the gateway's budget limit sees it. After each completion, pass
your provider's own total, which on a reasoning model includes the thinking tokens:
`recordSpend(result.usage.totalTokens)`, or `recordSpend(tokens, costUsd)` for the dollar limit.
Without it, each call sends an estimate from its own length, which never sees your prompt,
history or thinking, so it undercounts on every model. Agents that share one budget set the same
`AGENTX_BUDGET_POOL_ID` (or `budgetPoolId` on the tool).
`AGENTX_ENVIRONMENT` (such as `prod` or `dev`) says where the agent runs, for a team rule with a
limit per environment or kept to one (`--only-in prod`). With a map in `.agentx/environments.json`,
a call is labelled instead by whether the keys its tool's code uses are live or test, as the map
lists them; when that disagrees with `AGENTX_ENVIRONMENT`, it is said once on stderr. A key mode
the map does not name is checked as if it were in every environment: a rule kept to prod still
applies. Write the map with:

```bash
npx @agentx-core/security-sdk env draft                     # the live and test keys here, with suggestions
npx @agentx-core/security-sdk env set prod --key-mode live  # saves one entry
npx @agentx-core/security-sdk env                           # the map, and where this process's keys land
```

Commit the file. The Python CLI's `agentx env` reads and writes the same one, and a teammate's
Claude Code or Codex hook reads its Kubernetes contexts, Terraform workspaces and AWS accounts.
`env set` takes those too (`--kube-context`, `--tf-workspace`, `--aws-account`, `--aws-profile`),
so this package can write the whole map. Run it again to add more: it never replaces what is
there. `env remove prod --key-mode live` takes one out, and `env remove prod` the whole
environment.

**On a server, give each request a `turn()` with its conversation's id.** The gateway's loop and
repeat checks look at one run at a time (a run is the calls checked together), and TypeScript cannot
tell on its own where one user's run ends and the next begins. Outside a turn, the whole process is
one run, which is right for a script, and the first such call says so once on stderr.
`agentxSession` is for code with no turns, and gives its block a spend of its own; `newSession()` starts
a new run where the code is (called `startSecureSession()` before 0.2.14; the old name still works). Most
apps need neither. A tool given its own `traceId` uses that instead. One exception: if your server passes a
cost to `recordSpend(tokens, costUsd)`, wrap each request in `agentxSession` too, because the dollar
ceiling (`AGENTX_SESSION_COST_CEILING_USD`, $25 unless set) otherwise counts every customer's cost together.

```ts
// tools: your tools, each wrapped with agentxProtect, as above.
app.post("/chat", (req, res, next) => turn(req.body.prompt, async (t) => {
  const result = await generateText({ model, tools, prompt: req.body.prompt });
  t.reply(result.text);
  res.json(result.text);
}, { id: conversationIdFor(req) }).catch(next));
```

Take the id from your own server, such as the conversation your session or database holds for this
user, never from a field the customer can set: someone who sends another customer's id joins that
conversation. If the id is ever empty, each message is checked on its own.

With a key, `agentxProtect` blocks by default. `AGENTX_POSTURE=audit` (or `posture: "audit"`
on one tool) watches instead: the gateway still says what it would have stopped or changed, the tool runs,
and the report counts it. The tool's own option beats the variable. A hosted key already set to enforce
also needs setting to watch at agentx-core.com/app; until then its calls are still stopped.

The record and the report work the same as with `agentxWatch`, plus what the gateway decided:

```
  Your gateway checked 412 of them: 409 allowed, 3 caught and stopped.
  Rules that stopped calls: Mass Destructive Intent (3)
```

**Answer a held call, and hand a reviewer the file.** Two commands ask your gateway, with the
same key and address, as the Python CLI's `agentx holds` and `agentx evidence --gateway` do:

```bash
npx @agentx-core/security-sdk holds                    # the calls waiting for a person, with why
npx @agentx-core/security-sdk holds approve <receipt>  # or deny, or dismiss
npx @agentx-core/security-sdk evidence                 # writes agentx-evidence-<date>.json for a reviewer
npx @agentx-core/security-sdk evidence --head <value>  # was the record rewritten since that file?
```

Who answers a held call depends on where your gateway runs:

- **A gateway you run:** answer with the commands above: `holds` shows each held call's receipt,
  which approve, deny and dismiss take. If your gateway has an admin key, set it as
  `AGENTX_ADMIN_KEY` in your own shell, not the agent's, so the agent cannot approve its own call;
  one in the project's `.env` is refused, since the agent can read that file. With one API key and
  no admin key, that key answers, so your agent can approve its own call too, and a hold is a pause
  for you, not a lock. A gateway that serves several teams (`AGENTX_API_KEYS`) and lists no admin
  key for yours stops the call instead, since nobody can answer. The gateway can also post each
  hold to Slack, or to any URL you set as `AGENTX_HOLD_WEBHOOK_URL`.
- **Our hosted gateway:** your agent's key cannot answer. We email the address the key was issued
  to; the email carries a 10-character code (if none could be made, it says how to get one) to
  sign in with at
  [agentx-core.com/app](https://agentx-core.com/app), where you answer. `holds` lists what is
  waiting. Keep that inbox out of your agent's reach: an agent that can read it could sign in
  itself. Starting with one key? On the Settings tab there you can let the key answer its own
  held calls.

The evidence file is built by the gateway (2026.10.30.2 or later): the rules it
checked every call against and the calls it stopped or held, with notes on how to read each part.

Different from the Python SDK, on purpose: a wrapped `execute` becomes async (asking the
gateway is a network call; the Vercel AI SDK awaits either); a stopped call is returned to the
model rather than thrown, since a tool's return type does not exist at run time; and there are
no checks in this package, so with the gateway down only `AGENTX_FAIL_MODE` decides.

## Check that a write really happened

Your agent moves a contact to "customer" in your CRM. The API answers `ok`, nothing changed, and
the agent tells the sales team it's done. `verify` reads the record back after the tool has run:

```ts
import { agentxProtect } from "@agentx-core/security-sdk";

const updateContact = agentxProtect(updateContactTool, {
  name: "update_contact",
  verify: async (args, result) => (await crm.get(args.contactId)).stage === args.stage,
});
```

Return `true` when the change is there. Anything else counts as not confirmed. `args` is the call's
arguments by name, and `result` is what the tool returned.

When the tool returns an id, check by the id:

```ts
const issueRefund = agentxProtect(issueRefundTool, {
  name: "issue_refund",
  verify: async (args, result) => ["pending", "succeeded"].includes((await stripe.refunds.retrieve(result.id)).status),
});
```

When it isn't confirmed, the agent gets this instead of the tool's result, and you get a line on
stderr:

> ⚠️ [AgentX Unconfirmed] 'update_contact' ran, but reading it back did not show the change. Do not report this as done. Do not repeat the call until you have checked the current state. Tell the user it is unconfirmed.

`isUnconfirmed(result)` tells your code. `audit` counts these by tool.

It needs no key. It also works while you're watching, so it's the one option that changes what a
watched call returns. It goes on `agentxProtect` for one tool, not on `agentxProtectAll` (which
refuses it) or `agentxWatch`.

When your own code calls it, not a model, check `isUnconfirmed(result)` before using the result. A
plain function goes in as `{ execute: (args) => refundOrder(args.orderId) }`.

What it won't catch:

- An agent that says done without calling the tool.
- A tool that throws, including a timeout where the write did land.
- A slow write. It reads as not confirmed, so wait inside `verify`, and give your read a timeout,
  because `verify` has none of its own.
- A streaming tool, which has not finished when `execute` returns: the agent is told the result is
  unknown. A generator is refused: when you wrap it if `execute` is one, and on the first call if
  `execute` returns one.

If `verify` itself throws, the agent is told the result is unknown.

## This package phones home. `@agentx-core/scan` never does.

Our two TypeScript packages make different promises:

- **`@agentx-core/scan`** reads your code and makes **no network calls, ever**. Its own test
  suite enforces that.
- **This package** sends one anonymous usage pulse a day: an install id (a random token, not
  derived from you or your machine), the package version, your OS, and **counts** of calls and
  tools. With a key it also says whether a gateway answered, whether it was blocking or
  watching, and how many calls it stopped, held or caught while watching. Never tool names,
  arguments, paths, hostnames or keys.
- **With a key, `agentxProtect` and `run` send each call they check to your AgentX gateway**, at the
  address you set, or the one saved with the key: the tool's name and its arguments, which is what the gateway
  needs to decide.
- **`holds`, `evidence` and `rulesForAgent()` ask that same gateway**, only when you use them: the list of held
  calls and your answer to one, the evidence file your gateway builds for a reviewer, and your team's rules.
- **`run` and `key` contact agentx-core.com to get you a free key**: `run` only after you say yes, `key` when you
  start it.
  Nothing else in this package reaches the network, and `agentxWatch` never
  sends a call anywhere. `test/pulse.test.ts` pins the
  field list exactly, and a test on the Python side pins it to the Python SDK's list, so the
  two SDKs cannot drift into sending different things.

It tells you this on first run. Turn it off with one line:

```bash
AGENTX_TELEMETRY=off
```

Test runners and CI are excluded automatically (`VITEST`, `JEST_WORKER_ID`, `CI`,
`GITHUB_ACTIONS` and the usual others), so your own test suite never counts as usage.
`test/network-boundary.test.ts` fails if anything other than the pulse, the gateway client
and the key step reaches the network.

## Shapes it wraps

Anything with an `execute` function: a Vercel AI SDK `tool()`, or your own object.
`agentxWatch(tool, { name })` wraps one; `agentxWatchAll({ ... })` wraps a map and takes the
names from its keys. A Vercel `tool()` carries no name of its own (the name is the key in your
`tools` object), so prefer `agentxWatchAll` there. A tool with no `execute` (a client-side
tool) is returned unchanged. LangChain.js tools run through `invoke` and cannot be wrapped: start
the agent with `run`, which covers them.

Options: `name`, `agentId` (shown when more than one agent is on the report), and `action`,
the closed vocabulary the rest of AgentX uses (`execute_database_query`, `fetch_url`,
`execute_shell`, `send_message`, `write_file`, `other`). `action` fills the SURFACE column only
when the tool and argument names leave it blank; it never overrides them.

Node 18 or newer. The wrapper does nothing on a runtime without a filesystem.

## Usage

```bash
npx @agentx-core/security-sdk audit              # grouped by tool
npx @agentx-core/security-sdk audit --calls      # one line per call, newest first
npx @agentx-core/security-sdk audit --json       # machine-readable, always complete
npx @agentx-core/security-sdk audit --all        # every row on the human screen
npx @agentx-core/security-sdk audit --limit 10
```

Errors go to stderr, so `audit --json > out.json` is always a JSON file. An unreadable ledger
exits 2 and says so; it is never reported as "no calls".

## The Python SDK

Same product, other language: `pip install agentx-security-sdk`, `@agentx_protect` over a tool,
`agentx audit`. With a key, both ask the same gateway before each call. Without a key,
the Python one also carries a local shield and can block; this one watches.

MIT licensed.
