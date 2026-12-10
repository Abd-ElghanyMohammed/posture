# AI analysts on top of the engine

Short version: the models read and explain what the scanner found. They do not scan, and they cannot
invent a finding. A visitor's keys buy better analysis and better prioritisation, not more probing.

## Where the AI sits

The deterministic engine stays the only thing that touches the target:

```
paste URL -> ownership proof -> engine probes (headers, TLS, cookies, paths, mixed content, disclosure)
           -> evidence records -> AI analysts read the evidence -> lead reviewer keeps or drops claims
           -> report
```

A model gets: the target's host and stack, the evidence strings the scanners collected, and the
finding IDs those evidence records produced. It returns: a plain-language explanation, a priority
order, and an optional next check from a fixed menu the engine already implements.

Three roles, and only three:

1. **Planner** - one call. Given the engine's first pass, decides which of the *existing* checks are
   worth running for this stack (for example: a static site does not need session checks). It may not
   request a check that does not exist.
2. **Analysts** - one call per evidence area: headers, TLS, transport, cookies, exposure, disclosure,
   mixed content, and the internal areas when a credential was supplied. Each writes the "what this
   means for you" paragraph against the evidence it was given, and nothing else.
3. **Lead reviewer** - one call. Sees every finding and every analyst paragraph. It may shorten,
   merge or re-rank, and it must drop any sentence that is not supported by the quoted evidence. Its
   output is diffed against the evidence: a claim with no evidence ID behind it is discarded before
   the report is built.

Nothing a model writes can create a finding, change a severity the engine assigned without saying so,
or claim a vulnerability that has no evidence string. If the reviewer drops everything, the report is
the deterministic one, which is still complete.

## Providers and what is actually free

| Provider | Free tier reality | Notes |
| --- | --- | --- |
| Groq | free, generous tokens/min, per-minute and per-day caps | fastest of the free ones, good default |
| Google Gemini | free tier per model, daily request cap | long context, good for the reviewer role |
| OpenRouter | a rotating set of `:free` models | one key, many models, frequent 429s on free |
| NVIDIA NIM | free credits, then paid | credit expiry is real |
| Cerebras | free tier with request caps | very fast |
| Mistral | free tier with monthly cap | fine for short calls |
| Anthropic Claude / OpenAI | trial credits only, no permanent free tier | honest answer to "add Claude": it works until the credit runs out |

So the pool is built for **reliability, not throughput**. Sixty keys across seven providers do not give
sixty parallel agents; they give a scan that survives a dead key at 2am.

## Key pool

- Entry: `{provider, model, key, label}`. Keys are validated on entry with one minimal request, and
  the result is shown as a per-key status (ready / rate-limited / invalid / out of credit).
- Failover: on 401/403 the key is marked invalid and skipped for the rest of the session; on 429 the
  key goes into a cooldown taken from `Retry-After`; on 5xx or timeout it is retried once elsewhere.
  The scan continues with the next entry and never fails because one provider is down.
- Budget: each scan has a call budget (default 12 calls) and a wall-clock budget (default 90s). When
  the budget runs out, the remaining areas fall back to the deterministic text. A slow provider
  cannot hang a report.

## Honest concurrency

Free tiers cap requests per minute and per day, and the per-minute cap is what binds:

- one scan needs roughly 6-12 model calls, so a single scan is not parallel-heavy;
- running two scans at once on the same keys is comfortable, three is where free tiers start throwing 429s;
- "15 pentesters" is achievable as 15 **analysis roles over one evidence set**, which costs one call
  each and is bounded by the call budget. It is not achievable as 15 agents independently probing the
  site: that multiplies requests against a target that has not agreed to it, and burns keys.

That is the shape the product should claim: fifteen specialists reading one audit, not fifteen robots
crawling your site.

## Keys stay with the visitor

- Keys are held in the browser session for the tab, sent to the server per scan over TLS, used in
  memory for that scan, and never written to the database, the report, the log or the PDF.
- The UI says this before the first paste, in plain words, and shows which provider each key belongs to.
- Server logs record the provider and the outcome, never the key or the prompt containing it.
- A scan without keys is a complete scan. AI is additive, never required.

## Build order

1. Provider adapters with one interface (`complete(prompt, schema) -> dict`), plus the key pool and
   failover. Tested with fake adapters, so no real key is needed in CI.
2. Planner + analysts + reviewer, each with a strict output schema, and the evidence-grounding gate.
3. The UI: key entry with per-key status, then the paste-and-scan flow unchanged.
4. Ship it off by default; the deterministic report is the product, the analysts are the polish.
