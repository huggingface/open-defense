# Hosting Large Open-Weight Models: Validating Providers, Renting GPUs, and Hugging Face Dedicated Endpoints

*Source-verified reference chapter (14 December 2026; 26 primary sources, linked inline). Prices and policies reflect published vendor documentation as of December 2026; verify current terms and regional capacity before deploying.*

## Summary: Dedicated Hugging Face Endpoints vs. Inference Providers

Yes, Hugging Face offers a dedicated managed deployment of your chosen open-weight model, separate from a partner's inference API. HF operates the serving deployment, while its selected cloud supplies the infrastructure. You can choose the cloud and region. That is different from hardware physically owned exclusively by HF, which the cited public documentation does not establish. [HF service architecture](https://huggingface.co/docs/inference-endpoints/en/about), [hardware and region configuration](https://huggingface.co/docs/inference-endpoints/en/guides/configuration).

For this playbook, the practical first candidate is a dedicated HF endpoint with a model that fits one GPU, initially tested on synthetic inputs. An H200 endpoint is listed at $5/hour on AWS; eight H200s are $40/hour per replica. These are service rates, not an assurance of current regional capacity or your own quota. At the eight-GPU rate, 30 billable minutes already cost $20. [HF endpoint pricing](https://huggingface.co/docs/inference-endpoints/en/pricing).

## 1. What provider validation can establish

Keep a dated, one-page decision record for the exact product, account and endpoint, rather than approving a company name once:

| Question | Concrete evidence to keep | Decision if unresolved |
|---|---|---|
| Who receives the plaintext? | Contracting entity; gateway; actual serving operator; infrastructure provider; subprocessors; any onward routing | Do not send sensitive audit evidence through an unidentified path |
| What is retained? | Separate prompts, replies, reasoning, extracted URLs, caches, request/error logs, abuse samples, support exports, backups; duration and deletion exceptions for each | Use only synthetic/public material until the intended data is explicitly covered |
| Who may read or reuse it? | Human support/abuse access, training/evaluation opt-in, sampling defaults, access logging and incident notification | No raw credentials, histories or unrestricted evidence upload |
| Where is it processed? | Serving region plus logging/storage/support regions; legal entity and international transfers | A company's headquarters alone do not establish residency |
| Which assurance applies? | DPA, subprocessor list, service-specific SOC 2 report/ISO scope and dates, deletion terms | Record the gap; a badge is not proof of ZDR or non-access |
| How is it enforced operationally? | Explicit provider allowlist, fallback behaviour, per-account ZDR eligibility, traces disabled, retained configuration and billing/request identifiers | Pin the approved route and fail on an unavailable provider |

These are review questions, not a claim that every provider offers every control. ZDR, no training, regional residency and tenant isolation are separate properties. A promise not to retain content is not a technical proof that an administrator cannot inspect it during processing. Apply the same scrutiny to a paid API and a free tier; price alone establishes neither privacy nor abuse.

For a concrete counterexample to conflating no-training with no-retention, OpenAI's API documentation excludes training by default, but describes default abuse-monitoring retention of content for up to 30 days, subject to exceptions. Its approved ZDR modes have feature-specific limitations. This is a declared policy example, not an allegation of misconduct. [OpenAI API data controls](https://developers.openai.com/api/docs/guides/your-data?product=service).

There is also a current API trap: OpenRouter documents that `provider.zdr: true` follows account/guardrail settings which can still allow **Safety Retention** endpoints. Self-serve accounts that have not chosen default to allowing that category. For strict no-routine-content-retention, confirm **ZDR only** for the relevant model group and inspect the specific endpoint policy and exceptions. The setting is a routing control, not proof of provider compliance. [OpenRouter ZDR semantics](https://openrouter.ai/docs/guides/features/zdr).

Keep secrets local as already required by the playbook. A clean Gitleaks result only establishes that its detectors found no match; it does not make filenames, addresses, system inventories or novel secrets non-sensitive. Review the actual outbound evidence bundle before authorizing external processing.

### Documented incidents, with attribution and limits

- **Together AI, disclosure 21 November 2026:** the provider acknowledges that an exposed repository credential allowed an unauthorized party to download stored samples from certain June/July serverless requests. It says sampling was authorized, identifies the affected model families, and describes remediation including default ZDR for new accounts. This establishes actual prompt retention and a leak, not that every Together request or ZDR request was sampled. [Together's incident report](https://www.together.ai/blog/security-event-prompt-leakage-for-requests-in-june-and-july-of-2026).
- **MiniMax, disclosure 24 November 2026:** MiniMax acknowledges retaining extracted URLs from forwarded requests and later accessing them through automated security analysis, including requests marked ZDR/no-data-collection. It says full conversations were not retained by that system, reports no evidence of further disclosure in the requests examined, and says it disabled the mechanism and deleted the URLs. Describe this as content-derived URL retention/access, not proven theft of every full prompt. [MiniMax's incident report](https://www.minimax.io/blog/update-on-url-access-in-forwarded-api-requests-20261124).
- **OpenRouter, 22 November 2026:** the router says it off-boarded three providers and removed 125 endpoints from ZDR eligibility, including precautionary removals. It explicitly distinguishes the downstream findings from a breach of OpenRouter itself. Do not equate 125 removals with 125 proven breaches. [OpenRouter's response and linked provider disclosures](https://openrouter.ai/blog/announcements/data-processing-incidents-on-inference-providers/).
- **Dragos, 19 November 2026:** the researchers describe seeded canaries leading to unauthorized credential use, undisclosed routing and delayed URL access. Their account also describes a link appearing in a company chat. These observations support verifying the complete chain; a URL callback alone does not always identify a human reader or the specific leaking hop. [Original research](https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens).
- **DeepSeek, 29 January 2025:** Wiz reports an unauthenticated ClickHouse database exposing more than one million log entries, including chat histories and API secrets, subsequently secured after disclosure. This concerns that hosted service, not every independent host running DeepSeek weights. [Wiz's original report](https://www.wiz.io/blog/wiz-research-uncovers-exposed-deepseek-database-leak).

Rely on these specific, primary-source disclosures rather than blanket assumptions about free tiers or decentralized providers, and do not attribute misconduct to unnamed actors beyond what primary disclosures establish.

## 2. Renting a GPU significantly reduces the risk surface

Renting your own GPU VM (or dedicated endpoint) is a **major security upgrade** over a shared inference API provider, not an equivalent trade-off:

- **What it eliminates (the highest-risk layer):** You completely remove the third-party inference API operator, its application-layer prompt/URL logging, abuse-sampling pipelines, retention exceptions, and multi-hop subprocessors (the exact layer where the November 2026 incidents occurred). You control the exact weights, serving process, application logging (`--disable-log-requests`), network egress, and storage lifecycle.
- **What remains (a much lower, bounded risk):** Infrastructure-level risk at the underlying cloud operator, which is much smaller in this setup and is constrained by contracts, audits (SOC 2 / ISO 27001), and technical isolation. Some platforms, such as AWS Nitro, are specifically designed to prevent cloud-operator access to instance data, including GPU workloads ([AWS Nitro no-operator-access design](https://docs.aws.amazon.com/whitepapers/latest/security-design-of-aws-nitro-system/no-aws-operator-access.html), [AWS Confidential Computing](https://aws.amazon.com/confidential-computing/)). This guarantee is platform-specific and does not apply uniformly to every GPU rental provider.
- **Additional protection if required:** Keep data on owned local hardware, or use confidential computing with remote attestation where supported ([NVIDIA GPU attestation](https://docs.nvidia.com/attestation/attestation-client-tools-sdk/latest/gpu_and_switch_attestation.html)).

RunPod explicitly describes Pods as container-isolated workloads in a multi-tenant environment, and says its terms prohibit hosts from inspecting customer data. Secure Cloud uses vetted infrastructure partners. Select the product and contractual controls appropriate to the data: an unidentified marketplace host is a poor choice for private audit material, without alleging unverified RAM inspection by specific hosts. [RunPod security and host policies](https://docs.runpod.io/references/security-and-compliance).

### GPU memory: separate arithmetic from a tested deployment

For uncompressed dense storage, the weight-only floor is approximately parameter count times bytes per parameter. For example:

| Total parameters | BF16, 2 bytes/parameter | FP8, 1 byte/parameter | Ideal packed 4-bit floor |
|---|---:|---:|---:|
| 120 billion | 240 GB | 120 GB | 60 GB |
| 320 billion | 640 GB | 320 GB | 160 GB |
| 700 billion | 1,400 GB | 700 GB | 350 GB |

These are decimal-byte calculations, not measured VRAM requirements. Quantization scales, unquantized tensors, activation/workspace memory, runtime buffers and the KV cache add overhead. Convert bytes and GPU capacity to consistent units before comparing. MoE active-parameter counts do not make all other expert weights disappear. Context length, concurrency, supported kernels and GPU interconnect also matter.

A useful **verified single-GPU exception** is the official MXFP4 `openai/gpt-oss-120b`: its publisher documents a single 80 GB GPU configuration. This does not imply every generic 120B checkpoint fits an H100. [Official model card](https://huggingface.co/openai/gpt-oss-120b).

For 300B and 700B classes, replace “minimum guaranteed setup including KV cache” with **candidate sizing to validate on synthetic input**: 4 H100/2-4 H200 at Q4 for the former; 8 H100 Q4 or 8 H200 FP8 for the latter, subject to exact checkpoint and runtime support. FP8 has a different footprint and cannot simply inherit the Q4 GPU count. No 300B/700B deployment was run here; no latency or fit is certified.

Public Hub metadata rechecked on 14 December: GLM-5.3-Flash has about 321B stored tensor elements, GLM-5.3 about 753B and DeepSeek-V4.1-Flash-1017 about 763B, with mixed dtypes. Actual checkpoint files, not a model nickname or active count, must drive the final purchase. Sources: [GLM Flash](https://huggingface.co/zai-org/GLM-5.3-Flash), [GLM full](https://huggingface.co/zai-org/GLM-5.3), [DeepSeek dated checkpoint](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017).

### Corrected public price examples

Rates checked 14 December 2026. These are examples, not quotes or a ranking. Confirm region, product, GPU count, tax, availability, storage and egress before approval. A multi-GPU node's total price is not the price of one GPU.

| Product | Published configuration | Price per instance-hour | Qualification/source |
|---|---|---:|---|
| HF dedicated Endpoint, AWS | 1 H200 / 8 H200 | $5 / $40 | Per replica, minute billing; initialization and running time count. [Price list](https://huggingface.co/docs/inference-endpoints/en/pricing) |
| HF dedicated Endpoint, GCP | 1 H100 / 8 H100 | $10 / $80 | Listed GCP dedicated rate. [Price list](https://huggingface.co/docs/inference-endpoints/en/pricing) |
| HF Jobs | 1 H200 / 8 H200 | $5 / $40 | Batch compute; Starting/Running billed by minute; exposed ports extra. [Jobs billing](https://huggingface.co/docs/hub/en/jobs-pricing) |
| Lambda Instances | 1 H100 PCIe / 1 H100 SXM | $3.79 / $4.89 | Listed on-demand single-GPU instances, taxes additional. [Price list](https://lambda.com/pricing) |
| Lambda Instances | 8 H100 HGX | $36.72 total | Published $4.59 per GPU-hour multiplied by eight. Do not use longer-term cluster contract pricing. [Price list](https://lambda.com/pricing) |
| RunPod Pods | H100 SXM / H200 | Advertised $4.39 / $5.29 per GPU-hour | Public pricing includes a Community/Secure selector; this fetch does not certify the selected cloud's rate or capacity. Check the actual Secure Cloud quote. [Price page](https://www.runpod.io/pricing) |
| Scaleway | H100-1-80G / H100-SXM-8-80G | Published adjustment to €2.868 / €25.332 | Effective June 2026 update, not a live reservation quote. Dynamic pricing fetch remained on PAR-1; confirm PAR-2 availability. [Provider announcement](https://www.scaleway.com/en/blog/a-transparent-update-on-scaleway-pricing/) |
| OVHcloud, French price list | h100-380, 1 H100 / h200-1920, 8 H200 | €2.80 / €42 | Public Cloud GPU instances; confirm chosen region and applicable tax in order summary. [French prices](https://www.ovhcloud.com/fr/public-cloud/prices/) |

Budget provisioning, weight download, warmup and idle time as well as inference. Scale-to-zero is not immediate: HF documents a default one-hour idle delay. For a one-off audit, pause/delete the endpoint explicitly and verify its state. A VM shutdown can leave chargeable storage/IPs behind; terminating a VM is not proof that every snapshot or provider backup has been erased. [HF autoscaling behaviour](https://huggingface.co/docs/inference-endpoints/en/guides/autoscaling).

## 3. A practical deployment sequence, prepared but not executed

### Managed HF endpoint: simplest path to assess first

1. In the Endpoint configuration, choose the exact repository and immutable revision, an engine compatible with that checkpoint, one replica and an available GPU/region. Record the displayed full-instance hourly price and maximum run duration before creating it. Use a public/synthetic model input for the first check.
2. Restrict access to the intended account/organization. Confirm the effective API security mode, not only the UI label. HF's configuration page uses “Private” for account-token visibility while its security page uses “Private” for network PrivateLink; these descriptions are not interchangeable. Network-private access needs its own confirmed cloud/region setup. Do not choose unauthenticated public access. [Configuration](https://huggingface.co/docs/inference-endpoints/en/guides/configuration), [security mode definitions](https://huggingface.co/docs/inference-endpoints/en/security).
3. Inspect the deployed configuration read-only, save a redacted record of cloud, region, model revision, image/engine, access policy and URL. Send one synthetic test and confirm expected response, memory headroom and runtime logging without private content.
4. Approve the precise outbound audit bundle and retention terms before sending it. HF states that endpoint payloads/tokens are not stored, but logs are retained 30 days; inspect engine/application logging too. That statement does not prove that custom code cannot log inputs. [HF privacy statement](https://huggingface.co/docs/inference-endpoints/en/security), [runtime logging](https://huggingface.co/docs/inference-endpoints/en/guides/logs).
5. Pause/delete when finished, then verify resource state and billing. Do not assume scale-to-zero means immediate deallocation or deletion of configuration/logs.

### Self-managed GPU machine: alternative when control of the serving process matters

This is a recipe to prepare after choosing the provider and a tested runtime image, not a tested ten-minute deployment promise.

1. Provision the approved cloud product with SSH restricted to your client; expose no public model API. Confirm whether it is a VM, bare-metal host or shared-host container. Pin the runtime image by digest and validate driver/model/quantization compatibility. Set an automatic time limit where supported.
2. Download only the selected immutable model snapshot before adding audit data. The simplest verification recipe downloads the full snapshot, which may contain duplicate formats and needs a disk-space check first. Run these commands on the approved GPU machine, not the VPS:

```bash
# CYBER_MODEL and CYBER_REV identify the reviewed repository and full commit SHA.
# CYBER_WEIGHTS is a fresh directory with enough disk for the entire snapshot.
hf download "$CYBER_MODEL" --revision "$CYBER_REV" --local-dir "$CYBER_WEIGHTS"
hf cache verify "$CYBER_MODEL" --revision "$CYBER_REV" \
  --local-dir "$CYBER_WEIGHTS" --fail-on-missing-files --fail-on-extra-files
```

The repository argument and matching revision/directory are required. If selectively downloading formats, do not use `--fail-on-missing-files` against the entire repository; maintain and verify the selected manifest instead. Checksums prove consistency with the chosen Hub snapshot, not that its author or contents are trustworthy. [CLI verification reference](https://huggingface.co/docs/huggingface_hub/en/package_reference/cli#hf-cache-verify).

3. Use a non-root dedicated user and an isolated process/container. Restrict egress after downloading. `HF_HUB_OFFLINE=1` suppresses Hub access, not all network activity; vLLM telemetry has its own setting. Do not enable remote code, tools or plugins without separate review. Keep private prompts out of stdout and error traces.

```bash
HF_HUB_OFFLINE=1 VLLM_NO_USAGE_STATS=1 \
  vllm serve "$CYBER_WEIGHTS" --host 127.0.0.1 --port 8000 \
  --tensor-parallel-size "$CYBER_GPU_COUNT" --max-model-len 8192 \
  --max-num-seqs 1 --disable-log-requests
```

This is a serving skeleton; validate these flags against the pinned engine version and confirm model-specific quantization support. A model that needs a different engine should use that publisher-supported engine. Loopback still needs isolation from unrelated local users/processes. [vLLM server options](https://docs.vllm.ai/en/latest/cli/serve/), [telemetry opt-out](https://docs.vllm.ai/en/latest/usage/usage_stats/), [network and API security](https://docs.vllm.ai/en/latest/usage/security/).

4. From your client, forward a loopback-only port with SSH and test synthetic input first:

```bash
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:18000:127.0.0.1:8000 "$CYBER_GPU_HOST"
```

Use the explicit localhost inference URL in the auditor, with no external fallback. A successful synthetic test is the point at which to assess performance and peak memory, before submitting the approved redacted bundle.

5. Retrieve only the approved report, then terminate compute and explicitly inspect/delete remaining data volumes, snapshots and public IPs as intended. Save the final billing/resource-state record. Provider retention/deletion terms still govern any copies outside your control.

For HF Jobs, use a time-limited batch container instead of assuming SSH-VM semantics; do not expose ports merely for batch inference. Select hardware and timeout, keep input/output storage private, avoid raw content in streamed logs, and cancel/inspect the Job afterward. The existing managed Jobs product supports usage-based compute; its privacy/logging/region guarantees must be established separately from Endpoint terms. [Jobs overview and lifecycle](https://huggingface.co/docs/hub/en/jobs-overview), [billing and timeout controls](https://huggingface.co/docs/hub/en/jobs-pricing).

## 4. How to check the actual HF path

For language-model routing, the current HF documentation explicitly identifies this chain: **client -> HF router -> OpenRouter -> selected serving provider**. A provider suffix such as `:novita` pins the serving provider or produces an error; it does not remove OpenRouter/HF from the chain. Review organization settings as well as user settings, including “Other OpenRouter providers”. Do not assume an OpenRouter-specific `provider.zdr` request field is supported identically by every HF client/API. [Current HF routing documentation](https://huggingface.co/docs/inference-providers/en/routing).

A dedicated endpoint is a different product: compare the actual URL used by the auditor to the URL returned for the owned deployment, then check its model, revision, cloud, region and access settings. Domain patterns and a returned `model` name are useful checks, not cryptographic proof of physical locality or administrative non-access. Keep TLS verification on, review client proxy/redirect/fallback configuration, and correlate the deployment with billing/request records. Endpoint or cloud attestations/contracts are stronger evidence than a response header alone.

The `hf-inference` identifier remains listed for embeddings, classification and other tasks. It is not a documented replacement for a dedicated 100B-700B audit model. Avoid the unsupported categorical claim that every current `hf-inference` request uses a particular physical pool. [HF's current provider/task list](https://huggingface.co/docs/inference-providers/en/providers).

HF says its router does not retain request/response bodies and directs users to each provider's policies. This is compatible with a downstream risk: it is not a blanket ZDR assurance for every party on the chain. [HF routing privacy policy](https://huggingface.co/docs/inference-providers/en/security).

Your actual endpoint quota, regional capacity, organization policy, contractual DPA and entitlement have not been checked here. The next step is a read-only account/configuration review, followed by a concrete deployment and budget proposal. No endpoint needs to be created merely to answer the product question.
