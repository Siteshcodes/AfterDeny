# Distribution review · version 1.0.0

**Decision** — the creator authorized Agensi buyer terms for newly authored material and retention of MIT for reused portions. The local [repository license](../LICENSE) at 58caf65 explicitly permits sale, modification and distribution if the copyright and permission notice accompany copies or substantial portions. It imposes no corresponding-source publication obligation. See the [OSI MIT text](https://opensource.org/license/mit).

The ranking and tool argument table in [simulate.py](afterdeny-security-auditor/scripts/simulate.py) come from [policy.py](../backend/app/policy.py). The evaluator adapts its allowed shape check, default denial and third-denial escalation with decisions from [constitution.yaml](../backend/policies/constitution.yaml). The counterfactual state comparison re-expresses the assumption behind [benchmark.py](../backend/app/benchmark.py). The [notice](afterdeny-security-auditor/NOTICE.md) preserves the entire original MIT text including Copyright (c) 2026 Siteshcodes. The [skill license](afterdeny-security-auditor/LICENSE) explicitly carves out those portions. No original research file changed. Keep both files with future releases.

## Dependency boundary

- The ZIP contains authored text, synthetic examples and two plain Python scripts. The interpreter and standard library are provided by the host. No runtime, dependency wheel, copied library implementation, environment, fonts, stock artwork or research transcripts are shipped.
- Local installed metadata for the direct research and test dependencies identified FastAPI 0.168.0, Pydantic 2.14.4, PyYAML 6.0.4, pytest 9.2.0 and AgentDojo 0.1.35 as MIT, Uvicorn 0.56.0 and httpx 0.29.0 as BSD-3-Clause and OpenAI 3.68.0 as Apache-2.0. These packages and their transitive dependencies are excluded. This inventory is not a clearance for bundling them, their datasets or hosted services. Reassess all notices before any such change.
- The build and automated suite use the standard library. The separate local frontmatter validator uses installed PyYAML. Neither validator nor test harness is delivered.

## Marketplace

Agensi's [creator FAQ](https://www.agensi.io/docs/creator-faq) permits licensed open-source use subject to its terms. Sections 6 and 8 of the [marketplace terms](https://www.agensi.io/terms) make the seller responsible for rights, non-infringement, safety and accurate claims. The seller retains ownership and grants marketplace delivery rights. Buyer access is personal through an authorized connection. The paid bundle's original content has no separate public redistribution grant. Do not imply that the underlying MIT code is exclusive or that the platform can extinguish its license. Do not post the commercial directory or archive in a public research commit unless intentionally releasing those files.

No incompatible bundled obligation was identified. This is an engineering review. The seller must be entitled to use the name, grant distribution rights and accept the live terms. Trademark clearance, account eligibility, payout onboarding, tax status, legal opinions and marketplace acceptance were outside this review.
