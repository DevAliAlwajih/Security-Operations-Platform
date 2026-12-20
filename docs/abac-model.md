# ABAC model / نموذج التحكم بالصلاحيات

> **العربية:** كل طلب يُقيَّم من أربعة أنواع من السمات: المستخدم، المورد، الإجراء، والبيئة. القرار إما سماح أو رفض.
> **English:** every request is evaluated from four kinds of attributes: subject, resource, action and environment. The decision is permit or deny.

Status: implemented in `backend/internal/abac`; the scenarios below run as `TestScenarios` against `backend/policies/default.json`.

## 1. Principles / المبادئ

| # | Principle | المبدأ |
|---|---|---|
| 1 | **Default deny**: no matching permit policy means deny. | الرفض هو الافتراضي: بلا سياسة سماح مطابقة يُرفض الطلب. |
| 2 | **Forbid overrides permit**: any applicable forbid policy wins. | سياسة المنع تتغلب دائمًا على سياسة السماح. |
| 3 | **Fail closed**: if a *forbid* policy cannot be evaluated (missing or mistyped attribute) it is treated as applicable. A *permit* policy that cannot be evaluated simply does not apply. | الفشل مغلق: خطأ في تقييم سياسة منع يعني أنها تنطبق، وخطأ في سياسة سماح يعني أنها لا تنطبق. |
| 4 | **Enforce on the server**, on every API route; hiding buttons is not a control. | الفرض في الخادم على كل مسار، وإخفاء الأزرار ليس حماية. |
| 5 | **Policies are data** (JSON), validated at load, swapped atomically. | السياسات بيانات (JSON) تُتحقق عند التحميل وتُستبدل ذريًا. |
| 6 | **No content in decisions or audit**: only ids, types and policy ids. | لا محتوى في القرارات ولا في سجل التدقيق: معرّفات وأنواع فقط. |

## 2. Attributes / السمات

**Subject (المستخدم)**

| Attribute | Values | Meaning |
|---|---|---|
| `id` | string | user id |
| `role` | `analyst`, `auditor`, `admin`, `viewer` | job role |
| `department` | string | owning department |
| `clearance` | level | highest sensitivity the user may handle |
| `ai_consent` | bool | user accepted that allowed content may go to an external AI provider |

**Resource (المورد)**

| Attribute | Values | Meaning |
|---|---|---|
| `type` | `log_dataset`, `email`, `email_batch`, `user`, `policy`, `audit_log` | resource kind |
| `id`, `owner_id`, `department` | string | identity and ownership (metadata only, never content) |
| `sensitivity` | level | data classification |
| `ai_egress` | `none`, `masked`, `allowed` | what may leave to an AI provider (see section 5) |
| `file_count` | number | batch size |

**Environment (البيئة)**

| Attribute | Values |
|---|---|
| `session_status` | `active`, `expired`, `revoked` |
| `network_zone` | `corp`, `vpn`, `external` |

**Levels (المستويات):** ordered `public < internal < confidential < restricted`. Both `clearance` and `sensitivity` use this ladder.

## 3. Actions / الإجراءات

| Action | Used by |
|---|---|
| `log.upload`, `log.ask`, `log.execute`, `log.view_results`, `log.view_raw` | LogSentinel |
| `email.analyze` | phishing-detector |
| `emailbatch.submit`, `emailbatch.stream`, `emailbatch.view_results` | phishing_v2 |
| `ai.send` | any module before content or a question goes to an AI provider |
| `admin.manage_users`, `admin.manage_policies`, `audit.read` | platform |

## 4. Policy format / صيغة السياسة

```json
{
  "levels": ["public", "internal", "confidential", "restricted"],
  "policies": [
    {
      "id": "permit-log-query-own-dept",
      "effect": "permit",
      "actions": ["log.ask", "log.execute"],
      "resource_types": ["log_dataset"],
      "when": [
        { "attr": "subject.role", "op": "eq", "value": "analyst" },
        { "attr": "subject.department", "op": "eq", "ref": "resource.department" },
        { "attr": "subject.clearance", "op": "level_gte", "ref": "resource.sensitivity" }
      ]
    }
  ]
}
```

- `when` conditions are combined with **AND**; express OR with several policies.
- `actions` may contain `"*"`. `resource_types` is optional and scopes a policy to resource types that always carry the attributes it reads.
- Each condition compares `attr` (`subject.*`, `resource.*`, `environment.*`) with a literal `value` or another attribute (`ref`).
- Operators (a fixed set, deliberately not a programming language): `eq`, `neq`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, `level_gte`, `level_lt`.
- Limits: 1 MiB per policy file, 1000 policies, 20 conditions each, unknown fields rejected.

## 5. AI egress / خروج البيانات إلى الذكاء الاصطناعي

> **العربية:** قبل أي إرسال إلى مزود ذكاء اصطناعي، تسأل الوحدة محرك ABAC عن الإجراء `ai.send`. إن رُفض فلا يُرسل شيء وتُستخدم الفحوص المحلية.

| `ai_egress` | Meaning | Required to permit |
|---|---|---|
| `none` | nothing may be sent | never permitted (`deny-ai-egress-none`) |
| `masked` | only placeholder-masked text (LogSentinel's question masking) | analyst or admin, resource type `log_dataset` only, clearance at or above the dataset sensitivity |
| `allowed` | content may be sent | analyst or admin **and** `subject.ai_consent == true` **and** resource type `email` or `email_batch` **and** clearance at or above the resource sensitivity |

Invariant: a `log_dataset` can never be `allowed`; log data may only ever be masked (`deny-raw-logs-to-ai`). This keeps LogSentinel's zero-raw-data guarantee while phishing modules, which by design send email text to the provider, remain possible with explicit consent.

## 6. Default policy set / مجموعة السياسات الافتراضية

| Id | Effect | Summary |
|---|---|---|
| `deny-inactive-session` | forbid | any action when `session_status != active` (missing means deny) |
| `deny-ai-egress-none` | forbid | `ai.send` when `ai_egress == none` |
| `deny-raw-logs-to-ai` | forbid | `ai.send` on a log dataset unless `ai_egress == masked` |
| `deny-restricted-off-network` | forbid | restricted data from outside `corp`/`vpn` |
| `deny-batch-over-limit` | forbid | `emailbatch.submit` with more than 20 files |
| `permit-log-upload` | permit | analyst/admin with sufficient clearance |
| `permit-log-query-own-dept` | permit | analyst, same department, sufficient clearance: ask, execute, view results, view raw |
| `permit-log-admin` | permit | admin, sufficient clearance: ask, execute, view results, view raw |
| `permit-log-results-auditor` | permit | auditor, same department: view results only (never raw) |
| `permit-email-analyze` | permit | analyst/viewer/admin with sufficient clearance |
| `permit-batch-submit` | permit | analyst/admin with sufficient clearance |
| `permit-batch-owner` | permit | the batch owner may stream and view results, with sufficient clearance |
| `permit-batch-admin-view` | permit | admin may view batch results (not stream), with sufficient clearance |
| `permit-ai-send-masked` | permit | analyst/admin, `log_dataset` only, `ai_egress == masked`, sufficient clearance |
| `permit-ai-send-allowed-consent` | permit | analyst/admin with consent, email resources only, sufficient clearance |
| `permit-admin-manage` | permit | admin from `corp`/`vpn` on `user`/`policy` |
| `permit-audit-read` | permit | auditor/admin on `audit_log` |

## 7. Scenarios / السيناريوهات

Every row is an automated test (`TestScenarios`). Unless stated, the session is `active` and the zone is `corp`.

| # | Scenario | Expected |
|---|---|---|
| S01 | analyst (soc, confidential) `log.ask` on soc dataset (internal) | permit |
| S02 | analyst from another department `log.ask` | deny (default) |
| S03 | analyst with `internal` clearance on a `confidential` dataset | deny |
| S04 | auditor `log.view_raw` | deny |
| S05 | auditor `log.view_results`, same department | permit |
| S06 | analyst `log.view_raw`, own department | permit |
| S07 | viewer `log.upload` | deny |
| S08 | admin `log.view_raw`, any department | permit |
| S09 | any permitted action with `session_status = expired` | deny (forbid wins) |
| S10 | permitted action with `session_status` missing | deny (fail closed) |
| S11 | admin on a `restricted` dataset from `external` / from `vpn` | deny / permit |
| S12 | analyst `ai.send` on log dataset with `ai_egress = masked` | permit |
| S13 | admin with consent `ai.send` on log dataset with `ai_egress = allowed` | deny |
| S14 | analyst `ai.send` on email `allowed`, with / without consent | permit / deny |
| S15 | viewer with consent `ai.send` on email `allowed` | deny |
| S16 | admin `ai.send` on email with `ai_egress = none` | deny |
| S17 | viewer `email.analyze` within clearance | permit |
| S18 | analyst `emailbatch.submit` with 20 / 21 files | permit / deny |
| S19 | batch owner `emailbatch.stream` / another analyst | permit / deny (no IDOR) |
| S20 | admin `emailbatch.view_results` on someone else's batch | permit |
| S25 | batch owner with clearance below the batch sensitivity `emailbatch.stream` | deny |
| S26 | admin with clearance below the batch sensitivity `emailbatch.view_results` | deny |
| S21 | admin `admin.manage_policies` from `corp` / `external` | permit / deny |
| S22 | analyst `admin.manage_users` | deny |
| S23 | auditor `audit.read` / analyst `audit.read` | permit / deny |
| S24 | unknown action | deny |
| S27 | analyst `ai.send` on email with `ai_egress = masked` | deny (masked is log-only) |
| S28 | analyst clearance below dataset sensitivity, `ai.send` masked | deny |
| S29 | analyst with consent, clearance below email sensitivity, `ai.send` allowed | deny |
| S30 | analyst clearance exactly at dataset sensitivity, `ai.send` masked | permit |

## 8. Interface / الواجهة

The engine exposes `Decide(Request) Decision` and an adapter with the shape of **OpenID AuthZEN Authorization API 1.0** (`subject`, `action`, `resource`, `context` in; boolean `decision` plus context out). This keeps the engine replaceable (for example by OPA or Cedar) without touching modules.
