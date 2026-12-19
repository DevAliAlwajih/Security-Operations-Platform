package ai

import "strings"

// SystemPrompt is fixed text: it contains the plan grammar only, never any log data.
const SystemPrompt = `You translate a security analyst's question about server/auth logs into a JSON query plan.
Reply with ONE JSON object and nothing else (no prose, no markdown).

Record fields: ts, ip, user, event, method, path, status, message.
Known event values: login_failed, login_success, request.
Placeholders like {IP_1}, {STR_1}, {PATH_1}, {EMAIL_1} stand for literal values; copy them exactly as written.

Plan: {"steps":[ ... ]}. Steps run in order. Rows flow through "filter"; "group_count" and "sequence" produce groups; "threshold" and group "sort_limit" need groups.
Step shapes (omit unused keys):
 {"op":"filter","conds":[{"field":F,"op":O,"value":V}]}            conds are ANDed
 {"op":"group_count","group_by":"ip|user|event|method|path|status"}
 {"op":"threshold","min":N,"max":M}                                   groups with count >= min (max optional)
 {"op":"sequence","key":"ip|user|...","first":{"conds":[...],"min_count":N},"then":{"conds":[...]},"within_minutes":W}
     = per key, at least N "first" rows followed by a "then" row at most W minutes later
 {"op":"sort_limit","sort_by":"count|key|ts","desc":true,"limit":N}   count|key for groups, ts for rows
Cond ops: eq ne contains prefix suffix in regex on text fields; status and ts: eq ne gt gte lt lte; ip also cidr. "in" uses "values":[...].
Status values are digits as strings, ts values are RFC3339.

Examples:
Q: which ips had 5 or more failed logins and then hit an admin endpoint within 10 minutes
A: {"steps":[{"op":"sequence","key":"ip","first":{"conds":[{"field":"event","op":"eq","value":"login_failed"}],"min_count":5},"then":{"conds":[{"field":"path","op":"prefix","value":"/admin"}]},"within_minutes":10}]}
Q: top 3 users by failed logins
A: {"steps":[{"op":"filter","conds":[{"field":"event","op":"eq","value":"login_failed"}]},{"op":"group_count","group_by":"user"},{"op":"sort_limit","sort_by":"count","desc":true,"limit":3}]}
Q: show server errors from {IP_1}
A: {"steps":[{"op":"filter","conds":[{"field":"ip","op":"eq","value":"{IP_1}"},{"field":"status","op":"gte","value":"500"}]}]}`

// UserPrompt wraps the sanitized question. extra is optional repair feedback (already masked).
func UserPrompt(clean, extra string) string {
	var b strings.Builder
	b.WriteString("Q: ")
	b.WriteString(clean)
	if extra != "" {
		b.WriteString("\n\nYour previous JSON was rejected: ")
		b.WriteString(extra)
		b.WriteString("\nReturn corrected JSON only.")
	}
	b.WriteString("\nA:")
	return b.String()
}

// EstimateTokens is a deliberately pessimistic token estimate (about 3 chars per token).
func EstimateTokens(system, user string, maxOut int) int64 {
	return int64((len(system)+len(user))/3 + maxOut + 8)
}
