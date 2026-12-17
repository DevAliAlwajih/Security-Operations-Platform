package abac

// The types below have the shape of the OpenID AuthZEN Authorization API 1.0 access evaluation request and
// response, so the engine can later be replaced by, or exposed as, a standard PDP without touching callers.

type AZEntity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

type AZAction struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

type AZRequest struct {
	Subject  AZEntity       `json:"subject"`
	Action   AZAction       `json:"action"`
	Resource AZEntity       `json:"resource"`
	Context  map[string]any `json:"context,omitempty"`
}

type AZResponse struct {
	Decision bool           `json:"decision"`
	Context  map[string]any `json:"context,omitempty"`
}

// EvaluateAuthZEN maps an AuthZEN request to Decide. The entity's own id and type always win over
// same-named properties.
func (e *Engine) EvaluateAuthZEN(r AZRequest) AZResponse {
	subject := Attrs{}
	for k, v := range r.Subject.Properties {
		subject[k] = v
	}
	subject["id"], subject["type"] = r.Subject.ID, r.Subject.Type
	resource := Attrs{}
	for k, v := range r.Resource.Properties {
		resource[k] = v
	}
	resource["id"], resource["type"] = r.Resource.ID, r.Resource.Type
	env := Attrs{}
	for k, v := range r.Context {
		env[k] = v
	}
	d := e.Decide(Request{Subject: subject, Resource: resource, Environment: env, Action: r.Action.Name})
	ctx := map[string]any{"reason": d.Reason}
	if len(d.Permits) > 0 {
		ctx["permits"] = d.Permits
	}
	if len(d.Forbids) > 0 {
		ctx["forbids"] = d.Forbids
	}
	return AZResponse{Decision: d.Allowed, Context: ctx}
}
