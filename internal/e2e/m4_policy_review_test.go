package e2e_test

import "testing"

func TestPolicyPutRejectsOmittedRequiredValuesWithoutChangingRollback(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	const path = "/api/v1/policy"
	policy := func() map[string]any {
		return map[string]any{"autoRollback": true, "renewalAttempts": 3, "renewalSpacingMinutes": 120}
	}
	c.must(204, "PUT", path, policy())
	for _, field := range []string{"autoRollback", "renewalAttempts", "renewalSpacingMinutes"} {
		for _, missing := range []bool{true, false} {
			body := policy()
			if missing {
				delete(body, field)
			} else {
				body[field] = nil
			}
			c.must(400, "PUT", path, body)
			w.expect(c.must(200, "GET", path, nil), "autoRollback", true)
		}
	}
	body := policy()
	body["autoRollback"] = false
	c.must(204, "PUT", path, body)
	w.expect(c.must(200, "GET", path, nil), "autoRollback", false)
}
