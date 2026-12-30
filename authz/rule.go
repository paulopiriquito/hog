// Package authz is HOG's authorization layer: a built-in require rule (issuing
// IdP, groups, claims) and an embedded OPA/Rego engine, composed into named policies referenced by routes.
// It is the only package that imports open-policy-agent/opa.
package authz

import (
	"fmt"
	"slices"

	"github.com/paulopiriquito/hog/v2/session"
	"gopkg.in/yaml.v3"
)

// Require is the built-in (Tier A) claim/group/IdP rule.
type Require struct {
	Groups []string                `yaml:"groups"`
	Claims map[string]StringOrList `yaml:"claims"`
	IdP    StringOrList            `yaml:"idp"`
}

// UnmarshalYAML decodes the require block. A key that is present with a null
// value (`idp:` or `idp: ~`, which is also what an environment placeholder
// expanding to nothing leaves behind) never reaches StringOrList.UnmarshalYAML,
// so it would decode exactly like an absent key and the constraint would
// vanish. A null idp is recorded as a non-nil empty list instead, which Compile
// rejects; an absent idp stays nil (no constraint).
func (r *Require) UnmarshalYAML(node *yaml.Node) error {
	type plain Require
	var p plain
	if err := node.Decode(&p); err != nil {
		return err
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			v := node.Content[i+1]
			if v.Kind == yaml.AliasNode && v.Alias != nil {
				v = v.Alias
			}
			if node.Content[i].Value == "idp" && v.ShortTag() == "!!null" {
				p.IdP = StringOrList{}
			}
		}
	}
	*r = Require(p)
	return nil
}

// StringOrList decodes a YAML scalar or sequence into a []string (any-of).
type StringOrList []string

// UnmarshalYAML accepts either `x: v` (scalar) or `x: [a, b]` (sequence).
func (s *StringOrList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		var one string
		if err := node.Decode(&one); err != nil {
			return err
		}
		*s = StringOrList{one}
		return nil
	}
	var many []string
	if err := node.Decode(&many); err != nil {
		return err
	}
	*s = many
	return nil
}

// Empty reports whether the require imposes no constraint.
func (r Require) Empty() bool { return len(r.Groups) == 0 && len(r.Claims) == 0 && len(r.IdP) == 0 }

// Satisfied reports whether principal p satisfies r: (idp omitted OR p was
// authenticated by a listed IdP) AND (groups omitted OR p ∈ ≥1 listed group)
// AND every claim constraint holds. A nil principal satisfies only an empty
// require (fail-closed).
func Satisfied(r Require, p *session.Principal) bool {
	if r.Empty() {
		return true
	}
	if p == nil {
		return false
	}
	if len(r.IdP) > 0 {
		// An unattributed principal never satisfies an IdP constraint, whatever
		// the list holds: a require built in code could name "".
		if p.IdP == "" || !containsStr(r.IdP, p.IdP) {
			return false
		}
	}
	if len(r.Groups) > 0 && !anyGroup(p.Groups, r.Groups) {
		return false
	}
	for claim, allowed := range r.Claims {
		v, ok := p.Passport[claim]
		if !ok || !containsStr(allowed, stringify(v)) {
			return false
		}
	}
	return true
}

func anyGroup(have, want []string) bool {
	set := make(map[string]bool, len(have))
	for _, g := range have {
		set[g] = true
	}
	for _, w := range want {
		if set[w] {
			return true
		}
	}
	return false
}

func containsStr(list []string, v string) bool {
	return slices.Contains(list, v)
}

func stringify(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}
