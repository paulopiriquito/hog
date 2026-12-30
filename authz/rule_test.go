package authz

import (
	"testing"

	"github.com/paulopiriquito/hog/v2/session"
	"gopkg.in/yaml.v3"
)

func TestStringOrListDecode(t *testing.T) {
	var s struct {
		A StringOrList `yaml:"a"`
		B StringOrList `yaml:"b"`
	}
	if err := yaml.Unmarshal([]byte("a: one\nb: [x, y]\n"), &s); err != nil {
		t.Fatal(err)
	}
	if len(s.A) != 1 || s.A[0] != "one" {
		t.Fatalf("scalar decode = %v", s.A)
	}
	if len(s.B) != 2 || s.B[1] != "y" {
		t.Fatalf("seq decode = %v", s.B)
	}
}

func TestSatisfied(t *testing.T) {
	admin := &session.Principal{Subject: "u", Groups: []string{"admins"},
		Passport: map[string]any{"department": "engineering", "tier": "gold"}}

	cases := []struct {
		name string
		req  Require
		p    *session.Principal
		want bool
	}{
		{"empty require allows", Require{}, admin, true},
		{"group present", Require{Groups: []string{"admins", "ops"}}, admin, true},
		{"group absent", Require{Groups: []string{"ops"}}, admin, false},
		{"claim scalar match", Require{Claims: map[string]StringOrList{"department": {"engineering"}}}, admin, true},
		{"claim list any-of", Require{Claims: map[string]StringOrList{"tier": {"gold", "platinum"}}}, admin, true},
		{"claim mismatch", Require{Claims: map[string]StringOrList{"department": {"sales"}}}, admin, false},
		{"claim missing", Require{Claims: map[string]StringOrList{"nope": {"x"}}}, admin, false},
		{"group AND claim", Require{Groups: []string{"admins"}, Claims: map[string]StringOrList{"tier": {"gold"}}}, admin, true},
		{"nil principal with constraint denies", Require{Groups: []string{"admins"}}, nil, false},
		{"nil principal empty require allows", Require{}, nil, true},
	}
	for _, c := range cases {
		if got := Satisfied(c.req, c.p); got != c.want {
			t.Errorf("%s: Satisfied = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRequireIdP(t *testing.T) {
	staff := &session.Principal{Subject: "u-1", IdP: "staff"}
	customer := &session.Principal{Subject: "u-1", IdP: "customers"}
	r := Require{IdP: StringOrList{"staff", "partners"}}

	if r.Empty() {
		t.Fatal("a require with only idp is not empty")
	}
	if !Satisfied(r, staff) {
		t.Fatal("a principal from a listed IdP must satisfy")
	}
	if Satisfied(r, customer) {
		t.Fatal("the same subject from another IdP must not satisfy")
	}
	if Satisfied(r, nil) {
		t.Fatal("an anonymous request must not satisfy")
	}
	if Satisfied(r, &session.Principal{Subject: "u-1"}) {
		t.Fatal("a principal with no IdP must not satisfy")
	}
}

func TestRequireIdPCombinesWithGroups(t *testing.T) {
	r := Require{IdP: StringOrList{"staff"}, Groups: []string{"admins"}}
	if Satisfied(r, &session.Principal{IdP: "staff", Groups: []string{"users"}}) {
		t.Fatal("idp matches but group does not: must not satisfy")
	}
	if !Satisfied(r, &session.Principal{IdP: "staff", Groups: []string{"admins"}}) {
		t.Fatal("idp and group both match: must satisfy")
	}
}

func TestRequireIdPDecodesScalarAndList(t *testing.T) {
	for _, doc := range []string{"idp: staff", "idp: [staff]"} {
		var r Require
		if err := yaml.Unmarshal([]byte(doc), &r); err != nil {
			t.Fatalf("%s: %v", doc, err)
		}
		if len(r.IdP) != 1 || r.IdP[0] != "staff" {
			t.Fatalf("%s decoded to %v", doc, r.IdP)
		}
	}
}

// A require built in code with an empty IdP name must not be satisfied by a
// principal that carries no IdP.
func TestRequireIdPNeverSatisfiedByUnattributedPrincipal(t *testing.T) {
	for _, r := range []Require{
		{IdP: StringOrList{""}},
		{IdP: StringOrList{"", "staff"}},
	} {
		if Satisfied(r, &session.Principal{Subject: "u-1"}) {
			t.Fatalf("require %v satisfied by a principal with no IdP", r.IdP)
		}
	}
}
